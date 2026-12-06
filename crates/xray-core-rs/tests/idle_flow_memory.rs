//! Heap the runtime keeps for a proxied TCP connection that is open and
//! carries nothing.
//!
//! Each test opens a number of connections through an inbound and a freedom
//! outbound to a loopback server, lets each carry a few bytes both ways, and
//! divides the heap the runtime gained by the number of connections. Then it
//! closes them and checks that the heap is back where it was.
//!
//! A counting allocator tracks the bytes live on the heap, and only those the
//! runtime's own threads allocate and free. The clients and the server of a
//! test are blocking sockets on threads of their own, so what a figure holds
//! is the runtime's share and nothing of the test's: the connection's task,
//! which is as large as its relay; the two sockets' registrations with the
//! I/O driver; the connection's entry in the registry, with the channel that
//! closes it; and the outbound's stream. On macOS the mutexes among these are
//! boxed and add a few hundred bytes. On Linux a download to a TCP inbound is
//! spliced, and the relay is another future, a few hundred bytes larger.
//!
//! The figures are requested bytes, the same in every allocator, and the
//! tests measure one at a time. `--nocapture` prints them:
//!
//! ```text
//! cargo test -p xray-core-rs --test idle_flow_memory -- --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use xray_config::parse_xray_json;
use xray_core_rs::Core;

struct CountingAllocator;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    /// Whether this thread is one of the runtime's. It has no destructor and
    /// needs no allocation, so the allocator may read it at any time.
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

fn counted() -> bool {
    COUNTED.try_with(Cell::get).unwrap_or(false)
}

// SAFETY: every method forwards to `System` unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && counted() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && counted() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        if counted() {
            LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() && counted() {
            LIVE_BYTES.fetch_add(
                new_size as isize - layout.size() as isize,
                Ordering::Relaxed,
            );
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn live_bytes() -> isize {
    LIVE_BYTES.load(Ordering::Relaxed)
}

/// Held by a test while it measures, so another's connections do not count.
static MEASURING: Mutex<()> = Mutex::new(());

/// Connections of one measurement.
const FLOWS: usize = 64;

/// Upper bound the runtime's heap per idle connection is held to.
///
/// It measured 20.0 KiB on macOS while the task of a connection was as large
/// as the handshake that made it (9 KiB), each direction of its relay kept a
/// 4 KiB read buffer, and the relay had a channel of its own (0.8 KiB). It
/// measures 3.5 KiB there, and 3.2 KiB on Linux, since the task is the relay,
/// a direction that waits has no buffer and the relay has no channel. One
/// 4 KiB buffer kept by one direction would be past the bound.
const IDLE_FLOW_HEAP_LIMIT: isize = 5 * 1024;

/// What the runtime's heap may have gained once every connection is closed:
/// what stays of 64 connections is the registry's and the I/O driver's own
/// growth, not anything of a connection's.
const AFTER_CLOSE_HEAP_LIMIT: isize = 16 * 1024;

const STEP: Duration = Duration::from_secs(20);

/// Accepts connections for as long as the test runs. Each answers its four
/// bytes with four and then stays open until its client closes.
fn spawn_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a server");
    let addr = listener.local_addr().expect("its address");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            thread::spawn(move || {
                let mut request = [0; 4];
                if stream.read_exact(&mut request).is_err() {
                    return;
                }
                let _ = stream.write_all(b"pong");
                // Until the client closes.
                let _ = stream.read(&mut request);
            });
        }
    });
    addr
}

#[derive(Clone, Copy)]
enum Inbound {
    Socks,
    Http,
}

impl Inbound {
    fn name(self) -> &'static str {
        match self {
            Self::Socks => "socks",
            Self::Http => "http",
        }
    }

    /// A connection through the inbound to `target`, ready to carry bytes.
    fn connect(self, proxy: SocketAddr, target: SocketAddr) -> TcpStream {
        let SocketAddr::V4(target) = target else {
            panic!("the target is on IPv4 loopback");
        };
        let mut stream = TcpStream::connect(proxy).expect("the inbound");
        stream.set_read_timeout(Some(STEP)).expect("a timeout");
        match self {
            Self::Socks => {
                stream.write_all(&[5, 1, 0]).expect("a greeting");
                let mut choice = [0; 2];
                stream.read_exact(&mut choice).expect("a method");
                assert_eq!(choice, [5, 0]);
                let mut request = vec![5, 1, 0, 1];
                request.extend_from_slice(&target.ip().octets());
                request.extend_from_slice(&target.port().to_be_bytes());
                stream.write_all(&request).expect("a request");
                let mut reply = [0; 10];
                stream.read_exact(&mut reply).expect("a reply");
                assert_eq!(reply[1], 0, "the connection is made");
            }
            Self::Http => {
                let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                stream.write_all(request.as_bytes()).expect("a request");
                let mut reply = Vec::new();
                let mut byte = [0];
                while !reply.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("a reply");
                    reply.push(byte[0]);
                }
                assert!(reply.starts_with(b"HTTP/1.1 200"), "the tunnel is made");
            }
        }
        stream
    }
}

/// One connection that has carried four bytes each way and is now idle.
fn open_flow(inbound: Inbound, proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = inbound.connect(proxy, target);
    stream.write_all(b"ping").expect("a request");
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).expect("its answer");
    assert_eq!(&reply, b"pong");
    stream
}

/// The runtime's heap once it has stopped changing.
fn settled_heap() -> isize {
    let deadline = Instant::now() + STEP;
    let mut last = live_bytes();
    let mut unchanged = 0;
    while unchanged < 10 {
        thread::sleep(Duration::from_millis(20));
        let now = live_bytes();
        unchanged = if now == last { unchanged + 1 } else { 0 };
        last = now;
        assert!(Instant::now() < deadline, "the heap never settled");
    }
    last
}

/// Waits until the runtime has no connection left. A connection whose client
/// closed ends when its server closes too, or a second later at the latest;
/// until then its heap is not what a closed connection leaves.
fn wait_until_closed(core: &Core) {
    let deadline = Instant::now() + STEP;
    while !core.connection_snapshot().connections.is_empty() {
        assert!(Instant::now() < deadline, "the connections never closed");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Heap the runtime holds per idle connection, and what its heap has gained
/// once they are all closed.
fn measure(inbound: Inbound) -> (isize, isize) {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .on_thread_start(|| COUNTED.set(true))
        .enable_all()
        .build()
        .expect("a runtime");
    let config = json!({
        "inbounds": [{"tag": "in", "protocol": inbound.name(), "listen": "127.0.0.1", "port": 0}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    });
    let config = parse_xray_json(&config.to_string()).unwrap().config;
    let mut core = Core::new(config).unwrap();
    runtime.block_on(core.start()).unwrap();
    let proxy = core.inbound_addr(Some("in")).unwrap();
    let target = spawn_server();

    // As many connections first as the measurement makes, closed again: what
    // they leave in the runtime (the registry's and the I/O driver's tables,
    // the threads' spare buffers) is there before the baseline.
    let warmed: Vec<_> = (0..FLOWS)
        .map(|_| open_flow(inbound, proxy, target))
        .collect();
    drop(warmed);
    wait_until_closed(&core);
    let before = settled_heap();

    let flows: Vec<_> = (0..FLOWS)
        .map(|_| open_flow(inbound, proxy, target))
        .collect();
    let open = settled_heap();
    assert_eq!(
        core.connection_snapshot().connections.len(),
        FLOWS,
        "every connection is open"
    );

    drop(flows);
    wait_until_closed(&core);
    let closed = settled_heap();

    runtime.block_on(core.stop()).unwrap();
    let per_flow = (open - before) / FLOWS as isize;
    println!(
        "{}: {FLOWS} idle connections, {per_flow} bytes of heap each; {} bytes more than before once closed",
        inbound.name(),
        closed - before
    );
    (per_flow, closed - before)
}

fn check(inbound: Inbound) {
    let (per_flow, after_close) = measure(inbound);
    assert!(
        per_flow <= IDLE_FLOW_HEAP_LIMIT,
        "an idle {} connection holds {per_flow} bytes of heap",
        inbound.name()
    );
    assert!(
        after_close <= AFTER_CLOSE_HEAP_LIMIT,
        "{after_close} bytes of {FLOWS} closed {} connections are still on the heap",
        inbound.name()
    );
}

#[test]
fn idle_socks_connection_heap() {
    check(Inbound::Socks);
}

#[test]
fn idle_http_connect_connection_heap() {
    check(Inbound::Http);
}
