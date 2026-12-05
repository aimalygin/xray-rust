//! What a burst of bulk flows leaves in the process after it has ended.
//!
//! A relay direction that moves bulk reads into a 128 KiB buffer the process
//! lends it, and the process keeps the buffers that come back for the next
//! direction. Kept for good, as up to 64 of them (8 MiB) once were, they are
//! what one busy moment costs a process for the rest of its life. The test
//! runs 64 directions through a SOCKS inbound and a freedom outbound whose
//! readers start late, so that every direction holds a full buffer at once;
//! then it closes the flows and waits for the process to hold no more than it
//! held before them, within [`MAY_STAY`].
//!
//! What it measures is the memory the system charges the process for, not
//! what an allocator reports: `phys_footprint` on macOS, which is the figure
//! an iOS extension is limited by, and the resident anonymous memory on
//! Linux. A buffer that was freed and is still charged fails the test as one
//! that was never freed does. The test is alone in its binary, so nothing
//! else moves that figure; `--nocapture` prints it.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};
use xray_config::parse_xray_json;
use xray_core_rs::Core;

/// Flows of the burst. Each moves bulk both ways: two directions.
const FLOWS: usize = 32;
/// What each direction carries: more than the sockets on its way hold, so
/// that it cannot finish before its reader starts.
const BYTES: usize = 8 * 1024 * 1024;
/// What the process may hold after the burst beyond what it held before:
/// each worker thread's one spare buffer, and what a second round of
/// connections adds to the first. The buffers of the burst are 8 MiB.
const MAY_STAY: u64 = 2 * 1024 * 1024;
/// How long the buffers have to go. They go within ten seconds.
const WAIT_FOR_RETURN: Duration = Duration::from_secs(25);
const STEP: Duration = Duration::from_secs(30);

static CHUNK: [u8; 64 * 1024] = [0x5a; 64 * 1024];

/// The memory the system charges this process for, in bytes.
#[cfg(target_os = "macos")]
fn charged_memory() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::uninit();
    // SAFETY: the buffer is a writable `rusage_info_v4`, which is what the V4
    // flavor fills, and it is read only once the call has succeeded.
    let filled = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    } == 0;
    // SAFETY: the call filled it.
    filled.then(|| unsafe { info.assume_init() }.ri_phys_footprint)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn charged_memory() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
fn charged_memory() -> Option<u64> {
    None
}

/// Opened once, it lets the readers of both ends start.
type Gate = watch::Receiver<bool>;

async fn opened(mut gate: Gate) {
    gate.wait_for(|open| *open)
        .await
        .expect("the gate outlives the flows");
}

/// One end of a flow: sends [`BYTES`] at once and closes its half, and reads
/// what the other end sends from the moment the gate opens, into `buffer`,
/// which it hands back.
async fn carry(
    stream: TcpStream,
    gate: Gate,
    sent: Arc<AtomicU64>,
    mut buffer: Vec<u8>,
) -> Vec<u8> {
    let (mut read, mut write) = stream.into_split();
    let writer = async move {
        let mut left = BYTES;
        while left > 0 {
            let len = left.min(CHUNK.len());
            write.write_all(&CHUNK[..len]).await.expect("a write");
            sent.fetch_add(len as u64, Ordering::Relaxed);
            left -= len;
        }
        write.shutdown().await.expect("a half-close");
    };
    let reader = async move {
        opened(gate).await;
        let mut got = 0;
        loop {
            match read.read(&mut buffer).await.expect("a read") {
                0 => break,
                len => got += len,
            }
        }
        assert_eq!(got, BYTES, "the other end sent this much");
        buffer
    };
    tokio::join!(writer, reader).1
}

/// A SOCKS5 CONNECT through `proxy` to `target`.
async fn connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let SocketAddr::V4(target) = target else {
        panic!("the target is on IPv4 loopback");
    };
    let mut stream = TcpStream::connect(proxy).await.expect("the inbound");
    stream.write_all(&[5, 1, 0]).await.expect("a greeting");
    let mut choice = [0; 2];
    stream.read_exact(&mut choice).await.expect("a method");
    assert_eq!(choice, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.expect("a request");
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.expect("a reply");
    assert_eq!(reply[1], 0, "the connection is made");
    stream
}

/// Waits for every flow to end and hands their buffers back.
async fn carry_all(carried: &mut JoinSet<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut buffers = Vec::with_capacity(carried.len());
    while let Some(ended) = carried.join_next().await {
        buffers.push(ended.expect("one end of a flow"));
    }
    buffers
}

/// Accepts a connection for each buffer and carries it.
async fn serve(
    listener: TcpListener,
    mut buffers: Vec<Vec<u8>>,
    gate: Gate,
    sent: Arc<AtomicU64>,
) -> Vec<Vec<u8>> {
    let mut carried = JoinSet::new();
    while let Some(buffer) = buffers.pop() {
        let (stream, _) = listener.accept().await.expect("a connection");
        carried.spawn(carry(stream, gate.clone(), Arc::clone(&sent), buffer));
    }
    carry_all(&mut carried).await
}

/// As many connections as the burst makes, each answered one byte and
/// closed: what they leave in the process is there before the burst too.
async fn quiet_round(proxy: SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..FLOWS {
            let (mut stream, _) = listener.accept().await.expect("a connection");
            let mut byte = [0];
            stream.read_exact(&mut byte).await.expect("a byte");
            stream.write_all(&byte).await.expect("its answer");
            held.push(stream);
        }
        held
    });
    let mut clients = Vec::new();
    for _ in 0..FLOWS {
        let mut stream = connect(proxy, target).await;
        stream.write_all(&[7]).await.expect("a byte");
        let mut byte = [0];
        stream.read_exact(&mut byte).await.expect("its answer");
        clients.push(stream);
    }
    drop(server.await.expect("the quiet server"));
    drop(clients);
}

/// The burst: every direction of every flow sends until nothing moves any
/// more, each holding the buffer its reads grew into, and only then do the
/// readers start. The two ends read into `buffers`, which were there before
/// the burst and are there after it.
async fn burst(proxy: SocketAddr, buffers: &mut Vec<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let (open, gate) = watch::channel(false);
    let sent = Arc::new(AtomicU64::new(0));
    let far = buffers.split_off(FLOWS);
    let server = tokio::spawn(serve(listener, far, gate.clone(), Arc::clone(&sent)));
    let mut clients = JoinSet::new();
    while let Some(buffer) = buffers.pop() {
        let stream = connect(proxy, target).await;
        clients.spawn(carry(stream, gate.clone(), Arc::clone(&sent), buffer));
    }

    let mut before = u64::MAX;
    let mut still = 0;
    while still < 5 {
        sleep(Duration::from_millis(100)).await;
        let now = sent.load(Ordering::Relaxed);
        still = if now == before { still + 1 } else { 0 };
        before = now;
    }
    assert!(
        before < (2 * FLOWS * BYTES) as u64,
        "no direction can finish before its reader starts"
    );
    open.send(true).expect("readers wait for the gate");

    buffers.extend(carry_all(&mut clients).await);
    buffers.extend(server.await.expect("the far ends"));
}

async fn run() {
    let Some(_) = charged_memory() else {
        eprintln!("this target has no figure to measure");
        return;
    };
    // A direction that ends first leaves the other the time a slow machine
    // needs: the test is about buffers, not about half-closed connections.
    let config = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
            "settings": {"auth": "noauth"}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        "policy": {"levels": {"0": {"uplinkOnly": 30, "downlinkOnly": 30}}}
    });
    let config = parse_xray_json(&config.to_string()).unwrap().config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let proxy = core.inbound_addr(Some("socks")).unwrap();

    // What the two ends of the flows read into, written to already.
    let mut buffers = vec![vec![1u8; CHUNK.len()]; 2 * FLOWS];
    timeout(STEP, quiet_round(proxy))
        .await
        .expect("a quiet round");
    sleep(Duration::from_secs(1)).await;
    let before = charged_memory().expect("measured above");

    timeout(STEP, burst(proxy, &mut buffers))
        .await
        .expect("the burst");
    assert_eq!(buffers.len(), 2 * FLOWS);
    let after_burst = charged_memory().expect("measured above");
    assert!(
        after_burst.saturating_sub(before) > 2 * MAY_STAY,
        "the burst took {} KiB, which is not the buffers of {} directions",
        after_burst.saturating_sub(before) / 1024,
        2 * FLOWS,
    );

    let deadline = Instant::now() + WAIT_FOR_RETURN;
    let mut stays = after_burst.saturating_sub(before);
    let mut waited = 0;
    while stays > MAY_STAY && Instant::now() < deadline {
        sleep(Duration::from_secs(1)).await;
        waited += 1;
        stays = charged_memory()
            .expect("measured above")
            .saturating_sub(before);
    }
    eprintln!(
        "relay_pool_footprint before_kib={} after_burst_kib={} stays_kib={} waited_s={waited}",
        before / 1024,
        after_burst / 1024,
        stays / 1024,
    );
    core.stop().await.unwrap();
    assert!(
        stays <= MAY_STAY,
        "{} KiB of the burst is still charged to the process {} s after it ended; \
         it may leave {} KiB",
        stays / 1024,
        WAIT_FOR_RETURN.as_secs(),
        MAY_STAY / 1024,
    );
}

#[test]
fn a_burst_of_bulk_flows_does_not_stay_in_the_footprint() {
    // On Linux a download to a TCP socket is spliced in the kernel and
    // borrows nothing. Copied there as everywhere else, both directions of a
    // flow hold a buffer. Set before any thread that could read it exists.
    #[cfg(target_os = "linux")]
    std::env::set_var("XRAY_BUF_SPLICE", "disable");
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(run());
}
