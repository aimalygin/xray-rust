//! What a TCP flow that carried bulk leaves charged to the process while it
//! stays open, and after it has closed.
//!
//! A flow through the stack has a receive ring and a send ring of up to
//! [`FlowLimits::tcp_buffer`] bytes, and two pipes between its application
//! and the stack. Sized at their largest from the first byte and kept until
//! the flow closed, as they once were, they are what one upload costs a
//! long-lived connection for the rest of its life: 4.8 MiB of this test's
//! burst stayed charged for as long as its flows were open, where 0.3 MiB
//! does now. The test uploads through
//! one flow in each of [`STACKS`] stacks with the desktop limits, to a far
//! end that reads nothing until every upload has stopped, so that each send
//! ring holds all it may: 1 MiB. Then the far end reads, the flows stay open
//! and say nothing, and the test waits for the process to hold no more than
//! [`MAY_STAY`] beyond what it held before them. It closes them and looks
//! once more.
//!
//! What it measures is the memory the system charges the process for, not
//! what an allocator reports: `phys_footprint` on macOS, which is the figure
//! an iOS extension is limited by, and the resident anonymous memory on
//! Linux. Besides the flows' own buffers that figure holds the far ends of
//! the stacks' packets, which this test is itself: their sockets' buffers
//! are written to before the first measurement, so what a transfer puts in
//! them is not new to the process, and their queues hold packets only while
//! those cross. The test is alone in its binary and runs on one thread, so
//! nothing else moves the figure; `--nocapture` prints it.

use bytes::{Bytes, BytesMut};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, time::sleep};
use xray_wireguard::{FlowLimits, Netstack, NetstackPackets, TcpStream};

/// Stacks, each with one flow that uploads. Flows of one stack share its
/// send budget, so their rings together are no larger than one flow's.
const STACKS: usize = 4;
/// What each flow uploads: more than its send ring, the far end's window and
/// its pipe hold together, so that it cannot finish before the far end
/// reads.
const BYTES: usize = 3 * 1024 * 1024;
/// What the process may hold once the flows are quiet beyond what it held
/// before them: what the allocator keeps of the packets that crossed. The
/// send rings of the burst are 4 MiB.
const MAY_STAY: u64 = 1536 * 1024;
/// How long the memory has to go. It goes within ten seconds.
const WAIT_FOR_RETURN: Duration = Duration::from_secs(25);
const STEP: Duration = Duration::from_secs(60);

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
const REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 80);
const MTU: u16 = 1280;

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

/// A far end's device: what arrived waits in `rx`, what it sends in `tx`.
#[derive(Default)]
struct Wire {
    rx: VecDeque<Bytes>,
    tx: VecDeque<Bytes>,
}
struct WireRx(Bytes);
struct WireTx<'a>(&'a mut VecDeque<Bytes>);
impl Device for Wire {
    type RxToken<'a> = WireRx;
    type TxToken<'a> = WireTx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((WireRx(packet), WireTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(WireTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = usize::from(MTU);
        caps
    }
}
impl RxToken for WireRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for WireTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = BytesMut::zeroed(len);
        let result = f(&mut bytes);
        self.0.push_back(bytes.freeze());
        result
    }
}

/// What the far ends share with the test.
#[derive(Default)]
struct Far {
    /// Whether they read what arrives. While they do not, a flow fills
    /// their window and then its own send ring.
    reading: AtomicBool,
    /// The bytes they have read.
    received: AtomicU64,
}

/// The far end of one stack's packets: a socket that listens at [`REMOTE`],
/// counts what it reads and discards it, and listens again once its flow is
/// gone.
fn far_end(packets: NetstackPackets, far: Arc<Far>) -> tokio::task::JoinHandle<()> {
    let NetstackPackets {
        mut outgoing,
        incoming,
    } = packets;
    tokio::spawn(async move {
        let IpAddr::V4(address) = REMOTE.ip() else {
            unreachable!("the far end is on IPv4");
        };
        let mut wire = Wire::default();
        let mut interface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut wire, Instant::ZERO);
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(address.into(), 32)).unwrap());
        interface
            .routes_mut()
            .add_default_ipv4_route(address)
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        // Written to already: what a transfer puts there is not new to the
        // process.
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0xff; 256 * 1024]),
            tcp::SocketBuffer::new(vec![0xff; 4 * 1024]),
        );
        socket.listen(REMOTE.port()).unwrap();
        let handle = sockets.add(socket);
        let start = std::time::Instant::now();
        loop {
            let now = Instant::from_millis(start.elapsed().as_millis() as i64);
            interface.poll(now, &mut wire, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            while far.reading.load(Ordering::Relaxed) && socket.can_recv() {
                let read = socket.recv(|bytes| (bytes.len(), bytes.len())).unwrap();
                far.received.fetch_add(read as u64, Ordering::Relaxed);
            }
            if socket.state() == tcp::State::CloseWait {
                socket.close();
            }
            if socket.state() == tcp::State::Closed {
                socket.listen(REMOTE.port()).unwrap();
            }
            interface.poll(now, &mut wire, &mut sockets);
            let delay = interface
                .poll_delay(now, &sockets)
                .map_or(Duration::from_millis(20), |delay| {
                    Duration::from_millis(delay.total_millis())
                })
                .min(Duration::from_millis(20));
            tokio::select! {
                packet = outgoing.recv() => match packet {
                    Some(packet) => wire.rx.push_back(packet),
                    None => return,
                },
                // Answers wait here rather than in a send: the stack reads
                // none while its own queue is full.
                permit = incoming.reserve(), if !wire.tx.is_empty() => match permit {
                    Ok(permit) => permit.send(wire.tx.pop_front().unwrap()),
                    Err(_) => return,
                },
                () = sleep(delay) => {}
            }
            while let Ok(packet) = outgoing.try_recv() {
                wire.rx.push_back(packet);
            }
            while !wire.tx.is_empty() {
                let Ok(permit) = incoming.try_reserve() else {
                    break;
                };
                permit.send(wire.tx.pop_front().unwrap());
            }
        }
    })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(STEP, async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never came: {what}"));
}

/// What the process is charged beyond `before` once that is [`MAY_STAY`] at
/// most, or after [`WAIT_FOR_RETURN`], and the seconds it took.
async fn settled(before: u64) -> (u64, u64) {
    let deadline = tokio::time::Instant::now() + WAIT_FOR_RETURN;
    let mut waited = 0;
    loop {
        let stays = charged_memory()
            .expect("measured before")
            .saturating_sub(before);
        if stays <= MAY_STAY || tokio::time::Instant::now() >= deadline {
            return (stays, waited);
        }
        sleep(Duration::from_secs(1)).await;
        waited += 1;
    }
}

#[tokio::test]
async fn flows_that_carried_bulk_do_not_stay_in_the_footprint() {
    let Some(_) = charged_memory() else {
        eprintln!("this target has no figure to measure");
        return;
    };
    let limits = FlowLimits::DESKTOP;
    let far = Arc::new(Far::default());
    far.reading.store(true, Ordering::Relaxed);
    let mut stacks = Vec::new();
    let mut far_ends = Vec::new();
    for _ in 0..STACKS {
        let (stack, packets) =
            Netstack::start_with_limits(vec![IpAddr::V4(LOCAL)], MTU, limits).unwrap();
        far_ends.push(far_end(packets, Arc::clone(&far)));
        stacks.push(stack);
    }

    // A flow in each stack with one small request: what that leaves in the
    // process is there before the burst too.
    let mut quiet = Vec::new();
    for stack in &stacks {
        let mut flow = stack.connect(REMOTE).await.expect("a quiet flow");
        flow.write_all(&CHUNK[..1024]).await.expect("a request");
        quiet.push(flow);
    }
    until("the far ends have the requests", || {
        far.received.load(Ordering::Relaxed) == (STACKS * 1024) as u64
    })
    .await;
    drop(quiet);
    until("the quiet flows are gone", || {
        stacks
            .iter()
            .all(|stack| stack.available_tcp_slots() == limits.tcp())
    })
    .await;
    sleep(Duration::from_secs(1)).await;
    far.received.store(0, Ordering::Relaxed);
    far.reading.store(false, Ordering::Relaxed);
    let before = charged_memory().expect("measured above");

    // The burst: every flow writes until nothing moves any more, its send
    // ring full, and only then do the far ends read.
    let sent = Arc::new(AtomicU64::new(0));
    let mut uploads = tokio::task::JoinSet::new();
    for stack in &stacks {
        let mut flow: TcpStream = stack.connect(REMOTE).await.expect("a flow");
        let sent = Arc::clone(&sent);
        uploads.spawn(async move {
            for _ in 0..BYTES / CHUNK.len() {
                flow.write_all(&CHUNK).await.expect("a write");
                sent.fetch_add(CHUNK.len() as u64, Ordering::Relaxed);
            }
            flow
        });
    }
    let (mut last, mut still) = (u64::MAX, 0);
    while still < 5 {
        sleep(Duration::from_millis(100)).await;
        let now = sent.load(Ordering::Relaxed);
        still = if now == last { still + 1 } else { 0 };
        last = now;
    }
    assert!(
        last < (STACKS * BYTES) as u64,
        "no upload can finish before the far end reads"
    );
    let burst = charged_memory()
        .expect("measured above")
        .saturating_sub(before);
    assert!(
        burst > 2 * MAY_STAY,
        "the burst took {} KiB, which is not {STACKS} full send rings",
        burst / 1024,
    );
    far.reading.store(true, Ordering::Relaxed);
    let mut flows = Vec::new();
    while let Some(flow) = tokio::time::timeout(STEP, uploads.join_next())
        .await
        .expect("the uploads")
    {
        flows.push(flow.expect("an upload"));
    }
    until("the far ends have every byte", || {
        far.received.load(Ordering::Relaxed) == (STACKS * BYTES) as u64
    })
    .await;

    // The flows stay open and say nothing.
    let (open, waited_open) = settled(before).await;
    // They are whole: each sends once more, from a ring it did not have a
    // moment ago.
    far.received.store(0, Ordering::Relaxed);
    for flow in &mut flows {
        flow.write_all(&CHUNK[..1024])
            .await
            .expect("a late request");
    }
    until("the far ends have the late requests", || {
        far.received.load(Ordering::Relaxed) == (STACKS * 1024) as u64
    })
    .await;

    drop(flows);
    until("the flows are gone", || {
        stacks
            .iter()
            .all(|stack| stack.available_tcp_slots() == limits.tcp())
    })
    .await;
    let (closed, waited_closed) = settled(before).await;
    eprintln!(
        "flow_memory before_kib={} burst_kib={} open_kib={} waited_open_s={waited_open} \
         closed_kib={} waited_closed_s={waited_closed}",
        before / 1024,
        burst / 1024,
        open / 1024,
        closed / 1024,
    );
    for stack in &stacks {
        stack.shutdown().await;
    }
    for far_end in far_ends {
        far_end.abort();
    }
    assert!(
        open <= MAY_STAY,
        "{} KiB of the burst is still charged to the process {} s after it ended, with its \
         flows open; it may leave {} KiB",
        open / 1024,
        WAIT_FOR_RETURN.as_secs(),
        MAY_STAY / 1024,
    );
    assert!(
        closed <= MAY_STAY,
        "{} KiB of the burst is still charged to the process {} s after its flows closed; \
         it may leave {} KiB",
        closed / 1024,
        WAIT_FOR_RETURN.as_secs(),
        MAY_STAY / 1024,
    );
}
