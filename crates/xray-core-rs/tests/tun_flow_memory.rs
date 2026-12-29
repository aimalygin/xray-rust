//! Heap the TUN runtime keeps for each idle TCP flow and each open UDP flow.
//!
//! A counting allocator tracks the bytes live on the heap. Each test opens a
//! number of TCP flows through the TUN to a loopback server, lets them go
//! idle, and divides the heap the runtime gained by the number of flows. The
//! client stack and the server sockets are set up before the first sample, so
//! what remains is the runtime's share: the smoltcp socket, the bridge task
//! and its buffers, and the outbound stream. One test exchanges a few bytes
//! on each flow, so its socket buffers have grown; another sends nothing
//! either way, so they have not; a third exchanges bytes and then waits until
//! the runtime has given back the send buffers of the quiet flows. Two more
//! have the server finish its response on every flow while the application
//! keeps its side open, and measure the flows while the runtime still relays
//! their uploads and after `uplinkOnly` has ended them. One more
//! opens UDP flows through the same TUN to a loopback echo server and keeps
//! them open, and another sends DNS queries the TUN routes to a `dns`
//! outbound and measures the route choices the runtime keeps for them. One
//! measures the queries that wait for a place in that outbound. The tests
//! measure one at a time.
//!
//! The measurement is printed with `--nocapture`:
//!
//! ```text
//! cargo test --release -p xray-core-rs --test tun_flow_memory -- --nocapture
//! ```
//!
//! `TUN_MEMORY_PROFILE` selects `low-memory` (the default), `mobile` or
//! `desktop`, and `TUN_MEMORY_FLOWS` the number of flows. An ignored
//! companion measures one flow's bulk download through the same path, which
//! the read buffers are on:
//!
//! ```text
//! cargo test --release -p xray-core-rs --test tun_flow_memory -- --ignored --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket,
    UdpRepr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::time::{sleep, Duration, Instant as TokioInstant};
use xray_config::parse_xray_json;
use xray_core_rs::{Core, TunRuntimeOptions, TunRuntimeProfile};
use xray_tun::{TunEndpoint, TunError};

struct CountingAllocator;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

// SAFETY: every method forwards to `System` unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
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

/// Held by a test while it measures, so another's allocations do not count.
static MEASURING: Mutex<()> = Mutex::new(());

struct ClientDevice {
    inbound: VecDeque<Bytes>,
    outbound: VecDeque<Bytes>,
}

impl Device for ClientDevice {
    type RxToken<'a>
        = ClientRx
    where
        Self: 'a;
    type TxToken<'a>
        = ClientTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((
            ClientRx(packet),
            ClientTx {
                outbound: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(ClientTx {
            outbound: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1500;
        capabilities
    }
}

struct ClientRx(Bytes);

impl RxToken for ClientRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ClientTx<'a> {
    outbound: &'a mut VecDeque<Bytes>,
}

impl TxToken for ClientTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.outbound.push_back(Bytes::from(packet));
        result
    }
}

/// The app side of the TUN: one smoltcp stack holding every flow's socket.
struct Client {
    iface: Interface,
    device: ClientDevice,
    sockets: SocketSet<'static>,
    flows: Vec<SocketHandle>,
}

impl Client {
    fn new(flows: usize, buffer_size: usize) -> Self {
        let mut device = ClientDevice {
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x6d65_6d6f_7279;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 10, 0, 2), 24))
                .unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 10, 0, 1))
            .unwrap();
        let mut sockets = SocketSet::new(Vec::with_capacity(flows));
        let flows = (0..flows)
            .map(|_| {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; buffer_size]),
                    tcp::SocketBuffer::new(vec![0; buffer_size]),
                );
                socket.set_congestion_control(tcp::CongestionControl::None);
                sockets.add(socket)
            })
            .collect();
        Self {
            iface,
            device,
            sockets,
            flows,
        }
    }

    fn poll(&mut self) {
        self.iface
            .poll(Instant::now(), &mut self.device, &mut self.sockets);
    }

    async fn pump(&mut self, tun: &TunEndpoint) {
        self.poll();
        while let Some(packet) = self.device.outbound.pop_front() {
            // A full queue drops the packet, as an interface would.
            match tun.push_inbound(packet).await {
                Ok(()) | Err(TunError::QueueFull) => {}
                Err(error) => panic!("TUN push failed: {error}"),
            }
        }
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            self.device.inbound.push_back(packet);
        }
        self.poll();
    }

    fn socket(&mut self, index: usize) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.flows[index])
    }
}

/// What the flows of a measurement carry before they go idle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Traffic {
    /// A four-byte request and a four-byte reply.
    Exchange,
    /// Nothing either way: the flow is opened and stays silent.
    Silent,
}

/// Accepts every flow and keeps the connection open until the test ends,
/// answering its request with a short reply under [`Traffic::Exchange`].
async fn spawn_server(
    traffic: Traffic,
    release: Arc<Notify>,
    accepted: Arc<AtomicUsize>,
) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                if traffic == Traffic::Exchange {
                    let mut request = [0; 4];
                    if stream.read_exact(&mut request).await.is_err() {
                        return;
                    }
                    let _ = stream.write_all(b"pong").await;
                }
                release.notified().await;
                drop(stream);
            });
        }
    });
    addr
}

fn profile_from_env() -> (TunRuntimeProfile, &'static str) {
    match std::env::var("TUN_MEMORY_PROFILE").as_deref() {
        Ok("mobile") => (TunRuntimeProfile::Mobile, "mobile"),
        Ok("desktop") => (TunRuntimeProfile::Desktop, "desktop"),
        _ => (TunRuntimeProfile::LowMemory, "low-memory"),
    }
}

/// Upper bound the runtime's heap per idle TCP flow is held to. It measured
/// 146 KiB in a release build while every flow kept a 64 KiB download
/// buffer, 80.5 KiB without it while the flow's task was as large as the
/// open that made it (10.2 KiB), and 72.5 KiB (71.7 on Linux) since the task
/// is the relay (2.3 KiB). 64 KiB of it are the smoltcp socket's receive and
/// send buffers; about 1 KiB is this test's own, the server's task and
/// socket for the flow.
const IDLE_TCP_FLOW_HEAP_LIMIT: isize = 76 * 1024;

/// Upper bound for a flow that has carried nothing: its socket keeps the
/// 8 KiB receive buffer it starts with and has no send buffer. It measured
/// 24.1 KiB with the task as large as the open and measures 16.1 KiB (15.5
/// on Linux) with the relay alone; with the two full buffers it would be
/// about 72 KiB.
const SILENT_TCP_FLOW_HEAP_LIMIT: isize = 20 * 1024;

/// Upper bound for a flow that carried data and has then been quiet for a few
/// seconds: the runtime has given back its 32 KiB send buffer, and it keeps
/// its receive buffer, whose advertised window cannot be taken back. It
/// measured 48.0 KiB with the task as large as the open and measures 40.0 KiB
/// (39.2 on Linux) with the relay alone.
const QUIET_TCP_FLOW_HEAP_LIMIT: isize = 44 * 1024;

/// Longer than the runtime waits before it gives back a quiet flow's send
/// buffer.
const QUIET_WAIT: Duration = Duration::from_secs(7);

#[test]
fn idle_tun_tcp_flow_heap() {
    let per_flow = measure_idle_flows(Traffic::Exchange, "idle", Duration::ZERO);
    assert!(
        per_flow <= IDLE_TCP_FLOW_HEAP_LIMIT,
        "an idle TUN TCP flow holds {per_flow} bytes of heap"
    );
}

#[test]
fn silent_tun_tcp_flow_heap() {
    let per_flow = measure_idle_flows(Traffic::Silent, "silent", Duration::ZERO);
    assert!(
        per_flow <= SILENT_TCP_FLOW_HEAP_LIMIT,
        "a TUN TCP flow that carried nothing holds {per_flow} bytes of heap"
    );
}

#[test]
fn quiet_tun_tcp_flow_heap() {
    let per_flow = measure_idle_flows(Traffic::Exchange, "quiet", QUIET_WAIT);
    assert!(
        per_flow <= QUIET_TCP_FLOW_HEAP_LIMIT,
        "a TUN TCP flow quiet for {QUIET_WAIT:?} holds {per_flow} bytes of heap"
    );
}

/// Upper bound for a flow whose server has finished its response while the
/// application has not closed its side: the relay and the outbound connection
/// stay for the rest of the upload, so the flow holds what an idle one does.
/// It measures 72.5 KiB, 4.1 KiB more than the 68.4 KiB the flow held while
/// the server's FIN ended the relay at once.
const HALF_CLOSED_TCP_FLOW_HEAP_LIMIT: isize = 76 * 1024;

/// Upper bound for the same flow once `uplinkOnly` has ended it: the relay
/// and the outbound connection are gone, and the socket stays, as it did
/// from the server's FIN on before the upload outlived it, until the
/// application closes or the linger resets it. It measures 67.9 KiB.
const ENDED_HALF_CLOSED_TCP_FLOW_HEAP_LIMIT: isize = 71 * 1024;

#[test]
fn half_closed_tun_tcp_flow_heap() {
    // Long enough that no flow's upload ends while the others get there.
    let measured = measure_half_closed_flows(Some(30), Duration::ZERO, "half-closed");
    assert_eq!(
        (measured.relays, measured.closed_outbounds),
        (measured.flows, 0),
        "the flows are not relaying their uploads"
    );
    assert!(
        measured.per_flow <= HALF_CLOSED_TCP_FLOW_HEAP_LIMIT,
        "a half-closed TUN TCP flow holds {} bytes of heap",
        measured.per_flow
    );
}

#[test]
fn half_closed_tun_tcp_flow_heap_after_uplink_only() {
    // The default `uplinkOnly` is one second.
    let measured = measure_half_closed_flows(None, Duration::from_secs(3), "ended half-closed");
    assert_eq!(
        (measured.relays, measured.closed_outbounds),
        (0, measured.flows),
        "uplinkOnly did not end the flows"
    );
    assert!(
        measured.per_flow <= ENDED_HALF_CLOSED_TCP_FLOW_HEAP_LIMIT,
        "a TUN TCP flow that uplinkOnly ended holds {} bytes of heap",
        measured.per_flow
    );
}

/// Upper bound the runtime's heap per open UDP flow is held to. The bridge
/// task is most of it. The flow measured 76 KiB while the task held the
/// bridge's future twice, each copy with room for the largest outbound open
/// (Trojan's, 16 KiB, itself held twice under the handshake timeout); 41 KiB
/// with the bridge held once; and 14 KiB, in release and debug builds alike,
/// once the open is boxed only while it runs.
const OPEN_UDP_FLOW_HEAP_LIMIT: isize = 24 * 1024;

#[test]
fn open_tun_udp_flow_heap() {
    let per_flow = measure_open_udp_flows(Outbound::Freedom);
    assert!(
        per_flow <= OPEN_UDP_FLOW_HEAP_LIMIT,
        "an open TUN UDP flow holds {per_flow} bytes of heap"
    );
}

/// Upper bound for an open TUN UDP flow through a Shadowsocks outbound. It
/// measured 78.4 KiB while the session kept a 64 KiB receive buffer, and
/// 14.3 KiB, as a freedom flow does, with each datagram read on the stack of
/// the poll that receives it.
const OPEN_SHADOWSOCKS_UDP_FLOW_HEAP_LIMIT: isize = 24 * 1024;

#[test]
fn open_tun_udp_flow_heap_through_shadowsocks() {
    let per_flow = measure_open_udp_flows(Outbound::Shadowsocks);
    assert!(
        per_flow <= OPEN_SHADOWSOCKS_UDP_FLOW_HEAP_LIMIT,
        "an open TUN UDP flow through Shadowsocks holds {per_flow} bytes of heap"
    );
}

/// Upper bound for the heap one kept DNS route choice holds. For the tuple of
/// each UDP DNS query it routed to a `dns` outbound, the runtime remembers
/// which outbound that was until the tuple has been idle for the outbound's
/// `connIdle`, for as many tuples as the profile's UDP flow limit. A choice
/// measured 460 bytes in a hash table, which grows to four buckets a choice
/// while every query takes one out and puts one in, and 270 bytes in a tree.
const KEPT_DNS_ROUTE_CHOICE_HEAP_LIMIT: isize = 352;

/// Upper bound for what the choices leave once all have expired and a later
/// packet has had the loop forget them. It measured 2.6 KiB, as before the
/// first of them; the hash table kept its buckets for the life of the tunnel,
/// up to 47 KiB on `LowMemory` and 180 KiB on `Mobile`.
const EXPIRED_DNS_ROUTE_CHOICES_HEAP_LIMIT: isize = 8 * 1024;

#[test]
fn kept_tun_dns_route_choices_heap() {
    let (per_choice, expired) = measure_kept_dns_route_choices();
    assert!(
        per_choice <= KEPT_DNS_ROUTE_CHOICE_HEAP_LIMIT,
        "a kept DNS route choice holds {per_choice} bytes of heap"
    );
    assert!(
        expired <= EXPIRED_DNS_ROUTE_CHOICES_HEAP_LIMIT,
        "expired DNS route choices left {expired} bytes of heap"
    );
}

/// Heap the runtime gains per kept DNS route choice, with as many kept as the
/// profile admits, and the heap left of them after `connIdle` and one more
/// query. Four queries for each place in the table come from ports of their
/// own, so the table has filled and given up its earliest choices.
fn measure_kept_dns_route_choices() -> (isize, isize) {
    const CONN_IDLE: Duration = Duration::from_secs(2);
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (kept, per_choice, expired) = runtime.block_on(async move {
        let config = parse_xray_json(&format!(
            r#"{{
                "policy":{{"levels":{{"0":{{"connIdle":{}}}}}}},
                "inbounds":[{{"protocol":"tun"}}],
                "outbounds":[
                    {{"protocol":"freedom"}},
                    {{"protocol":"dns","tag":"dns-out",
                        "settings":{{"rules":[{{"action":"return","rCode":3}}]}}}}
                ],
                "routing":{{"rules":[{{"port":53,"outboundTag":"dns-out"}}]}}
            }}"#,
            CONN_IDLE.as_secs()
        ))
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let tun = core.tun();
        let resolver = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 53), 53);

        // One query first, so lazily created runtime state is in place
        // before the baseline.
        dns_round_trip(tun, 19999, resolver, 0).await;
        settle_udp(tun).await;

        let before = live_bytes();
        let kept = usize::try_from(tun.stats().await.udp_flow_limit).unwrap();
        for query in 0..4 * kept {
            dns_round_trip(tun, 20000 + query as u16, resolver, query as u16).await;
        }
        settle_udp(tun).await;
        let held = live_bytes() - before;

        // Nothing wakes the loop for the choices' end: the next packet does.
        sleep(CONN_IDLE + Duration::from_secs(1)).await;
        dns_round_trip(tun, 19999, resolver, 1).await;
        settle_udp(tun).await;
        let expired = live_bytes() - before;

        core.stop().await.unwrap();
        (kept, held / kept as isize, expired)
    });
    println!(
        "profile {profile_name}: {kept} kept DNS route choices, {per_choice} bytes of heap per choice; \
         {:.1} KiB ({expired} bytes) left once they expired",
        expired as f64 / 1024.0
    );
    (per_choice, expired)
}

/// Upper bound for the heap one DNS query holds while it waits for a place in
/// a `dns` outbound, its route choice and its entry among the connections
/// included. It measured 8.2 KiB while the waiting task had the room for the
/// exchange to come, and 4.6 KiB since that is allocated with the place.
const WAITING_DNS_QUERY_HEAP_LIMIT: isize = 6 * 1024;

#[test]
fn waiting_tun_dns_query_heap() {
    for action in ["hijack", "direct"] {
        let per_query = measure_waiting_dns_queries(action);
        assert!(
            per_query <= WAITING_DNS_QUERY_HEAP_LIMIT,
            "a waiting {action} DNS query holds {per_query} bytes of heap"
        );
    }
}

/// Heap the runtime gains per DNS query that waits in the queue of a `dns`
/// outbound, with as many of them as the TUN admits behind the ones that run.
/// The upstream holds every query until the heap is read.
fn measure_waiting_dns_queries(action: &str) -> isize {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let (profile, profile_name) = profile_from_env();
    let (running, waiting) = match profile {
        TunRuntimeProfile::Mobile => (16, 48),
        TunRuntimeProfile::Desktop => (32, 32),
        _ => (8, 24),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (per_running, per_waiting) = runtime.block_on(async move {
        let upstream = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let addr = upstream.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let (hold, mut held) = tokio::sync::watch::channel(false);
        let server = tokio::spawn({
            let asked = Arc::clone(&asked);
            async move {
                let mut queries = Vec::with_capacity(running);
                let mut buffer = [0; 512];
                loop {
                    let received = tokio::select! {
                        received = upstream.recv_from(&mut buffer) => Some(received.unwrap()),
                        _ = held.changed() => None,
                    };
                    if let Some((len, peer)) = received {
                        asked.fetch_add(1, Ordering::SeqCst);
                        buffer[2..4].copy_from_slice(&[0x81, 0x80]);
                        queries.push((buffer, len, peer));
                    }
                    if !*held.borrow() {
                        for (answer, len, peer) in queries.drain(..) {
                            upstream.send_to(&answer[..len], peer).await.unwrap();
                        }
                    }
                }
            }
        });
        let config = parse_xray_json(&format!(
            r#"{{
                "dns":{{"servers":[{{"address":"{ip}","port":{port}}}]}},
                "inbounds":[{{"protocol":"tun"}}],
                "outbounds":[
                    {{"protocol":"freedom"}},
                    {{"protocol":"dns","tag":"dns-out","settings":{{
                        "rewriteAddress":"{ip}","rewritePort":{port},
                        "rules":[{{"action":"{action}"}}]}}}}
                ],
                "routing":{{"rules":[{{"port":53,"outboundTag":"dns-out"}}]}}
            }}"#,
            ip = addr.ip(),
            port = addr.port(),
        ))
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let tun = core.tun();
        let resolver = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 53), 53);
        let push = |ids: std::ops::Range<u16>| async move {
            for id in ids {
                let query = dns_query(id, &format!("waiting-{id}"));
                tun.push_inbound(udp_packet(20000 + id, resolver, &query))
                    .await
                    .unwrap();
            }
        };

        // One query first, so lazily created runtime state is in place
        // before the baseline.
        dns_round_trip(tun, 19999, resolver, 0).await;
        settle_udp(tun).await;
        hold.send(true).unwrap();
        asked.store(0, Ordering::SeqCst);

        let before = live_bytes();
        push(0..running as u16).await;
        settle_udp(tun).await;
        let with_running = live_bytes();
        push(running as u16..(running + waiting) as u16).await;
        settle_udp(tun).await;
        let with_waiting = live_bytes();
        assert_eq!(
            asked.load(Ordering::SeqCst),
            running,
            "the queries past the places wait"
        );

        hold.send(false).unwrap();
        let mut answered = 0;
        while answered < running + waiting {
            let packet = tokio::time::timeout(Duration::from_secs(5), tun.poll_outbound())
                .await
                .expect("a waiting DNS query was not answered")
                .unwrap();
            let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
            if ip.next_header() == IpProtocol::Udp {
                assert_eq!(ip.payload()[8 + 3] & 0x0f, 0, "a waiting query failed");
                answered += 1;
            }
        }
        core.stop().await.unwrap();
        server.abort();
        (
            (with_running - before) / running as isize,
            (with_waiting - with_running) / waiting as isize,
        )
    });
    println!(
        "profile {profile_name}, {action}: {per_running} bytes of heap per running DNS query, \
         {per_waiting} per waiting one"
    );
    per_waiting
}

/// Sends an A query for `tun.test` from the app's `port` to `resolver` and
/// waits for its answer.
async fn dns_round_trip(tun: &TunEndpoint, port: u16, resolver: SocketAddrV4, id: u16) {
    tun.push_inbound(udp_packet(port, resolver, &dns_query(id, "tun")))
        .await
        .unwrap();
    loop {
        let packet = tokio::time::timeout(Duration::from_secs(10), tun.poll_outbound())
            .await
            .expect("the DNS query was not answered")
            .unwrap();
        let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
        if ip.next_header() == IpProtocol::Udp {
            assert_eq!(ip.payload().get(8..10), Some(&id.to_be_bytes()[..]));
            return;
        }
    }
}

/// Upper bound for the heap one app port holds while it talks to 64
/// destinations through freedom: one full-cone leg and its socket, and 63
/// joined destinations, each an entry in the runtime's table and a connection
/// the host lists, about 1.2 KiB each. It measured 90 KiB; as 64 flows of
/// their own the destinations held 924 KiB and 64 sockets.
const ONE_PORT_DESTINATIONS_HEAP_LIMIT: isize = 112 * 1024;

/// Upper bound for the heap one app port holds after it sprayed 1,000
/// destinations through freedom: one leg and its socket, and as many joined
/// destinations as the profile's UDP flow limit admits, 128 on `LowMemory`,
/// whose tables grow to 256 buckets as entries are evicted and added. It
/// measured 232 KiB; as flows of their own the base held 1,843 KiB.
const ONE_PORT_SPRAY_HEAP_LIMIT: isize = 288 * 1024;

#[test]
fn one_port_to_64_destinations_heap() {
    let (heap, peers, tasks) = measure_one_port_destinations(64, 64);
    assert_eq!(peers, 1, "the destinations saw {peers} sockets");
    // The first port's flow and this port's leg.
    assert_eq!(tasks, 2);
    assert!(
        heap <= ONE_PORT_DESTINATIONS_HEAP_LIMIT,
        "one port to 64 destinations holds {heap} bytes of heap"
    );
}

#[test]
fn one_port_spraying_1000_destinations_keeps_one_leg() {
    let (heap, peers, tasks) = measure_one_port_destinations(1000, 8);
    assert_eq!(peers, 1, "the destinations saw {peers} sockets");
    // This port's leg; the first port's flow may have been evicted for the
    // spray, as under the base.
    assert!(tasks <= 2, "{tasks} UDP tasks");
    assert!(
        heap <= ONE_PORT_SPRAY_HEAP_LIMIT,
        "one port spraying 1000 destinations holds {heap} bytes of heap"
    );
}

/// Heap the runtime gains while one app port sends a datagram to each of
/// `destinations` loopback ports through freedom, `echoing` of them echo
/// servers, the first and the last sent to; returns it with the number of
/// sockets the echo servers heard from and the TUN's UDP tasks.
fn measure_one_port_destinations(destinations: usize, echoing: usize) -> (isize, usize, u64) {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (heap, peers, tasks) = runtime.block_on(async move {
        let peers = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let mut echoes = Vec::new();
        let mut targets = Vec::new();
        for _ in 0..echoing {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let SocketAddr::V4(target) = server.local_addr().unwrap() else {
                unreachable!()
            };
            targets.push(target);
            let peers = Arc::clone(&peers);
            echoes.push(tokio::spawn(async move {
                let mut buffer = [0; 2048];
                while let Ok((read, peer)) = server.recv_from(&mut buffer).await {
                    peers.lock().unwrap().insert(peer);
                    let _ = server.send_to(&buffer[..read], peer).await;
                }
            }));
        }
        // Ports nothing listens on: free when drawn, and the datagrams sent
        // there are dropped.
        let mut silent = Vec::new();
        for _ in echoing..destinations {
            let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let SocketAddr::V4(target) = probe.local_addr().unwrap() else {
                unreachable!()
            };
            silent.push(target);
        }
        let config = parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let tun = core.tun();
        // Another port first, so lazily created runtime state is in place
        // before the baseline.
        exchange_udp(tun, targets[0], 0..1).await;
        settle_udp(tun).await;

        let before = live_bytes();
        let port = 50000;
        let (first, rest) = targets.split_first().unwrap();
        exchange_one_port(tun, port, &[*first]).await;
        let half = rest.len() / 2;
        exchange_one_port(tun, port, &rest[..half]).await;
        for chunk in silent.chunks(16) {
            for target in chunk {
                tun.push_inbound(udp_packet(port, *target, b"ping"))
                    .await
                    .unwrap();
            }
            settle_udp(tun).await;
        }
        exchange_one_port(tun, port, &rest[half..]).await;
        exchange_one_port(tun, port, &[*first]).await;
        settle_udp(tun).await;
        let after = live_bytes();
        let tasks = core.tun().stats().await.active_udp_flows;
        core.stop().await.unwrap();
        for echo in echoes {
            echo.abort();
        }
        // The first port's own socket is not this port's.
        let peers = peers.lock().unwrap().len() - 1;
        (after - before, peers, tasks)
    });
    println!(
        "profile {profile_name}: one port to {destinations} destinations, {:.1} KiB of heap, \
         {peers} sockets, {tasks} UDP tasks",
        heap as f64 / 1024.0
    );
    (heap, peers, tasks)
}

/// Sends a datagram from app port `port` to each of `targets` and waits
/// until each is echoed back.
async fn exchange_one_port(tun: &TunEndpoint, port: u16, targets: &[SocketAddrV4]) {
    for target in targets {
        tun.push_inbound(udp_packet(port, *target, b"ping"))
            .await
            .unwrap();
    }
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    let mut replies = 0;
    while replies < targets.len() {
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
            if ip.next_header() == IpProtocol::Udp {
                replies += 1;
            }
        }
        assert!(
            TokioInstant::now() < deadline,
            "{replies} of {} destinations answered",
            targets.len()
        );
        sleep(Duration::from_millis(1)).await;
    }
}

#[derive(Clone, Copy)]
enum Outbound {
    Freedom,
    Shadowsocks,
}

const SHADOWSOCKS_PASSWORD: &str = "synthetic-tun-memory";

/// Heap the runtime gains per UDP flow through `outbound`, once each flow has
/// carried one datagram each way and stays open. Through Shadowsocks the
/// echo server answers as a Shadowsocks server would, under the classic
/// AEAD method, whose packets read the same both ways.
fn measure_open_udp_flows(outbound: Outbound) -> isize {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let flows: usize = std::env::var("TUN_MEMORY_FLOWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(64);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let per_flow = runtime.block_on(async move {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(target) = server.local_addr().unwrap() else {
            unreachable!()
        };
        let decoded = Arc::new(AtomicUsize::new(0));
        let decoded_by_echo = Arc::clone(&decoded);
        let echo = tokio::spawn(async move {
            let mut buffer = [0; 2048];
            loop {
                let Ok((read, peer)) = server.recv_from(&mut buffer).await else {
                    return;
                };
                let reply = match outbound {
                    Outbound::Freedom => buffer[..read].to_vec(),
                    Outbound::Shadowsocks => {
                        let method =
                            xray_proxy::shadowsocks::Method::new("aes-128-gcm", SHADOWSOCKS_PASSWORD)
                                .unwrap();
                        let mut codec = xray_proxy::shadowsocks::UdpSession::new(&method).unwrap();
                        let Ok((target, payload)) = codec.decode(&buffer[..read]) else {
                            continue;
                        };
                        decoded_by_echo.fetch_add(1, Ordering::Relaxed);
                        codec.encode(&target, &payload).unwrap()
                    }
                };
                let _ = server.send_to(&reply, peer).await;
            }
        });
        let outbound_json = match outbound {
            Outbound::Freedom => r#"{"protocol":"freedom"}"#.to_owned(),
            Outbound::Shadowsocks => format!(
                r#"{{"protocol":"shadowsocks","settings":{{"address":"127.0.0.1","port":{},"method":"aes-128-gcm","password":"{SHADOWSOCKS_PASSWORD}"}}}}"#,
                target.port()
            ),
        };
        let config = parse_xray_json(&format!(
            r#"{{"inbounds":[{{"protocol":"tun"}}],"outbounds":[{outbound_json}]}}"#
        ))
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let tun = core.tun();

        // One flow first, so lazily created runtime state is in place before
        // the baseline.
        exchange_udp(tun, target, 0..1).await;
        settle_udp(tun).await;

        let before = live_bytes();
        for start in (1..flows).step_by(16) {
            exchange_udp(tun, target, start..(start + 16).min(flows)).await;
        }
        settle_udp(tun).await;
        let after = live_bytes();
        let stats = core.tun().stats().await;
        assert_eq!(stats.active_udp_flows, flows as u64, "{stats:?}");
        if matches!(outbound, Outbound::Shadowsocks) {
            // Every flow's datagram went through the Shadowsocks outbound.
            assert_eq!(decoded.load(Ordering::Relaxed), flows);
        }

        core.stop().await.unwrap();
        echo.abort();
        (after - before) / (flows as isize - 1)
    });
    println!(
        "profile {profile_name}: {flows} open TUN UDP flows, {:.1} KiB ({per_flow} bytes) of heap per flow",
        per_flow as f64 / 1024.0
    );
    per_flow
}

/// Opens one UDP flow per index, from its own client port, and waits until
/// each has its echo back.
async fn exchange_udp(tun: &TunEndpoint, target: SocketAddrV4, flows: std::ops::Range<usize>) {
    for index in flows.clone() {
        let packet = udp_packet(40000 + index as u16, target, b"ping");
        tun.push_inbound(packet).await.unwrap();
    }
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    let mut replies = 0;
    while replies < flows.len() {
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
            if ip.next_header() == IpProtocol::Udp {
                replies += 1;
            }
        }
        assert!(
            TokioInstant::now() < deadline,
            "{replies} of {} UDP flows were answered",
            flows.len()
        );
        sleep(Duration::from_millis(1)).await;
    }
}

/// Lets the runtime's bookkeeping finish, draining whatever the TUN sends.
async fn settle_udp(tun: &TunEndpoint) {
    for _ in 0..50 {
        while tun.try_poll_outbound().await.unwrap().is_some() {}
        sleep(Duration::from_millis(2)).await;
    }
}

/// An A query for `label` under `test`.
fn dns_query(id: u16, label: &str) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.push(label.len() as u8);
    query.extend_from_slice(label.as_bytes());
    query.extend_from_slice(b"\x04test\x00\x00\x01\x00\x01");
    query
}

/// An IPv4 UDP datagram from the app at 10.10.0.2 to `target`.
fn udp_packet(source_port: u16, target: SocketAddrV4, payload: &[u8]) -> Bytes {
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: source_port,
        dst_port: target.port(),
    };
    let ip = Ipv4Repr {
        src_addr: Ipv4Address::new(10, 10, 0, 2),
        dst_addr: *target.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
    ip.emit(&mut packet, &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &checksums,
    );
    Bytes::from(buffer)
}

/// Heap the runtime gains per flow, for flows that carried `traffic` and then
/// waited `quiet` with nothing to send.
fn measure_idle_flows(traffic: Traffic, label: &str, quiet: Duration) -> isize {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let flows: usize = std::env::var("TUN_MEMORY_FLOWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(64);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let per_flow = runtime.block_on(async move {
        let release = Arc::new(Notify::new());
        let accepted = Arc::new(AtomicUsize::new(0));
        let server = spawn_server(traffic, Arc::clone(&release), Arc::clone(&accepted)).await;
        let config = parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let mut client = Client::new(flows, 4096);
        let SocketAddr::V4(target) = server else {
            unreachable!()
        };

        // One flow first, so lazily created runtime state (the flow tables,
        // the outbound's resolver, tokio's I/O driver slabs) is in place
        // before the baseline.
        let tun = core.tun();
        open_flows(&mut client, tun, target, 0..1, traffic, &accepted).await;
        settle(&mut client, tun).await;

        let before = live_bytes();
        // In batches below every profile's limit on flows waiting for their
        // outbound.
        for start in (1..flows).step_by(16) {
            let batch = start..(start + 16).min(flows);
            open_flows(&mut client, tun, target, batch, traffic, &accepted).await;
        }
        settle(&mut client, core.tun()).await;
        let quiet_until = TokioInstant::now() + quiet;
        while TokioInstant::now() < quiet_until {
            settle(&mut client, core.tun()).await;
        }
        let after = live_bytes();
        let stats = core.tun().stats().await;
        assert_eq!(stats.active_tcp_flows, flows as u64, "{stats:?}");

        release.notify_waiters();
        core.stop().await.unwrap();
        (after - before) / (flows as isize - 1)
    });
    println!(
        "profile {profile_name}: {flows} {label} TUN TCP flows, {:.1} KiB of heap per flow",
        per_flow as f64 / 1024.0
    );
    per_flow
}

/// Opens `flows` and lets them carry `traffic`.
async fn open_flows(
    client: &mut Client,
    tun: &TunEndpoint,
    target: SocketAddrV4,
    flows: std::ops::Range<usize>,
    traffic: Traffic,
    accepted: &AtomicUsize,
) {
    for index in flows.clone() {
        let context = client.iface.context();
        let handle = client.flows[index];
        client
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(context, (*target.ip(), target.port()), 40000 + index as u16)
            .unwrap();
    }
    match traffic {
        Traffic::Exchange => exchange(client, tun, flows).await,
        Traffic::Silent => establish(client, tun, flows, accepted).await,
    }
}

/// Sends each flow's request and waits for its reply.
async fn exchange(client: &mut Client, tun: &TunEndpoint, flows: std::ops::Range<usize>) {
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    let mut sent = vec![false; flows.len()];
    let mut replied = vec![false; flows.len()];
    while replied.iter().any(|done| !done) {
        client.pump(tun).await;
        for (slot, index) in flows.clone().enumerate() {
            let socket = client.socket(index);
            if !sent[slot] && socket.may_send() {
                socket.send_slice(b"ping").unwrap();
                sent[slot] = true;
            }
            if socket.can_recv() {
                let mut reply = [0; 4];
                let read = socket.recv_slice(&mut reply).unwrap();
                assert_eq!(&reply[..read], &b"pong"[..read]);
                replied[slot] = true;
            }
        }
        assert!(
            TokioInstant::now() < deadline,
            "flows did not complete their exchange"
        );
        sleep(Duration::from_millis(1)).await;
    }
}

/// Waits until each flow is established and its outbound connected to the
/// server, without sending anything.
async fn establish(
    client: &mut Client,
    tun: &TunEndpoint,
    flows: std::ops::Range<usize>,
    accepted: &AtomicUsize,
) {
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    loop {
        client.pump(tun).await;
        let established = flows
            .clone()
            .all(|index| client.socket(index).state() == tcp::State::Established);
        if established && accepted.load(Ordering::SeqCst) >= flows.end {
            return;
        }
        assert!(TokioInstant::now() < deadline, "flows were not established");
        sleep(Duration::from_millis(1)).await;
    }
}

/// Lets the acknowledgements and the runtime's bookkeeping finish.
async fn settle(client: &mut Client, tun: &TunEndpoint) {
    for _ in 0..50 {
        client.pump(tun).await;
        sleep(Duration::from_millis(2)).await;
    }
}

/// What [`measure_half_closed_flows`] found.
struct HalfClosed {
    flows: usize,
    /// Heap the runtime gained per flow.
    per_flow: isize,
    /// Connections the runtime still relays.
    relays: usize,
    /// Outbound connections the runtime has closed.
    closed_outbounds: usize,
}

/// Accepts every flow, answers its request, finishes its own side and keeps
/// the connection until the runtime ends its side, which `closed` counts.
async fn spawn_finishing_server(closed: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let closed = Arc::clone(&closed);
            tokio::spawn(async move {
                let mut request = [0; 4];
                if stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let _ = stream.write_all(b"pong").await;
                let _ = stream.shutdown().await;
                let mut upload = [0; 16];
                while matches!(stream.read(&mut upload).await, Ok(read) if read > 0) {}
                closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    addr
}

/// Heap the runtime holds per flow whose server has finished its response
/// and whose application keeps its side open, `wait` after the flows got
/// there, under the inbound's `uplink_only` seconds or the default.
fn measure_half_closed_flows(uplink_only: Option<u64>, wait: Duration, label: &str) -> HalfClosed {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let flows: usize = std::env::var("TUN_MEMORY_FLOWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(64);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let measured = runtime.block_on(async move {
        let closed = Arc::new(AtomicUsize::new(0));
        let server = spawn_finishing_server(Arc::clone(&closed)).await;
        let policy = uplink_only
            .map(|seconds| format!(r#""policy":{{"levels":{{"0":{{"uplinkOnly":{seconds}}}}}}},"#))
            .unwrap_or_default();
        let config = parse_xray_json(&format!(
            r#"{{{policy}"inbounds":[{{"protocol":"tun"}}],"outbounds":[{{"protocol":"freedom"}}]}}"#
        ))
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let mut client = Client::new(flows, 4096);
        let SocketAddr::V4(target) = server else {
            unreachable!()
        };

        // One flow first, as in `measure_idle_flows`, taken as far as the
        // others will be before the baseline.
        let tun = core.tun();
        half_close_flows(&mut client, tun, target, 0..1).await;
        settle_for(&mut client, tun, wait).await;

        let before = live_bytes();
        for start in (1..flows).step_by(16) {
            let batch = start..(start + 16).min(flows);
            half_close_flows(&mut client, tun, target, batch).await;
        }
        settle_for(&mut client, tun, wait).await;
        let after = live_bytes();
        let measured = HalfClosed {
            flows,
            per_flow: (after - before) / (flows as isize - 1),
            relays: core.connection_snapshot().connections.len(),
            closed_outbounds: closed.load(Ordering::SeqCst),
        };

        core.stop().await.unwrap();
        measured
    });
    println!(
        "profile {profile_name}: {flows} {label} TUN TCP flows, {:.1} KiB of heap per flow, \
         {} still relayed, {} outbound connections closed",
        measured.per_flow as f64 / 1024.0,
        measured.relays,
        measured.closed_outbounds,
    );
    measured
}

/// Opens `flows`, exchanges a request and a reply on each and waits for the
/// server's FIN. The client's side of every flow stays open.
async fn half_close_flows(
    client: &mut Client,
    tun: &TunEndpoint,
    target: SocketAddrV4,
    flows: std::ops::Range<usize>,
) {
    for index in flows.clone() {
        let context = client.iface.context();
        let handle = client.flows[index];
        client
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(context, (*target.ip(), target.port()), 40000 + index as u16)
            .unwrap();
    }
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    let mut sent = vec![false; flows.len()];
    let mut replied = vec![false; flows.len()];
    let mut finished = vec![false; flows.len()];
    while finished.iter().any(|done| !done) {
        client.pump(tun).await;
        for (slot, index) in flows.clone().enumerate() {
            let socket = client.socket(index);
            if !sent[slot] && socket.may_send() {
                socket.send_slice(b"ping").unwrap();
                sent[slot] = true;
            }
            if socket.can_recv() {
                let mut reply = [0; 4];
                let read = socket.recv_slice(&mut reply).unwrap();
                assert_eq!(&reply[..read], &b"pong"[..read]);
                replied[slot] = true;
            }
            finished[slot] = replied[slot] && socket.state() == tcp::State::CloseWait;
        }
        assert!(
            TokioInstant::now() < deadline,
            "flows did not get their server's FIN"
        );
        sleep(Duration::from_millis(1)).await;
    }
}

/// Lets the acknowledgements and the runtime's bookkeeping finish, for at
/// least `wait`.
async fn settle_for(client: &mut Client, tun: &TunEndpoint, wait: Duration) {
    let until = TokioInstant::now() + wait;
    settle(client, tun).await;
    while TokioInstant::now() < until {
        settle(client, tun).await;
    }
}

/// Bulk download through one TUN TCP flow: the remote read path's throughput.
/// `TUN_BENCH_BYTES` sets the size (256 MiB by default).
#[test]
#[ignore = "throughput measurement, run explicitly"]
fn tun_tcp_download_throughput() {
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let bytes: usize = std::env::var("TUN_BENCH_BYTES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(256 * 1024 * 1024);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let elapsed = runtime.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(target) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            let chunk = vec![0x5a; 64 * 1024];
            let mut left = bytes;
            while left > 0 {
                let take = left.min(chunk.len());
                stream.write_all(&chunk[..take]).await.unwrap();
                left -= take;
            }
            stream.shutdown().await.unwrap();
        });
        let config = parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let mut client = Client::new(1, 256 * 1024);
        let context = client.iface.context();
        let handle = client.flows[0];
        client
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(context, (*target.ip(), target.port()), 40000)
            .unwrap();
        let started = TokioInstant::now();
        let mut sent = false;
        let mut received = 0;
        let mut scratch = vec![0; 256 * 1024];
        while received < bytes {
            client.pump(core.tun()).await;
            let socket = client.socket(0);
            if !sent && socket.may_send() {
                socket.send_slice(b"ping").unwrap();
                sent = true;
            }
            let mut progressed = false;
            while socket.can_recv() {
                let read = socket.recv_slice(&mut scratch).unwrap();
                received += read;
                progressed |= read > 0;
            }
            assert!(
                !sent || received == bytes || socket.may_recv(),
                "the flow closed after {received} of {bytes} bytes"
            );
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "download stalled at {received} of {bytes} bytes"
            );
            if !progressed {
                tokio::task::yield_now().await;
            }
        }
        let elapsed = started.elapsed();
        core.stop().await.unwrap();
        elapsed
    });
    println!(
        "profile {profile_name}: {} MiB through one TUN TCP flow in {:.3} s, {:.1} MiB/s",
        bytes / (1024 * 1024),
        elapsed.as_secs_f64(),
        bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
    );
}

/// Instructions this process has retired.
#[cfg(target_os = "macos")]
fn retired_instructions() -> u64 {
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
    assert!(filled);
    // SAFETY: the call filled it.
    unsafe { info.assume_init() }.ri_instructions
}

/// Instructions per UDP round trip of one app port that talks to 200 echo
/// servers in turn through freedom, the whole process counted: what one leg
/// with 200 destinations costs against 200 flows. Run on two builds, and
/// twice on one for the control:
///
/// ```text
/// TUN_MEMORY_PROFILE=desktop cargo test --release -p xray-core-rs \
///   --test tun_flow_memory -- --ignored --nocapture round_robin
/// ```
#[cfg(target_os = "macos")]
#[test]
#[ignore = "instruction measurement, run explicitly"]
fn one_port_round_robin_over_200_peers_instructions() {
    const PEERS: usize = 200;
    const ROUNDS: usize = 50;
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let (profile, profile_name) = profile_from_env();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let per_trip = runtime.block_on(async move {
        let mut echoes = Vec::new();
        let mut targets = Vec::new();
        for _ in 0..PEERS {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let SocketAddr::V4(target) = server.local_addr().unwrap() else {
                unreachable!()
            };
            targets.push(target);
            echoes.push(tokio::spawn(async move {
                let mut buffer = [0; 2048];
                while let Ok((read, peer)) = server.recv_from(&mut buffer).await {
                    let _ = server.send_to(&buffer[..read], peer).await;
                }
            }));
        }
        let config = parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let mut core = Core::with_tun_runtime_options(
            config.config,
            TunRuntimeOptions {
                profile,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let tun = core.tun();
        exchange_one_port(tun, 50001, &targets).await;
        settle_udp(tun).await;
        let before = retired_instructions();
        for _ in 0..ROUNDS {
            for chunk in targets.chunks(20) {
                exchange_one_port(tun, 50001, chunk).await;
            }
        }
        let after = retired_instructions();
        core.stop().await.unwrap();
        for echo in echoes {
            echo.abort();
        }
        (after - before) / (PEERS * ROUNDS) as u64
    });
    println!(
        "profile {profile_name}: one port, {PEERS} peers in turn, {per_trip} instructions per round trip"
    );
}
