//! A burst of DNS queries that routing sends to a `dns` outbound.
//!
//! A phone asks for many names in one moment when its tunnel starts or its
//! network changes. The outbound runs a few of them at a time, by profile, and
//! the others wait for a place. They used to get SERVFAIL at once, which the
//! system resolver keeps for the name.

use super::*;
use std::collections::HashMap;

/// As many queries as the profile's TUN runs tasks for at once.
const LOW_MEMORY_BURST: u16 = 32;
const MOBILE_BURST: u16 = 64;
const UPSTREAM_DELAY: Duration = Duration::from_millis(50);

/// The `dns` outbound's settings under test. Both reach the same upstream:
/// Hijack as the managed `dns.servers`, Direct as the rewrite target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Hijack,
    Direct,
    DirectOverTcp,
}

/// A loopback DNS server that answers every query after [`UPSTREAM_DELAY`].
struct SlowDnsServer {
    addr: SocketAddr,
    /// The most queries it has held at once.
    peak: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl SlowDnsServer {
    async fn spawn() -> Self {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let addr = socket.local_addr().unwrap();
        let peak = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&peak);
        let task = tokio::spawn(async move {
            let held = Arc::new(AtomicUsize::new(0));
            let mut buffer = [0_u8; 1232];
            loop {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let mut response = buffer[..len].to_vec();
                response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                observed.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let (socket, held) = (Arc::clone(&socket), Arc::clone(&held));
                tokio::spawn(async move {
                    sleep(UPSTREAM_DELAY).await;
                    held.fetch_sub(1, Ordering::SeqCst);
                    socket.send_to(&response, peer).await.unwrap();
                });
            }
        });
        Self { addr, peak, task }
    }

    /// The same over TCP, one query at a time on each connection. `peak` is
    /// the number of connections.
    async fn spawn_tcp() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peak = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&peak);
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut message = vec![0; usize::from(len)];
                        stream.read_exact(&mut message).await.unwrap();
                        message[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                        sleep(UPSTREAM_DELAY / 5).await;
                        stream.write_u16(len).await.unwrap();
                        stream.write_all(&message).await.unwrap();
                    }
                });
            }
        });
        Self { addr, peak, task }
    }
}

impl Drop for SlowDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A TUN, a SOCKS and an HTTP inbound whose port-53 traffic goes to `dns-out`.
async fn start_core(policy: Policy, upstream: SocketAddr, profile: TunRuntimeProfile) -> Core {
    let settings = match policy {
        Policy::Hijack => serde_json::json!({}),
        Policy::Direct | Policy::DirectOverTcp => serde_json::json!({
            "rewriteNetwork": if policy == Policy::Direct { "udp" } else { "tcp" },
            "rewriteAddress": upstream.ip(),
            "rewritePort": upstream.port(),
            "rules": [{"action": "direct"}]
        }),
    };
    let config = serde_json::json!({
        "dns": {"servers": [{"address": upstream.ip(), "port": upstream.port()}]},
        "inbounds": [
            {"tag": "tun-in", "protocol": "tun"},
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
             "settings": {"udp": true}},
            {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": 0}
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "dns-out", "protocol": "dns", "settings": settings}
        ],
        "routing": {"rules": [
            {"inboundTag": ["tun-in", "socks-in", "http-in"], "port": 53, "outboundTag": "dns-out"}
        ]}
    });
    let config = parse_xray_json(&config.to_string()).unwrap().config;
    let mut core =
        Core::with_tun_runtime_options(config, TunRuntimeOptions::with_profile(profile)).unwrap();
    core.start().await.unwrap();
    core
}

/// Pushes `queries` through the TUN at once, each for a name and from a port
/// of its own, and returns the reply code of each.
async fn tun_burst(core: &Core, queries: u16) -> HashMap<u16, u8> {
    for id in 0..queries {
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                Ipv4Addr::new(10, 10, 0, 2),
                50_000 + id,
                Ipv4Addr::new(192, 0, 2, 53),
                53,
                &build_dns_a_query(id, &format!("burst-{id}.example")),
            )))
            .await
            .unwrap();
    }
    let mut codes = HashMap::new();
    timeout(Duration::from_secs(5), async {
        while codes.len() < usize::from(queries) {
            let packet = core.tun().poll_outbound().await.unwrap();
            if let Some(payload) = ipv4_udp_payload(&packet) {
                let id = u16::from_be_bytes([payload[0], payload[1]]);
                codes.insert(id, payload[3] & 0x0f);
            }
        }
    })
    .await
    .expect("every query is answered");
    codes
}

/// The bursts of a test that had queries fail, so that one report names all.
#[derive(Default)]
struct Failures(Vec<String>);

impl Failures {
    fn check(&mut self, codes: impl IntoIterator<Item = u8>, burst: String) {
        let codes: Vec<_> = codes.into_iter().collect();
        let failed = codes.iter().filter(|code| **code != 0).count();
        if failed != 0 {
            self.0.push(format!("{burst}: {failed} of {}", codes.len()));
        }
    }

    fn assert_none(self) {
        assert!(self.0.is_empty(), "queries failed: {:#?}", self.0);
    }
}

async fn assert_tun_burst_is_answered(policy: Policy) {
    let mut failures = Failures::default();
    for (profile, queries, operations) in [
        (TunRuntimeProfile::LowMemory, LOW_MEMORY_BURST, 8),
        (TunRuntimeProfile::Mobile, MOBILE_BURST, 16),
        (TunRuntimeProfile::Desktop, MOBILE_BURST, 32),
    ] {
        let server = SlowDnsServer::spawn().await;
        let mut core = start_core(policy, server.addr, profile).await;
        let codes = tun_burst(&core, queries).await;
        failures.check(codes.into_values(), format!("{policy:?} on {profile:?}"));
        // The queries that waited did not run beside the others.
        let peak = server.peak.load(Ordering::SeqCst);
        assert!(peak <= operations, "{peak} queries at once on {profile:?}");
        core.stop().await.unwrap();
    }
    failures.assert_none();
}

#[tokio::test]
async fn tun_burst_to_a_hijacking_dns_outbound_is_answered() {
    assert_tun_burst_is_answered(Policy::Hijack).await;
}

#[tokio::test]
async fn tun_burst_to_a_direct_dns_outbound_is_answered() {
    assert_tun_burst_is_answered(Policy::Direct).await;
}

/// Over TCP the exchanges share the few pooled connections to an upstream, one
/// of them on `LowMemory`, and wait for those too.
#[tokio::test]
async fn tun_burst_to_a_direct_dns_outbound_over_tcp_is_answered() {
    let server = SlowDnsServer::spawn_tcp().await;
    let mut core = start_core(
        Policy::DirectOverTcp,
        server.addr,
        TunRuntimeProfile::LowMemory,
    )
    .await;
    let codes = tun_burst(&core, LOW_MEMORY_BURST).await;
    assert_eq!(server.peak.load(Ordering::SeqCst), 1);
    core.stop().await.unwrap();
    let mut failures = Failures::default();
    failures.check(codes.into_values(), "Direct over TCP".to_owned());
    failures.assert_none();
}

/// How a client of a listener carries its DNS query.
#[derive(Debug, Clone, Copy)]
enum Listener {
    SocksUdp,
    SocksConnect,
    HttpConnect,
}

/// One client's connection, opened before the burst.
enum Client {
    Udp { _control: TcpStream, udp: UdpSocket },
    Tcp(TcpStream),
}

const RESOLVER: [u8; 4] = [192, 0, 2, 53];

impl Client {
    async fn open(core: &Core, listener: Listener) -> Self {
        if let Listener::HttpConnect = listener {
            let addr = core.inbound_addr(Some("http-in")).unwrap();
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"CONNECT 192.0.2.53:53 HTTP/1.1\r\nHost: 192.0.2.53:53\r\n\r\n")
                .await
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"HTTP/1.1 200"));
            return Self::Tcp(stream);
        }
        let addr = core.inbound_addr(Some("socks-in")).unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let udp = matches!(listener, Listener::SocksUdp);
        let mut request = vec![5, if udp { 3 } else { 1 }, 0, 1];
        request.extend_from_slice(if udp { &[0; 4] } else { &RESOLVER });
        request.extend_from_slice(if udp { &[0; 2] } else { &[0, 53] });
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        if !udp {
            return Self::Tcp(stream);
        }
        let relay = SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp.connect(relay).await.unwrap();
        Self::Udp {
            _control: stream,
            udp,
        }
    }

    /// Asks for `query` and returns the reply code of its answer.
    async fn ask(mut self, query: Vec<u8>) -> u8 {
        let answer = match &mut self {
            Self::Udp { udp, .. } => {
                let target = Target::new(
                    RoutingTargetAddr::Ip(IpAddr::from(RESOLVER)),
                    53,
                    RoutingNetwork::Udp,
                );
                udp.send(&encode_socks5_udp_datagram(&target, &query).unwrap())
                    .await
                    .unwrap();
                let mut buffer = [0; 1232];
                let len = udp.recv(&mut buffer).await.unwrap();
                parse_socks5_udp_datagram(&buffer[..len])
                    .unwrap()
                    .payload
                    .to_vec()
            }
            Self::Tcp(stream) => {
                let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&query);
                stream.write_all(&framed).await.unwrap();
                let mut answer = vec![0; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut answer).await.unwrap();
                answer
            }
        };
        assert_eq!(answer[..2], query[..2]);
        answer[3] & 0x0f
    }
}

/// SOCKS and HTTP clients share the outbound's places with the TUN, and wait
/// for them the same way.
#[tokio::test]
async fn listener_bursts_to_a_dns_outbound_are_answered() {
    let mut failures = Failures::default();
    for listener in [
        Listener::SocksUdp,
        Listener::SocksConnect,
        Listener::HttpConnect,
    ] {
        for policy in [Policy::Hijack, Policy::Direct] {
            let server = SlowDnsServer::spawn().await;
            let mut core = start_core(policy, server.addr, TunRuntimeProfile::LowMemory).await;
            let mut clients = Vec::new();
            for _ in 0..LOW_MEMORY_BURST {
                clients.push(Client::open(&core, listener).await);
            }
            let mut asked = JoinSet::new();
            for (id, client) in (0..).zip(clients) {
                asked.spawn(client.ask(build_dns_a_query(id, &format!("burst-{id}.example"))));
            }
            let codes = timeout(Duration::from_secs(5), asked.join_all())
                .await
                .expect("every query is answered");
            failures.check(codes, format!("{policy:?} through {listener:?}"));
            assert!(server.peak.load(Ordering::SeqCst) <= 8);
            core.stop().await.unwrap();
        }
    }
    failures.assert_none();
}
