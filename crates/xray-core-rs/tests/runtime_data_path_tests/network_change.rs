//! The host reports to a running core that its network changed.

use super::*;

/// A VLESS server for any number of connections. It counts the ones it
/// accepts and the ones closed before a request: how a connection that
/// `testpre` opened ahead ends when no flow took it.
struct AheadServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    unused: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl AheadServer {
    async fn spawn() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let unused = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let (accepted, unused) = (Arc::clone(&accepted), Arc::clone(&unused));
            async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let unused = Arc::clone(&unused);
                    tokio::spawn(async move {
                        // A connection opened ahead says nothing until a
                        // flow takes it.
                        if !matches!(inbound.peek(&mut [0]).await, Ok(1)) {
                            unused.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let target = read_vless_header(&mut inbound).await;
                        let mut target_stream = TcpStream::connect(target).await.unwrap();
                        inbound.write_all(&[0, 0]).await.unwrap();
                        let _ = copy_bidirectional(&mut inbound, &mut target_stream).await;
                    });
                }
            }
        });
        Self {
            addr,
            accepted,
            unused,
            task,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn unused(&self) -> usize {
        self.unused.load(Ordering::SeqCst)
    }
}

impl Drop for AheadServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reports a network change as a host does: from a thread of its own, with
/// no Tokio context.
fn report(core: &Core) {
    std::thread::scope(|scope| scope.spawn(|| core.network_changed()).join().unwrap());
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = TokioInstant::now() + Duration::from_secs(5);
    while !done() {
        assert!(TokioInstant::now() < deadline, "{what}");
        sleep(Duration::from_millis(10)).await;
    }
}

async fn round_trip(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn open(socks: SocketAddr, echo: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(socks).await.unwrap();
    socks5_connect(&mut client, echo).await;
    round_trip(&mut client, b"opened").await;
    client
}

/// VLESS with `testpre` keeps connections opened ahead, which nothing would
/// tell that the network under them is gone. A reported change closes them
/// and opens none until a flow asks; the flow running across the change
/// keeps its connection, and the next one is carried by a connection opened
/// after it.
#[tokio::test]
async fn network_change_closes_the_connections_vless_opened_ahead() {
    timeout(Duration::from_secs(30), async {
        let (echo_addr, _echo) = spawn_multi_echo_server(2).await;
        let server = AheadServer::spawn().await;
        let mut config = runtime_config_with_vless_server(server.addr);
        let OutboundSettings::Vless(vless) = &mut config.outbounds[0].settings else {
            panic!("the fixture's outbound is VLESS");
        };
        vless.users[0].pre_connections = 2;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        let socks = core.inbound_addr(Some("socks-in")).unwrap();

        // Before the first flow nothing is opened, and a change opens none.
        report(&core);
        assert_eq!(server.accepted(), 0);

        // Two dialers: the one whose connection the flow took opens its
        // next, so three are accepted and two of them held.
        let mut across = open(socks, echo_addr).await;
        until("the dialers hold two connections", || {
            server.accepted() == 3
        })
        .await;
        assert_eq!(server.unused(), 0);

        report(&core);
        until("the connections opened ahead stayed open", || {
            server.unused() == 2
        })
        .await;
        sleep(Duration::from_millis(600)).await;
        assert_eq!(
            server.accepted(),
            3,
            "a connection was opened ahead before any flow asked"
        );
        round_trip(&mut across, b"across the change").await;

        let mut after = open(socks, echo_addr).await;
        until("the dialers did not start again", || server.accepted() == 6).await;
        assert_eq!(server.unused(), 2);
        round_trip(&mut after, b"after the change").await;
        round_trip(&mut across, b"still across").await;

        // Repeats close what was opened since, and nothing else.
        for _ in 0..8 {
            report(&core);
        }
        until("a repeated change left connections open", || {
            server.unused() == 4
        })
        .await;
        round_trip(&mut after, b"after the repeats").await;

        drop((across, after));
        core.stop().await.unwrap();
        report(&core);
        assert_eq!(server.accepted(), 6);
    })
    .await
    .unwrap();
}

/// A DNS server over TCP for any number of connections and queries. It
/// counts the connections it accepts.
struct TcpDnsServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl TcpDnsServer {
    async fn spawn() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    while let Ok(len) = inbound.read_u16().await {
                        let mut query = vec![0; usize::from(len)];
                        inbound.read_exact(&mut query).await.unwrap();
                        let reply = dns_success_response_for_query(&query);
                        let reply = dns_tcp_stream_for_messages(std::slice::from_ref(&reply));
                        inbound.write_all(&reply).await.unwrap();
                    }
                });
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    fn outbound(&self, tag: &str) -> serde_json::Value {
        serde_json::json!({"tag": tag, "protocol": "dns", "settings": {
            "network": "tcp", "address": self.addr.ip().to_string(), "port": self.addr.port(),
            "rules": [{"action": "direct"}],
        }})
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for TcpDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The TUN remembers which `dns` outbound a client socket's queries go to.
/// That is a routing decision, with nothing of the network in it, so a
/// change leaves it as it leaves the outbound of a running flow: the socket
/// keeps its balancer choice. The connection its outbound kept to the DNS
/// server is of the old network, and the next query opens another.
#[tokio::test]
async fn network_change_keeps_a_tun_dns_choice_and_renews_its_connection() {
    timeout(Duration::from_secs(30), async {
        let (a, b) = (TcpDnsServer::spawn().await, TcpDnsServer::spawn().await);
        let config = serde_json::json!({
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [a.outbound("choice-a"), b.outbound("choice-b")],
            "routing": {
                "balancers": [{"tag": "rr", "selector": ["choice-"],
                    "strategy": {"type": "roundRobin"}}],
                "rules": [{"port": 53, "balancerTag": "rr"}],
            },
        });
        let config = parse_xray_json(&config.to_string()).unwrap().config;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let (kept, new) = (49_300, 49_301);
        for (step, source_port, change, accepted) in [
            (1, kept, false, (1, 0)),
            // The same socket: the same outbound, on the connection it kept.
            (2, kept, false, (1, 0)),
            // Asked again after a change, by the same outbound on a new one.
            (3, kept, true, (2, 0)),
            (4, kept, false, (2, 0)),
            // A new socket takes the balancer's next choice.
            (5, new, false, (2, 1)),
            (6, new, true, (2, 2)),
            (7, kept, false, (3, 2)),
        ] {
            if change {
                report(&core);
            }
            let query = build_dns_a_query(step, "kept-choice.example");
            let expected = dns_success_response_for_query(&query);
            send_tun_dns_udp_query(&core, source_port, &query, &expected).await;
            assert_eq!((a.accepted(), b.accepted()), accepted, "query {step}");
        }
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}
