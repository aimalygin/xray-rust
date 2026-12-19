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
