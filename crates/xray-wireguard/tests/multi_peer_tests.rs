#[path = "multi_peer/raw.rs"]
mod raw;
use raw::{key, reply, RawPeer};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::time::timeout;
use xray_transport::{SocketHandle, SocketProtector};
use xray_wireguard::{Client, Config};

#[derive(Default)]
struct Protector(AtomicUsize);
impl SocketProtector for Protector {
    fn protect(&self, _: SocketHandle) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
#[tokio::test]
async fn overlapping_peers_route_and_reject_authenticated_source_spoofing_in_both_families() {
    timeout(Duration::from_secs(20), async {
        let mut peers = [
            RawPeer::start(0x53, false, &["0.0.0.0/0", "::/0"]).await,
            RawPeer::start(
                0x63,
                true,
                &[
                    "198.51.100.1/24",
                    "2001:db8:b::1/64",
                    "198.51.100.7/32",
                    "2001:db8:b::7/128",
                ],
            )
            .await,
            RawPeer::start(0x73, false, &["198.51.100.99/24", "2001:db8:b::99/64"]).await,
        ];
        let protector = Arc::new(Protector::default());
        let client = Client::start(
            Config {
                secret_key: key(&[0x42; 32]),
                peers: peers.iter().map(|p| p.config.clone()).collect(),
                addresses: vec!["10.44.0.2".parse().unwrap(), "fd44::2".parse().unwrap()],
                mtu: 1420,
                reserved: None,
            },
            Some(protector.clone()),
        )
        .await
        .unwrap();
        for addresses in [
            ["192.0.2.10:443", "198.51.100.7:443", "198.51.100.8:443"],
            [
                "[2001:db8:a::10]:443",
                "[2001:db8:b::7]:443",
                "[2001:db8:b::8]:443",
            ],
        ] {
            let mut sessions = Vec::new();
            let mut requests = Vec::new();
            for (index, address) in addresses.into_iter().enumerate() {
                let session = client.open_udp(address.parse().unwrap()).await.unwrap();
                session.send(b"request!").await.unwrap();
                // This also proves selection: longest prefix wins, then last
                // configured peer for identical normalized prefixes.
                let request = peers[index].received.recv().await.unwrap().into_bytes();
                peers[index]
                    .inject
                    .send(reply(&request, b"correct!"))
                    .await
                    .unwrap();
                assert_eq!(&session.recv().await.unwrap()[..], b"correct!");
                requests.push(request);
                sessions.push(session);
            }
            for owner in 0..3 {
                for attacker in 0..3 {
                    if attacker == owner {
                        continue;
                    }
                    peers[attacker]
                        .inject
                        .send(reply(&requests[owner], b"spoofed!"))
                        .await
                        .unwrap();
                    // The attacker's own authenticated flow is live too.
                    peers[attacker]
                        .inject
                        .send(reply(&requests[attacker], b"barrier!"))
                        .await
                        .unwrap();
                    assert_eq!(&sessions[attacker].recv().await.unwrap()[..], b"barrier!");
                    assert!(
                        timeout(Duration::from_millis(100), sessions[owner].recv())
                            .await
                            .is_err(),
                        "peer {attacker} impersonated peer {owner}"
                    );
                    peers[owner]
                        .inject
                        .send(reply(&requests[owner], b"correct!"))
                        .await
                        .unwrap();
                    assert_eq!(&sessions[owner].recv().await.unwrap()[..], b"correct!");
                }
            }
        }
        assert_eq!(
            protector.0.load(Ordering::SeqCst),
            2,
            "sockets are shared by endpoint family"
        );
        client.shutdown().await;
        assert_eq!(
            client.available_tcp_slots(),
            xray_wireguard::FlowLimits::default().tcp()
        );
        assert_eq!(client.available_udp_slots(), 512);
        for peer in &mut peers {
            peer.shutdown().await;
        }
    })
    .await
    .expect("multi-peer isolation deadline");
}

#[tokio::test]
async fn unavailable_specific_peer_never_falls_back_to_broader_peer_and_budgets_stay_shared() {
    for dead_peer_count in [1u8, 2, 7] {
        timeout(Duration::from_secs(10), async {
            let mut healthy = RawPeer::start(0x53, false, &["0.0.0.0/0"]).await;
            let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut peers = vec![healthy.config.clone()];
            for i in 0..dead_peer_count {
                peers.push(xray_wireguard::PeerConfig {
                    public_key: key(x25519_dalek::PublicKey::from(
                        &x25519_dalek::StaticSecret::from([0x63 + i; 32]),
                    )
                    .as_bytes()),
                    endpoint: blackhole.local_addr().unwrap(),
                    allowed_ips: vec![format!("198.51.100.{}/32", 7 + i).parse().unwrap()],
                    preshared_key: None,
                    keepalive: 0,
                });
            }
            let client = Client::start(
                Config {
                    secret_key: key(&[0x42; 32]),
                    peers,
                    addresses: vec!["10.44.0.2".parse().unwrap()],
                    mtu: 1420,
                    reserved: None,
                },
                None,
            )
            .await
            .unwrap();
            let mut sessions = Vec::new();
            for i in 0..511 {
                let session = client
                    .open_udp(
                        format!("198.51.100.{}:443", 7 + i % usize::from(dead_peer_count))
                            .parse()
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                for _ in 0..if i < 16 { 32 } else { 1 } {
                    session.send(b"private!").await.unwrap();
                }
                sessions.push(session);
            }
            let good = client
                .open_udp("192.0.2.10:443".parse().unwrap())
                .await
                .unwrap();
            good.send(b"healthy!").await.unwrap();
            let request = healthy.received.recv().await.unwrap().into_bytes();
            healthy
                .inject
                .send(reply(&request, b"healthy!"))
                .await
                .unwrap();
            assert_eq!(&good.recv().await.unwrap()[..], b"healthy!");
            assert!(
                timeout(Duration::from_millis(200), healthy.received.recv())
                    .await
                    .is_err(),
                "private traffic escaped via default peer"
            );
            assert!(matches!(
                client.open_udp("192.0.2.11:443".parse().unwrap()).await,
                Err(xray_wireguard::Error::Busy)
            ));
            client.shutdown().await;
            assert_eq!(client.available_udp_slots(), 512);
            healthy.shutdown().await;
        })
        .await
        .unwrap();
    }
}

/// A TCP server behind a raw peer: `listeners` echo sockets on port 80 of
/// 10.44.0.1, fed from what the peer decrypts. Every segment that reaches it
/// with RST set adds its source port to `resets`.
mod tcp_peer {
    use super::RawPeer;
    use bytes::BytesMut;
    use gotatun::packet::Packet;
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant;
    use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket};
    use std::collections::{BTreeSet, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Wire {
        rx: VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
    }
    struct Rx(Vec<u8>);
    struct Tx<'a>(&'a mut Vec<Vec<u8>>);
    impl Device for Wire {
        type RxToken<'a> = Rx;
        type TxToken<'a> = Tx<'a>;
        fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
            let packet = self.rx.pop_front()?;
            Some((Rx(packet), Tx(&mut self.tx)))
        }
        fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
            Some(Tx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1420;
            caps
        }
    }
    impl RxToken for Rx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }
    impl TxToken for Tx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut bytes = vec![0; len];
            let result = f(&mut bytes);
            self.0.push(bytes);
            result
        }
    }

    pub type Resets = Arc<Mutex<BTreeSet<u16>>>;

    /// What the server does once a flow's first 16 bytes are echoed.
    #[derive(Clone, Copy, Debug)]
    pub enum Mode {
        /// Echoes everything.
        Echo,
        /// Reads and discards: the client uploads.
        Sink,
        /// Sends without end: the client receives.
        Source,
    }

    fn reset_port(packet: &[u8]) -> Option<u16> {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        tcp.rst().then(|| tcp.src_port())
    }

    pub fn serve(
        peer: &mut RawPeer,
        listeners: usize,
        mode: Mode,
    ) -> (Resets, tokio::task::JoinHandle<()>) {
        let resets = Resets::default();
        let seen = resets.clone();
        // Counted where the peer delivers them: the queue from the peer to
        // this server is bounded and drops what a burst overfills.
        *peer.tap.lock().unwrap() = Some(Box::new(move |packet: &[u8]| {
            if let Some(port) = reset_port(packet) {
                seen.lock().unwrap().insert(port);
            }
        }));
        // The server takes the peer's packets; the peer keeps a receiver
        // nobody sends to.
        let (_unused, idle) = tokio::sync::mpsc::channel(1);
        let mut received = std::mem::replace(&mut peer.received, idle);
        let inject = peer.inject.clone();
        let task = tokio::spawn(async move {
            let address = Ipv4Address::new(10, 44, 0, 1);
            let mut wire = Wire::default();
            let mut interface =
                Interface::new(Config::new(HardwareAddress::Ip), &mut wire, Instant::ZERO);
            interface.update_ip_addrs(|ips| ips.push(IpCidr::new(address.into(), 32)).unwrap());
            interface
                .routes_mut()
                .add_default_ipv4_route(address)
                .unwrap();
            let mut sockets = SocketSet::new(vec![]);
            // What a flow has in flight toward this server waits, while the
            // server is busy, in the peer's UDP socket. 64 uploading flows
            // with 4 KiB windows overfill Linux's buffer there; the kernel
            // then drops datagrams, and a dropped reset is not sent again.
            // A window of one small segment keeps every flow uploading and
            // the whole burst inside that buffer.
            let window = if matches!(mode, Mode::Sink) {
                512
            } else {
                4096
            };
            let handles: Vec<_> = (0..listeners)
                .map(|_| {
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; window]),
                        tcp::SocketBuffer::new(vec![0; 4096]),
                    );
                    socket.listen(80).unwrap();
                    sockets.add(socket)
                })
                .collect();
            let mut echoed = vec![0usize; handles.len()];
            let start = std::time::Instant::now();
            loop {
                let now = Instant::from_millis(start.elapsed().as_millis() as i64);
                interface.poll(now, &mut wire, &mut sockets);
                for (index, &handle) in handles.iter().enumerate() {
                    let socket = sockets.get_mut::<tcp::Socket>(handle);
                    // Each flow's first 16 bytes come back, whatever the mode.
                    let first = 16 - echoed[index].min(16);
                    while socket.can_recv() {
                        let room = socket.send_capacity() - socket.send_queue();
                        let echo = match mode {
                            Mode::Echo => room,
                            Mode::Sink | Mode::Source => room.min(first),
                        };
                        if matches!(mode, Mode::Echo) && echo == 0 {
                            break;
                        }
                        let data = socket
                            .recv(|bytes| {
                                let n = if echo == 0 {
                                    bytes.len()
                                } else {
                                    bytes.len().min(echo)
                                };
                                (n, bytes[..n].to_vec())
                            })
                            .unwrap();
                        if echo != 0 {
                            echoed[index] += data.len();
                            socket.send_slice(&data).unwrap();
                        }
                        if data.is_empty() {
                            break;
                        }
                    }
                    if matches!(mode, Mode::Source) && echoed[index] >= 16 && socket.may_send() {
                        let _ = socket.send_slice(&[0x5a; 4096]);
                    }
                }
                interface.poll(now, &mut wire, &mut sockets);
                for packet in wire.tx.drain(..) {
                    let packet = Packet::from_bytes(BytesMut::from(&packet[..]))
                        .try_into_ip()
                        .unwrap();
                    if inject.send(packet).await.is_err() {
                        return;
                    }
                }
                tokio::select! {
                    packet = received.recv() => match packet {
                        Some(packet) => {
                            wire.rx.push_back(packet.into_bytes().to_vec());
                        }
                        None => return,
                    },
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
        });
        (resets, task)
    }
}

async fn tcp_client(peer: &RawPeer) -> Client {
    Client::start(
        Config {
            secret_key: key(&[0x42; 32]),
            peers: vec![peer.config.clone()],
            addresses: vec!["10.44.0.2".parse().unwrap()],
            mtu: 1420,
            reserved: None,
        },
        None,
    )
    .await
    .unwrap()
}

/// Opens `count` flows to the raw peer's server, each passing an echo.
async fn open_echoed(client: &Client, count: usize) -> Vec<xray_wireguard::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut streams = Vec::new();
    for index in 0..count {
        let mut stream = client
            .connect("10.44.0.1:80".parse().unwrap())
            .await
            .unwrap();
        stream.write_all(&[index as u8; 16]).await.unwrap();
        let mut echoed = [0; 16];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, [index as u8; 16]);
        streams.push(stream);
    }
    streams
}

/// WireGuard has no close: when a client stops, the remote end of each TCP
/// flow it carried learns of it only from a reset the client sends before
/// its device goes. With 0, 1 and 64 flows open, every flow's RST reaches
/// the peer, and the stop takes a fraction of a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_client_resets_every_open_tcp_flow_through_the_tunnel() {
    timeout(Duration::from_secs(60), async {
        for count in [0, 1, 64] {
            let mut peer = RawPeer::start(0x53, false, &["10.44.0.0/24"]).await;
            let (resets, server) = tcp_peer::serve(&mut peer, count.max(1), tcp_peer::Mode::Echo);
            let client = tcp_client(&peer).await;
            let streams = open_echoed(&client, count).await;
            let start = std::time::Instant::now();
            client.shutdown().await;
            let elapsed = start.elapsed();
            eprintln!("stop with {count} open flows took {elapsed:?}");
            // What the client sent before its device stopped is decrypted
            // by the peer in its own time.
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while resets.lock().unwrap().len() < count && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                resets.lock().unwrap().len(),
                count,
                "one RST per open flow reaches the peer"
            );
            assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
            drop(streams);
            server.abort();
            peer.shutdown().await;
        }
    })
    .await
    .unwrap();
}

/// A peer that is gone answers nothing, and the stop does not wait for it:
/// it ends within the reset grace whether or not the resets got anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_whose_peer_vanished_still_stops_at_once() {
    timeout(Duration::from_secs(30), async {
        let mut peer = RawPeer::start(0x53, false, &["10.44.0.0/24"]).await;
        let (_resets, server) = tcp_peer::serve(&mut peer, 8, tcp_peer::Mode::Echo);
        let client = tcp_client(&peer).await;
        let streams = open_echoed(&client, 8).await;
        server.abort();
        peer.shutdown().await;
        drop(peer);
        let start = std::time::Instant::now();
        client.shutdown().await;
        let elapsed = start.elapsed();
        eprintln!("stop with the peer gone took {elapsed:?}");
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        drop(streams);
    })
    .await
    .unwrap();
}

/// No session, no resets: a client whose handshake was never answered stops
/// at once and sends nothing more, no handshake to deliver resets with.
#[tokio::test]
async fn a_client_without_a_session_stops_without_a_handshake() {
    timeout(Duration::from_secs(20), async {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = RawPeer::start(0x53, false, &["10.44.0.0/24"])
            .await
            .config
            .clone();
        config.endpoint = silent.local_addr().unwrap();
        let client = Client::start(
            Config {
                secret_key: key(&[0x42; 32]),
                peers: vec![config],
                addresses: vec!["10.44.0.2".parse().unwrap()],
                mtu: 1420,
                reserved: None,
            },
            None,
        )
        .await
        .unwrap();
        let connect = timeout(
            Duration::from_millis(500),
            client.connect("10.44.0.1:80".parse().unwrap()),
        );
        assert!(connect.await.is_err(), "nobody answers the handshake");
        let mut datagram = [0; 256];
        let mut before = 0;
        while let Ok(Ok(_)) =
            timeout(Duration::from_millis(50), silent.recv_from(&mut datagram)).await
        {
            before += 1;
        }
        assert!(before > 0, "the open sent an initiation");
        let start = std::time::Instant::now();
        client.shutdown().await;
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(100), "{elapsed:?}");
        // WireGuard retries an initiation after 5 s; the stop sends nothing.
        assert!(
            timeout(Duration::from_secs(1), silent.recv_from(&mut datagram))
                .await
                .is_err(),
            "a stop without a session sends nothing"
        );
    })
    .await
    .unwrap();
}

/// How many stops each busy-flow test makes per flow count: 10, or
/// `XRAY_WG_STOP_RUNS`.
fn stop_runs() -> usize {
    std::env::var("XRAY_WG_STOP_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(10)
}

/// Stops a client while each of its flows uploads, or receives, without
/// pause, so that the stack and the device hold data segments and ACKs at
/// the stop, ahead of the resets. Every flow's RST still reaches the peer.
async fn resets_reach_the_peer_from_busy_flows(mode: tcp_peer::Mode) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let runs = stop_runs();
    let mut lost = Vec::new();
    for count in [1, 4, 64] {
        let mut missing = 0;
        let mut slowest = Duration::ZERO;
        for run in 0..runs {
            let mut peer = RawPeer::start(0x53, false, &["10.44.0.0/24"]).await;
            let (resets, server) = tcp_peer::serve(&mut peer, count, mode);
            let client = tcp_client(&peer).await;
            let mut workers = tokio::task::JoinSet::new();
            for mut stream in open_echoed(&client, count).await {
                workers.spawn(async move {
                    let mut buffer = vec![0x33; 16 * 1024];
                    loop {
                        let result = match mode {
                            tcp_peer::Mode::Sink => stream.write_all(&buffer).await.map(|()| 1),
                            _ => stream.read(&mut buffer).await,
                        };
                        if !matches!(result, Ok(n) if n != 0) {
                            return;
                        }
                    }
                });
            }
            // Traffic is under way on every flow.
            tokio::time::sleep(Duration::from_millis(20 + (run % 4) as u64 * 10)).await;
            let start = std::time::Instant::now();
            client.shutdown().await;
            slowest = slowest.max(start.elapsed());
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while resets.lock().unwrap().len() < count && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            missing += count - resets.lock().unwrap().len();
            workers.abort_all();
            server.abort();
            peer.shutdown().await;
        }
        eprintln!(
            "{mode:?}, {count} flows: {missing} of {} resets lost in {runs} stops, slowest stop {slowest:?}",
            count * runs
        );
        lost.push((count, missing));
    }
    assert!(
        lost.iter().all(|&(_, missing)| missing == 0),
        "{mode:?}: {lost:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resets_reach_the_peer_from_uploading_flows() {
    timeout(
        Duration::from_secs(600),
        resets_reach_the_peer_from_busy_flows(tcp_peer::Mode::Sink),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resets_reach_the_peer_from_receiving_flows() {
    timeout(
        Duration::from_secs(600),
        resets_reach_the_peer_from_busy_flows(tcp_peer::Mode::Source),
    )
    .await
    .unwrap();
}
