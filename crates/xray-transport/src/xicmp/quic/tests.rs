use super::*;
use crate::xicmp::{client::Packet, XicmpConfig};
use std::{future::poll_fn, time::Duration};
use tokio::time::timeout;

fn transmit(peer: SocketAddr, contents: &[u8], segment_size: Option<usize>) -> udp::Transmit<'_> {
    udp::Transmit {
        destination: peer,
        ecn: None,
        contents,
        segment_size,
        src_ip: None,
    }
}

#[tokio::test]
async fn quinn_sees_one_packet_at_a_time_from_its_peer() {
    let config = XicmpConfig {
        dgram: true,
        ips: vec![],
    };
    let Ok(client) = XicmpClient::connect(&config, "127.0.0.1".parse().unwrap(), None).await else {
        return;
    };
    let client = Arc::new(client);
    let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let socket = socket(client.clone(), peer, FailedSend::Loss);
    // Path MTU discovery stays off, as quic-go's is on a masked conn.
    assert!(socket.may_fragment());
    assert_eq!(socket.max_transmit_segments(), 1);
    assert_eq!(socket.max_receive_segments(), 1);
    assert_eq!(socket.local_addr().unwrap(), "0.0.0.0:0".parse().unwrap());
    assert!(socket
        .try_send(&transmit(peer, &[1; 2400], Some(1200)))
        .is_err());
    let mut poller = socket.clone().create_io_poller();
    timeout(
        Duration::from_secs(5),
        poll_fn(|cx| poller.as_mut().poll_writable(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    socket.try_send(&transmit(peer, b"initial", None)).unwrap();
    for data in [&b"one"[..], b"two"] {
        client
            .inject
            .send(Packet {
                data: data.to_vec(),
                from: "127.0.0.1:0".parse().unwrap(),
            })
            .await
            .unwrap();
    }
    let mut storage = vec![vec![0u8; 1500]; 4];
    let mut meta = vec![udp::RecvMeta::default(); 4];
    let count = timeout(
        Duration::from_secs(5),
        poll_fn(|cx| {
            let mut bufs: Vec<IoSliceMut<'_>> =
                storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
            socket.poll_recv(cx, &mut bufs, &mut meta)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let got: Vec<&[u8]> = (0..count).map(|i| &storage[i][..meta[i].len]).collect();
    assert_eq!(got, [&b"one"[..], b"two"]);
    // The packets report the carrier's peer, not the replying address.
    assert!(meta[..count].iter().all(|meta| meta.addr == peer));
}

/// A UDP socket that is connected nowhere, so that a client over it fails
/// every send.
fn unconnected() -> std::net::UdpSocket {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

#[tokio::test]
async fn a_failed_send_is_loss_to_quinn_and_an_error_to_a_udp_flow() {
    let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let client = Arc::new(XicmpClient::over(unconnected()));
    let packet = transmit(peer, b"packet", None);
    socket(client.clone(), peer, FailedSend::Loss)
        .try_send(&packet)
        .unwrap();
    let error = socket(client, peer, FailedSend::Error)
        .try_send(&packet)
        .unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::WouldBlock);
}

/// A socket that Tokio holds writable after its send had no room, as it does
/// on Linux once the socket has had an error: the wait must yield, or Quinn
/// sends again and again without letting go of the thread.
#[tokio::test]
async fn a_full_socket_that_reports_room_is_not_retried_at_once() {
    let client = Arc::new(XicmpClient::over(unconnected()));
    client.writable().await.unwrap();
    let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let socket = Arc::new(XicmpSocket {
        client,
        peer,
        failed_send: FailedSend::Loss,
        last_warning: Mutex::new(None),
        blocked: AtomicBool::new(true),
    });
    let mut poller = socket.create_io_poller();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    timeout(
        Duration::from_secs(5),
        poll_fn(|cx| poller.as_mut().poll_writable(cx)),
    )
    .await
    .expect("the pause ends")
    .unwrap();
}

/// Takes the route from a connected socket: every send on it fails until it
/// is connected again, as they do while a phone is between two networks.
#[cfg(unix)]
fn disconnect(socket: &std::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero `sockaddr` is a valid value.
    let mut nowhere: libc::sockaddr = unsafe { std::mem::zeroed() };
    nowhere.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
    // SAFETY: the descriptor is open, and the address and its length are
    // those of `nowhere`. Apple's systems disconnect and return an error.
    unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &nowhere,
            std::mem::size_of_val(&nowhere) as libc::socklen_t,
        );
    }
    let error = socket.send(b"lost").unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::WouldBlock);
}

/// A connection to an echo server, the socket it goes over, connected to the
/// second address, and the endpoint. A second handle, as a carrier's clients
/// hold several, keeps a connection whose driver stopped from closing.
#[cfg(unix)]
async fn connected_over_xicmp(
    idle: Duration,
) -> (
    [quinn::Connection; 2],
    std::net::UdpSocket,
    SocketAddr,
    quinn::Endpoint,
) {
    let (server, client_config) = quic_echo_server(idle);
    let relay = echo_relay(server).await;
    let wire = unconnected();
    wire.connect(relay).unwrap();
    let endpoint = quic_endpoint(wire.try_clone().unwrap(), server);
    let connection = endpoint
        .connect_with(client_config, server, "xicmp.test")
        .unwrap()
        .await
        .unwrap();
    connection.send_datagram(b"before"[..].into()).unwrap();
    assert_eq!(&connection.read_datagram().await.unwrap()[..], b"before");
    ([connection.clone(), connection], wire, relay, endpoint)
}

/// Sends fail for a moment: the connection lives on, and carries data once
/// they work again.
#[cfg(unix)]
#[tokio::test]
async fn a_quic_connection_outlives_sends_that_fail() {
    timeout(Duration::from_secs(20), async {
        let ([connection, _handle], wire, relay, _endpoint) =
            connected_over_xicmp(Duration::from_secs(15)).await;
        disconnect(&wire);
        connection.send_datagram(b"lost"[..].into()).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        wire.connect(relay).unwrap();
        connection.send_datagram(b"after"[..].into()).unwrap();
        assert_eq!(&connection.read_datagram().await.unwrap()[..], b"after");
    })
    .await
    .expect("the connection recovers");
}

/// Sends never work again: the idle timeout closes the connection, so that
/// a carrier sees it dead and dials anew.
#[cfg(unix)]
#[tokio::test]
async fn a_quic_connection_whose_sends_keep_failing_times_out() {
    timeout(Duration::from_secs(20), async {
        let ([connection, _handle], wire, _, _endpoint) =
            connected_over_xicmp(Duration::from_secs(1)).await;
        disconnect(&wire);
        connection.send_datagram(b"lost"[..].into()).unwrap();
        let error = connection.closed().await;
        assert!(
            matches!(error, quinn::ConnectionError::TimedOut),
            "{error:?}"
        );
    })
    .await
    .expect("the connection ends by itself");
}

/// A Quinn client endpoint over an xicmp client that sends on `wire`.
#[cfg(unix)]
fn quic_endpoint(wire: std::net::UdpSocket, peer: SocketAddr) -> quinn::Endpoint {
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket(Arc::new(XicmpClient::over(wire)), peer, FailedSend::Loss),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

/// A QUIC server that echoes datagrams, and the configuration of a client
/// that trusts it and gives up after `idle`.
#[cfg(unix)]
fn quic_echo_server(idle: Duration) -> (SocketAddr, quinn::ClientConfig) {
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["xicmp.test".to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    client.transport_config(Arc::new(transport));

    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            while let Ok(datagram) = connection.read_datagram().await {
                let _ = connection.send_datagram(datagram);
            }
        }
    });
    (address, client)
}

/// Xray-core's xicmp server in small, over UDP: takes the packets out of one
/// client's echo requests for `server` and answers in echo replies.
#[cfg(unix)]
async fn echo_relay(server: SocketAddr) -> SocketAddr {
    use crate::xicmp::message;
    let front = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let back = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    back.connect(server).await.unwrap();
    let address = front.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut request, mut reply) = ([0u8; 4096], [0u8; 4096]);
        let mut client = None;
        loop {
            tokio::select! {
                Ok((length, from)) = front.recv_from(&mut request) => {
                    let echo = message::parse_echo(&request[..length], false).unwrap();
                    client = Some((from, echo.id, echo.seq));
                    // The client's id comes before the packet.
                    let _ = back.send(&echo.data[8..]).await;
                }
                Ok(length) = back.recv(&mut reply) => {
                    let (to, id, seq) = client.unwrap();
                    let echo = message::echo(message::ECHO_REPLY_V4, id, seq, &reply[..length]);
                    let _ = front.send_to(&echo, to).await;
                }
            }
        }
    });
    address
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn xicmp_poller_only_waits_after_its_socket_reports_would_block() {
    timeout(Duration::from_secs(5), async {
        let (client, _peers) = XicmpClient::with_full_test_sockets().await;
        let client = Arc::new(client);
        let peer = "192.0.2.1:443".parse().unwrap();
        let socket = socket(client.clone(), peer, FailedSend::Loss);
        let mut poller = socket.clone().create_io_poller();
        let packet = transmit(peer, &[7; 1024], None);

        // Clear Tokio's readiness without going through the QUIC adapter.
        // Until its own send blocks, the adapter must bypass readiness.
        assert_eq!(
            client.try_send(packet.contents).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for _ in 0..2 {
            assert!(matches!(
                poller.as_mut().poll_writable(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn xicmp_would_block_then_wakes_both_pollers_when_one_socket_can_send() {
    timeout(Duration::from_secs(5), async {
        let (client, peers) = XicmpClient::with_full_test_sockets().await;
        let client = Arc::new(client);
        let peer = "192.0.2.1:443".parse().unwrap();
        let socket = socket(client.clone(), peer, FailedSend::Loss);
        let packet = transmit(peer, &[7; 1024], None);

        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            client.send(packet.contents).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut waiters = Vec::new();
        for _ in 0..2 {
            let mut poller = socket.clone().create_io_poller();
            let (registered, waiting) = tokio::sync::oneshot::channel();
            waiters.push(tokio::spawn(async move {
                let mut registered = Some(registered);
                poll_fn(|cx| {
                    let ready = poller.as_mut().poll_writable(cx);
                    if let Some(registered) = registered.take() {
                        assert!(ready.is_pending());
                        registered.send(()).unwrap();
                    }
                    ready
                })
                .await
                .unwrap();
            }));
            waiting.await.unwrap();
        }

        // The first address stays full, so a send must use the second.
        let mut buffer = [0; 2048];
        loop {
            match peers[1].recv(&mut buffer) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("draining test socket failed: {error}"),
            }
        }
        for waiter in waiters {
            waiter.await.unwrap();
        }

        socket.try_send(&packet).unwrap();
        let len = peers[1].recv(&mut buffer).unwrap();
        let echo = crate::xicmp::message::parse_echo(&buffer[..len], false).unwrap();
        assert_eq!(&echo.data[..8], b"clientid");
        assert_eq!(&echo.data[8..], packet.contents);
    })
    .await
    .unwrap();
}
