#[path = "hysteria/support.rs"]
mod support;

use std::future::{pending, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use support::{AUTH, DEADLINE};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xray_proxy::hysteria::{decode_tcp_request, decode_udp_message};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::hysteria::{HysteriaClient, HysteriaConfig, HysteriaError};
use xray_transport::{SocketHandle, SocketProtector, TlsConnector};

#[derive(Clone, Copy)]
enum Mode {
    Good,
    Rejected,
    Malformed,
    AuthStall,
    TcpStall,
    EarlyData,
    Prefetch,
    HalfClose,
    TcpRejected,
    TcpMalformed,
    Udp,
    /// Accepts the TCP stream and never reads it.
    Sink,
    /// Accepts every TCP stream and holds it until the connection ends.
    Hold,
}

struct Mock {
    endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
    accepted: mpsc::Receiver<quinn::Connection>,
    tcp_cancelled: Arc<AtomicBool>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
        self.driver.abort();
    }
}

impl Mock {
    fn start(mode: Mode) -> (Self, TlsConnector) {
        let mut identity = support::identity();
        if matches!(mode, Mode::Sink) {
            // Credit beyond any send window, so the client's own window is
            // what stops its writes.
            let mut transport = quinn::TransportConfig::default();
            transport.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
            identity.server.transport_config(Arc::new(transport));
        } else if matches!(mode, Mode::Hold) {
            // More than any client limit, so that limit is the one in force.
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(4096));
            identity.server.transport_config(Arc::new(transport));
        }
        let endpoint = quinn::Endpoint::server(identity.server, support::localhost()).unwrap();
        let accepting = endpoint.clone();
        let (tx, accepted) = mpsc::channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let tcp_cancelled = Arc::clone(&cancelled);
        let driver = tokio::spawn(async move {
            let Ok(connection) = accepting.accept().await.unwrap().await else {
                return;
            };
            tx.send(connection.clone()).await.unwrap();
            let mut http3: h3::server::Connection<_, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .unwrap();
            let Ok(Some(request)) = http3.accept().await else {
                return;
            };
            let Ok((request, mut response)) = request.resolve_request().await else {
                return;
            };
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().authority().unwrap().as_str(), "hysteria");
            assert_eq!(request.uri().path(), "/auth");
            assert_eq!(request.headers()["hysteria-auth"], AUTH);
            assert_eq!(request.headers()["hysteria-cc-rx"], "0");
            let padding = request.headers()["hysteria-padding"].as_bytes();
            assert!((256..2048).contains(&padding.len()));
            if matches!(mode, Mode::AuthStall) {
                pending::<()>().await;
            }
            let status = if matches!(mode, Mode::Rejected) {
                404
            } else {
                233
            };
            let udp = match mode {
                Mode::Malformed => "invalid",
                Mode::Udp => "true",
                _ => "false",
            };
            response
                .send_response(
                    Response::builder()
                        .status(status)
                        .header("hysteria-udp", udp)
                        .header("hysteria-cc-rx", "auto")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            response.finish().await.unwrap();
            if matches!(
                mode,
                Mode::TcpStall
                    | Mode::EarlyData
                    | Mode::Prefetch
                    | Mode::HalfClose
                    | Mode::TcpRejected
                    | Mode::TcpMalformed
                    | Mode::Sink
            ) {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let mut wire = Vec::new();
                while decode_tcp_request(&wire).is_err() {
                    let mut bytes = [0; 1024];
                    let n = recv.read(&mut bytes).await.unwrap().unwrap();
                    wire.extend_from_slice(&bytes[..n]);
                }
                if matches!(mode, Mode::TcpStall) {
                    let _ = send.stopped().await;
                    cancelled.store(true, Ordering::Release);
                } else if matches!(mode, Mode::EarlyData) {
                    let (_, header) = decode_tcp_request(&wire).unwrap();
                    while wire.len() < header + 5 {
                        let mut bytes = [0; 1024];
                        let n = recv.read(&mut bytes).await.unwrap().unwrap();
                        wire.extend_from_slice(&bytes[..n]);
                    }
                    let data = wire.split_off(header);
                    // Byte by byte: the client reassembles a split header.
                    for byte in b"\x00\x02ok\x03pad".iter().chain(&data) {
                        send.write_all(&[*byte]).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    send.finish().unwrap();
                } else if matches!(mode, Mode::HalfClose) {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    // The first bytes may have come with the request.
                    let (_, header) = decode_tcp_request(&wire).unwrap();
                    let mut data = wire.split_off(header);
                    data.extend(recv.read_to_end(4096).await.unwrap());
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();
                } else if matches!(mode, Mode::TcpRejected) {
                    send.write_all(b"\x07\x06secret\x00").await.unwrap();
                    send.finish().unwrap();
                    // Dropping it would ask the client to stop sending, which
                    // wakes a blocked write by itself.
                    connection.closed().await;
                    drop(recv);
                } else if matches!(mode, Mode::Sink) {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    connection.closed().await;
                    drop(recv);
                } else if matches!(mode, Mode::TcpMalformed) {
                    send.write_all(b"\x00\x7f\xff").await.unwrap();
                    send.finish().unwrap();
                } else {
                    send.write_all(b"\x00\x00\x00prefetched-data")
                        .await
                        .unwrap();
                    send.finish().unwrap();
                }
            }
            if matches!(mode, Mode::Hold) {
                let mut held = Vec::new();
                while let Ok((mut send, recv)) = connection.accept_bi().await {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    held.push((send, recv));
                }
            }
            connection.closed().await;
            drop(http3);
        });
        (
            Self {
                endpoint,
                driver,
                accepted,
                tcp_cancelled,
            },
            identity.connector,
        )
    }
    fn config(&self) -> HysteriaConfig {
        HysteriaConfig::new(
            self.endpoint.local_addr().unwrap(),
            support::tls_settings(),
            AUTH.into(),
        )
    }
    async fn connection(&mut self) -> quinn::Connection {
        timeout(DEADLINE, self.accepted.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn authentication_headers_fail_closed_and_do_not_expose_auth() {
    for (mode, expected) in [
        (Mode::Rejected, HysteriaError::Authentication),
        (Mode::Malformed, HysteriaError::AuthenticationHeaders),
    ] {
        let (mut server, tls) = Mock::start(mode);
        let config = server.config();
        assert!(!format!("{config:?}").contains(AUTH));
        assert_eq!(
            HysteriaClient::connect(config, &tls).await.err(),
            Some(expected)
        );
        assert!(!format!("{expected:?} {expected}").contains(AUTH));
        timeout(DEADLINE, server.connection().await.closed())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn auth_deadline_and_caller_cancellation_close_pending_connection() {
    let (mut server, tls) = Mock::start(Mode::AuthStall);
    let mut config = server.config();
    config.limits.operation_timeout = Duration::from_millis(100);
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Timeout)
    );
    timeout(DEADLINE, server.connection().await.closed())
        .await
        .unwrap();

    let (mut server, tls) = Mock::start(Mode::AuthStall);
    let config = server.config();
    let task = tokio::spawn(async move { HysteriaClient::connect(config, &tls).await });
    let connection = server.connection().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    timeout(DEADLINE, connection.closed()).await.unwrap();
}

#[tokio::test]
async fn disabled_udp_last_clone_and_explicit_close_release_connection() {
    let (mut server, tls) = Mock::start(Mode::Good);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    assert!(!client.udp_enabled());
    assert!(matches!(
        client.open_udp(),
        Err(HysteriaError::UdpUnsupported)
    ));
    let connection = server.connection().await;
    let last = client.clone();
    drop(client);
    assert!(last.is_live());
    drop(last);
    timeout(DEADLINE, connection.closed()).await.unwrap();

    let (mut server, tls) = Mock::start(Mode::Good);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let local = client.local_addr().unwrap();
    client.close();
    assert!(client.local_addr().is_err());
    timeout(DEADLINE, server.connection().await.closed())
        .await
        .unwrap();
    timeout(DEADLINE, async {
        loop {
            if std::net::UdpSocket::bind(local).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closed connection releases socket while client handle remains");
}

fn target() -> Target {
    Target::new(TargetAddr::Domain("example.com".into()), 443, Network::Tcp)
}

#[tokio::test]
async fn empty_udp_datagram_is_skipped_and_the_session_keeps_sending() {
    let (mut server, tls) = Mock::start(Mode::Udp);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    let session = client.open_udp().unwrap();
    let target = Target::new(TargetAddr::Domain("example.com".into()), 53, Network::Udp);

    timeout(DEADLINE, session.send(&target, b""))
        .await
        .unwrap()
        .unwrap();
    timeout(DEADLINE, session.send(&target, b"after"))
        .await
        .unwrap()
        .unwrap();

    let wire = timeout(DEADLINE, connection.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let message = decode_udp_message(&wire).unwrap();
    assert_eq!(message.session_id, session.session_id());
    assert_eq!(message.payload, b"after");
}

#[tokio::test]
async fn tcp_response_deadline_resets_stream_and_releases_slot() {
    let (server, tls) = Mock::start(Mode::TcpStall);
    let mut config = server.config();
    config.limits.operation_timeout = Duration::from_millis(150);
    config.limits.max_tcp_streams = 1;
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let error = timeout(DEADLINE, stream.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(hysteria_error(&error), HysteriaError::Timeout);
    drop(stream);
    timeout(DEADLINE, async {
        while !server.tcp_cancelled.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // A second attempt reaches the peer (then times out), rather than leaking
    // the only local slot from the cancelled request.
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let error = timeout(DEADLINE, stream.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::Timeout);
    client.close();
}

#[tokio::test]
async fn largest_tcp_limit_is_admitted_and_one_past_it_is_refused() {
    const LARGEST: usize = 1024;
    let (server, tls) = Mock::start(Mode::Hold);
    let mut config = server.config();
    config.limits.max_tcp_streams = LARGEST + 1;
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.limits.max_tcp_streams = LARGEST;
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    timeout(DEADLINE, async {
        let mut streams = Vec::new();
        for _ in 0..LARGEST {
            streams.push(client.open_tcp(&target()).await.unwrap());
        }
        assert!(matches!(
            client.open_tcp(&target()).await,
            Err(HysteriaError::SessionLimit)
        ));
        drop(streams.pop());
        streams.push(client.open_tcp(&target()).await.unwrap());
    })
    .await
    .unwrap();
    client.close();
}

#[tokio::test]
async fn tcp_response_preserves_prefetched_application_bytes() {
    let (server, tls) = Mock::start(Mode::Prefetch);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"prefetched-data");
}

/// A refusal ends a write that waits for the peer's credit as well as the read
/// that finds it.
#[tokio::test]
async fn tcp_refusal_wakes_a_blocked_write() {
    let (server, tls) = Mock::start(Mode::TcpRejected);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let stream = client.open_tcp(&target()).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    // More than the stream's send window, which the peer never reads.
    let upload = tokio::spawn(async move { write.write_all(&vec![0; 16 << 20]).await });
    // The write is waiting by the time anyone looks at the response.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!upload.is_finished());
    let error = timeout(DEADLINE, read.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::TcpRejected);
    let error = timeout(DEADLINE, upload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::TcpRejected);
}

/// The server answers only once it has the application's bytes, so a client
/// that held them back until the response would never finish.
#[tokio::test]
async fn tcp_sends_application_bytes_before_the_response() {
    let (server, tls) = Mock::start(Mode::EarlyData);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, async {
        let mut stream = client.open_tcp(&target()).await.unwrap();
        stream.write_all(b"early").await.unwrap();
        stream.read_to_end(&mut output).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(output, b"early");
}

fn hysteria_error(error: &io::Error) -> HysteriaError {
    *error
        .get_ref()
        .and_then(|error| error.downcast_ref())
        .expect("a Hysteria error")
}

#[tokio::test]
async fn tcp_half_close_keeps_the_receive_direction_open() {
    let (server, tls) = Mock::start(Mode::HalfClose);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    stream.write_all(b"reply after FIN").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"reply after FIN");
}

#[tokio::test]
async fn tcp_failure_status_and_malformed_headers_fail_without_server_text() {
    for (mode, expected, kind) in [
        (
            Mode::TcpRejected,
            HysteriaError::TcpRejected,
            io::ErrorKind::ConnectionRefused,
        ),
        (
            Mode::TcpMalformed,
            HysteriaError::TcpResponse,
            io::ErrorKind::InvalidData,
        ),
    ] {
        let (server, tls) = Mock::start(mode);
        let client = HysteriaClient::connect(server.config(), &tls)
            .await
            .unwrap();
        let mut stream = client.open_tcp(&target()).await.unwrap();
        // The failure stays: later reads and writes do not reach the peer.
        for _ in 0..2 {
            let error = timeout(DEADLINE, stream.read(&mut [0; 16]))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(hysteria_error(&error), expected);
            assert!(!format!("{error} {error:?}").contains("secret"));
        }
        let error = stream.write(b"late").await.unwrap_err();
        assert_eq!(hysteria_error(&error), expected);
        assert!(client.is_live());
    }
}

struct Protector {
    calls: AtomicUsize,
    reject: bool,
}
impl SocketProtector for Protector {
    fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.reject {
            Err(io::Error::other("synthetic rejection"))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn socket_protection_precedes_handshake_and_tls_remains_verified() {
    let (server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(Protector {
        calls: AtomicUsize::new(0),
        reject: true,
    });
    let protected = tls.with_socket_protector(protector.clone());
    assert_eq!(
        HysteriaClient::connect(server.config(), &protected)
            .await
            .err(),
        Some(HysteriaError::SocketProtection)
    );
    assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    assert!(!server.driver.is_finished());
    // System trust must reject the generated local self-signed certificate.
    assert_eq!(
        HysteriaClient::connect(server.config(), &TlsConnector::system().unwrap())
            .await
            .err(),
        Some(HysteriaError::Connect)
    );
    let (server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(Protector {
        calls: AtomicUsize::new(0),
        reject: false,
    });
    let protected = tls.with_socket_protector(protector.clone());
    let client = HysteriaClient::connect(server.config(), &protected)
        .await
        .unwrap();
    assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    client.close();
}

#[tokio::test]
async fn config_validation_happens_before_opening_a_socket() {
    let (server, tls) = Mock::start(Mode::Good);
    let mut config = server.config();
    config.limits.udp_queue_bytes = usize::MAX;
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.auth = zeroize::Zeroizing::new("bad\r\nheader".into());
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.tls.fingerprint = Some("chrome".into());
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.tls.alpn = vec!["h2".into()];
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    assert!(!server.driver.is_finished());
}

#[tokio::test]
async fn dedicated_endpoint_advertises_zero_length_local_cid() {
    let (server, tls) = Mock::start(Mode::Good);
    let capture = tokio::net::UdpSocket::bind(support::localhost())
        .await
        .unwrap();
    let mut config = server.config();
    config.remote_addr = capture.local_addr().unwrap();
    let connecting = tokio::spawn(async move { HysteriaClient::connect(config, &tls).await });
    let mut packet = [0u8; 2048];
    let (len, _) = timeout(DEADLINE, capture.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    connecting.abort();
    assert!(len >= 1200, "QUIC Initial minimum datagram size");
    assert_eq!(packet[0] & 0xc0, 0xc0, "QUIC long header");
    assert_eq!(&packet[1..5], &1u32.to_be_bytes(), "QUIC v1");
    let destination_len = packet[5] as usize;
    assert!(destination_len >= 8, "initial server CID remains nonempty");
    assert_eq!(packet[6 + destination_len], 0, "empty client source CID");
}

#[tokio::test]
async fn rebind_from_host_thread_preserves_connection_and_protects_each_socket() {
    #[derive(Default)]
    struct Count(AtomicUsize);
    impl SocketProtector for Count {
        fn protect(&self, _: SocketHandle) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    let (mut server, tls) = Mock::start(Mode::Good);
    let count = Arc::new(Count::default());
    let tls = tls.with_socket_protector(count.clone());
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    let old = client.local_addr().unwrap();
    // A plain host thread has no Tokio context, as with the Swift/FFI caller.
    let host = client.clone();
    std::thread::spawn(move || {
        for _ in 0..100 {
            assert!(host.rebind());
        }
    })
    .join()
    .unwrap();
    timeout(DEADLINE, async {
        while client.local_addr().unwrap() == old {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(count.0.load(Ordering::SeqCst), 2);
    assert!(client.is_live());
    assert!(connection.close_reason().is_none());
    client.close();
    assert!(!client.rebind());
    timeout(DEADLINE, connection.closed()).await.unwrap();
}

/// After an outage as long as the idle timeout the server may have dropped
/// the connection, which it says nothing of. What the client sent into the
/// outage keeps its own end alive for longer; no new flow belongs there.
#[tokio::test]
async fn a_connection_the_server_may_have_forgotten_takes_no_new_flows() {
    let (server, tls) = Mock::start(Mode::Hold);
    let mut config = server.config();
    let idle = Duration::from_secs(1);
    config.quic.max_idle_timeout = idle;
    let remote = config.remote_addr;
    let path = tokio::net::UdpSocket::bind(support::localhost())
        .await
        .unwrap();
    config.remote_addr = path.local_addr().unwrap();
    let (relay, mut down) = (Arc::new(path), tokio::sync::watch::channel(false));
    let relay = tokio::spawn(async move {
        let mut client = None;
        let mut buffer = [0; 65536];
        loop {
            let (n, source) = tokio::select! {
                // What the client sends from now on is read by nobody.
                _ = down.1.changed() => return pending::<()>().await,
                received = relay.recv_from(&mut buffer) => received.unwrap(),
            };
            let to = if source == remote {
                client.unwrap()
            } else {
                client = Some(source);
                remote
            };
            relay.send_to(&buffer[..n], to).await.unwrap();
        }
    });
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    assert!(client.takes_new_flows());

    tokio::time::sleep(idle / 2).await;
    down.0.send_replace(true);
    let _flow = client.open_tcp(&target()).await.unwrap();
    assert!(client.takes_new_flows(), "the server's time is not over");
    tokio::time::sleep(idle * 3 / 4).await;
    assert!(client.is_live(), "the flow it has may yet be answered");
    assert!(!client.takes_new_flows());
    client.close();
    relay.abort();
}

#[tokio::test]
async fn rebind_protection_failure_closes_live_connection() {
    #[derive(Default)]
    struct RejectSecond(AtomicUsize);
    impl SocketProtector for RejectSecond {
        fn protect(&self, _: SocketHandle) -> io::Result<()> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
    }
    let (mut server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(RejectSecond::default());
    let tls = tls.with_socket_protector(protector.clone());
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    assert!(client.rebind());
    timeout(DEADLINE, connection.closed()).await.unwrap();
    assert!(!client.is_live());
    assert!(client.local_addr().is_err());
    assert!(!client.rebind());
    assert_eq!(protector.0.load(Ordering::SeqCst), 2);
}

/// An upload leaves at most the connection's send window unacknowledged in
/// quinn's send buffer before its writes wait, and that window opens at
/// 1 MiB (2 MiB before 0.12.0). The peer acknowledges nothing while this
/// single-threaded runtime is busy writing, so the figure is quinn's own
/// count of buffered bytes (the TCP request header included), not anything
/// an allocator or the peer holds.
#[tokio::test]
async fn an_upload_buffers_at_most_the_send_window_floor() {
    const KIB: usize = 1024;
    let (server, tls) = Mock::start(Mode::Sink);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let chunk = vec![0x5a; 128 * 1024];
    let mut written = 0;
    poll_fn(|cx| loop {
        match Pin::new(&mut stream).poll_write(cx, &chunk) {
            Poll::Ready(Ok(count)) => written += count,
            Poll::Ready(Err(error)) => panic!("upload failed: {error}"),
            Poll::Pending => return Poll::Ready(()),
        }
    })
    .await;
    client.close();
    // The TCP request header may still wait for its acknowledgement.
    assert!(
        (1024 * KIB - 4 * KIB..=1024 * KIB).contains(&written),
        "the upload buffered {written} bytes"
    );
}
