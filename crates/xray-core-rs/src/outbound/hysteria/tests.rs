use super::*;
use async_trait::async_trait;
use std::sync::atomic::AtomicUsize;
use tokio::sync::Notify;

fn configured() -> OutboundConfig {
    xray_config::parse_xray_json(include_str!(
        "../../../../../tests/fixtures/configs/hysteria2.json"
    ))
    .unwrap()
    .config
    .outbounds
    .remove(0)
}

#[derive(Default)]
struct PendingDns {
    entered: Notify,
    active: AtomicUsize,
    calls: AtomicUsize,
}
struct Active<'a>(&'a AtomicUsize);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait]
impl DnsResolver for PendingDns {
    async fn resolve(&self, _domain: &str, _port: u16) -> Result<SocketAddr, TransportError> {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _active = Active(&self.active);
        self.entered.notify_one();
        std::future::pending().await
    }
}

#[test]
fn typed_hysteria_contract_is_checked_before_runtime_start() {
    for mutation in 0..7 {
        let mut config = configured();
        match mutation {
            0 => config.stream.network = Network::Tcp,
            1 => config.stream.security = StreamSecurity::None,
            2 => {
                if let StreamSecurity::Tls(tls) = &mut config.stream.security {
                    tls.allow_insecure = true;
                }
            }
            3 => {
                if let StreamSecurity::Tls(tls) = &mut config.stream.security {
                    tls.fingerprint = Some("chrome".into());
                }
            }
            4 => {
                if let StreamSecurity::Tls(tls) = &mut config.stream.security {
                    tls.alpn = vec!["h2".into()];
                }
            }
            5 => {
                if let StreamTransport::Hysteria(auth) = &mut config.stream.transport {
                    auth.auth = zeroize::Zeroizing::new("secret\r\n".into());
                }
            }
            6 => {
                if let OutboundSettings::Hysteria(server) = &mut config.settings {
                    server.port = 0;
                }
            }
            _ => unreachable!(),
        }
        assert!(HysteriaOutbound::new(&config).is_err());
        let mut whole = xray_config::parse_xray_json(include_str!(
            "../../../../../tests/fixtures/configs/hysteria2.json"
        ))
        .unwrap()
        .config;
        whole.outbounds[0] = config;
        assert!(
            crate::Core::new(whole).is_err(),
            "typed invalid config must fail before start"
        );
    }
}

#[test]
fn salamander_packet_size_reaches_the_carrier_as_gecko() {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/configs/hysteria2.json"
    ))
    .unwrap();
    value["outbounds"][0]["streamSettings"]["finalmask"] = serde_json::json!({"udp":[
        {"type":"salamander","settings":{"password":"synthetic-secret","packetSize":"400-200"}}
    ]});
    let config = xray_config::parse_xray_json(&value.to_string())
        .unwrap()
        .config
        .outbounds
        .remove(0);
    let outbound = HysteriaOutbound::new(&config).unwrap();
    assert_eq!(outbound.inner.carrier.gecko, GeckoPacketSize::new(200, 400));
    // Typed configs outside Gecko's bounds, or without Salamander, fail.
    for (from, to, password) in [
        (0, 10, true),
        (1, 2049, true),
        (1, 70_000, true),
        (1, 10, false),
    ] {
        let mut invalid = config.clone();
        let StreamTransport::Hysteria(settings) = &mut invalid.stream.transport else {
            panic!()
        };
        settings.gecko_packet_size = Some(xray_config::FragmentRange { from, to });
        if !password {
            settings.salamander_password = None;
        }
        assert!(HysteriaOutbound::new(&invalid).is_err(), "{from}-{to}");
    }
}

#[test]
fn a_header_custom_mask_reaches_the_carrier_at_its_place() {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/configs/hysteria2.json"
    ))
    .unwrap();
    value["outbounds"][0]["streamSettings"]["finalmask"] = serde_json::json!({"udp":[
        {"type":"header-custom","settings":{"mode":"standalone",
            "client":[{"type":"str","packet":"hi"}],"server":[{"type":"str","packet":"ok"}]}},
        {"type":"salamander","settings":{"password":"synthetic-secret"}}
    ],"quicParams":{"disableChromeParrot":true}});
    let config = xray_config::parse_xray_json(&value.to_string())
        .unwrap()
        .config
        .outbounds
        .remove(0);
    let outbound = HysteriaOutbound::new(&config).unwrap();
    let header = outbound.inner.carrier.header_custom.as_ref().unwrap();
    assert!(header.config.standalone);
    assert_eq!(header.config.client[0].packet, b"hi");
    assert_eq!(header.config.server[0].packet, b"ok");
    assert!(header.before_salamander);
    assert!(!header.before_noise);
}

#[test]
fn a_sudoku_mask_reaches_the_carrier_at_its_place() {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/configs/hysteria2.json"
    ))
    .unwrap();
    value["outbounds"][0]["streamSettings"]["finalmask"] = serde_json::json!({"udp":[
        {"type":"salamander","settings":{"password":"synthetic-secret"}},
        {"type":"sudoku","settings":{"password":"synthetic-sudoku","paddingMax":7}}
    ],"quicParams":{"disableChromeParrot":true}});
    let config = xray_config::parse_xray_json(&value.to_string())
        .unwrap()
        .config
        .outbounds
        .remove(0);
    let outbound = HysteriaOutbound::new(&config).unwrap();
    let sudoku = outbound.inner.carrier.sudoku.as_ref().unwrap();
    assert_eq!(sudoku.config.password, "synthetic-sudoku");
    assert_eq!(sudoku.config.padding_max, 7);
    assert!(!sudoku.before_salamander);
    assert!(!sudoku.before_noise);
    assert!(!sudoku.before_header_custom);
}

#[test]
fn an_xdns_mask_reaches_the_carrier() {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/configs/hysteria2.json"
    ))
    .unwrap();
    value["outbounds"][0]["streamSettings"]["finalmask"] = serde_json::json!({"udp":[
        {"type":"salamander","settings":{"password":"synthetic-secret"}},
        {"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"edns0":4096}],
            "resolvers":[{"addrs":["192.0.2.53"]}]}}
    ],"quicParams":{"disableChromeParrot":true}});
    let config = xray_config::parse_xray_json(&value.to_string())
        .unwrap()
        .config
        .outbounds
        .remove(0);
    let outbound = HysteriaOutbound::new(&config).unwrap();
    let xdns = outbound.inner.carrier.xdns.as_ref().unwrap();
    assert_eq!(xdns.domains[0].name, "t.example.com");
    assert_eq!(xdns.domains[0].edns0, 4096);
    assert_eq!(
        xdns.resolvers,
        [xray_transport::xdns::XdnsResolver::Udp(vec![
            "192.0.2.53:53".parse().unwrap()
        ])]
    );
    assert!(outbound.inner.carrier.salamander_password.is_some());
}

#[test]
fn hysteria_quic_params_follow_xrays_hysteria_dialer() {
    let (quic, receive) = hysteria_quic_config(None).unwrap();
    assert_eq!(quic.max_idle_timeout, Duration::from_secs(30));
    assert_eq!(quic.congestion, H3Congestion::BbrStandard);
    assert_eq!(quic.keep_alive_interval, None);
    assert_eq!(receive, 0);

    let base = QuicParamsSettings {
        brutal_up_bytes_per_sec: 1_250_000,
        brutal_down_bytes_per_sec: 2_500_000,
        ..QuicParamsSettings::default()
    };
    // The default and `brutal` modes negotiate; the rest ignore the rates.
    for (congestion, expected) in [
        (
            xray_config::QuicCongestion::Default,
            H3Congestion::Brutal {
                up_bytes_per_second: 1_250_000,
                bbr_profile: H3BbrProfile::Standard,
            },
        ),
        (
            xray_config::QuicCongestion::Brutal,
            H3Congestion::Brutal {
                up_bytes_per_second: 1_250_000,
                bbr_profile: H3BbrProfile::Standard,
            },
        ),
        (xray_config::QuicCongestion::Bbr, H3Congestion::BbrStandard),
        (xray_config::QuicCongestion::Reno, H3Congestion::Reno),
        (
            xray_config::QuicCongestion::ForceBrutal,
            H3Congestion::ForceBrutal {
                bytes_per_second: 1_250_000,
            },
        ),
    ] {
        let settings = QuicParamsSettings {
            congestion,
            ..base.clone()
        };
        let (quic, receive) = hysteria_quic_config(Some(&settings)).unwrap();
        assert_eq!(quic.congestion, expected, "{congestion:?}");
        assert_eq!(receive, 2_500_000, "brutalDown is announced in every mode");
    }

    // Without its own rate the client stays on BBR.
    let (quic, _) = hysteria_quic_config(Some(&QuicParamsSettings::default())).unwrap();
    assert_eq!(quic.congestion, H3Congestion::BbrStandard);

    // The profile chooses the BBR, directly or when the server announces no
    // rate.
    for (profile, bbr, h3_profile) in [
        (
            xray_config::QuicBbrProfile::Conservative,
            H3Congestion::BbrConservative,
            H3BbrProfile::Conservative,
        ),
        (
            xray_config::QuicBbrProfile::Aggressive,
            H3Congestion::BbrAggressive,
            H3BbrProfile::Aggressive,
        ),
    ] {
        for congestion in [
            xray_config::QuicCongestion::Default,
            xray_config::QuicCongestion::Bbr,
        ] {
            let settings = QuicParamsSettings {
                congestion,
                bbr_profile: profile,
                ..QuicParamsSettings::default()
            };
            let (quic, _) = hysteria_quic_config(Some(&settings)).unwrap();
            assert_eq!(quic.congestion, bbr, "{congestion:?} {profile:?}");
        }
        let settings = QuicParamsSettings {
            bbr_profile: profile,
            ..base.clone()
        };
        let (quic, _) = hysteria_quic_config(Some(&settings)).unwrap();
        assert_eq!(
            quic.congestion,
            H3Congestion::Brutal {
                up_bytes_per_second: 1_250_000,
                bbr_profile: h3_profile,
            }
        );
    }

    let (quic, _) = hysteria_quic_config(Some(&QuicParamsSettings {
        init_stream_receive_window: 8 * 1024 * 1024,
        max_stream_receive_window: 16 * 1024 * 1024,
        init_connection_receive_window: 20 * 1024 * 1024,
        max_idle_timeout_secs: 60,
        keep_alive_period_secs: 10,
        max_incoming_streams: 64,
        disable_gso: true,
        brutal_disable_loss_compensation: true,
        ..QuicParamsSettings::default()
    }))
    .unwrap();
    assert_eq!(
        quic.initial_stream_receive_window,
        16 * 1024 * 1024,
        "quinn keeps the window fixed: the larger value wins"
    );
    assert_eq!(quic.max_stream_receive_window, None);
    assert_eq!(quic.initial_connection_receive_window, 20 * 1024 * 1024);
    assert_eq!(quic.max_idle_timeout, Duration::from_secs(60));
    assert_eq!(quic.keep_alive_interval, Some(Duration::from_secs(10)));
    assert_eq!(
        quic.max_incoming_bidirectional_streams,
        H3QuicConfig::default().max_incoming_bidirectional_streams,
        "Xray's Hysteria dialer leaves the incoming-stream limit alone"
    );
    assert!(quic.disable_gso && quic.brutal_disable_loss_compensation);

    let debug = QuicParamsSettings {
        debug: true,
        ..QuicParamsSettings::default()
    };
    assert!(hysteria_quic_config(Some(&debug)).is_err());
}

#[tokio::test]
async fn hysteria_close_cancels_bootstrap_and_waiting_callers() {
    let outbound = HysteriaOutbound::new(&configured()).unwrap();
    let dns = Arc::new(PendingDns::default());
    let dialer = Arc::new(TransportDialer::system().unwrap());
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let outbound = outbound.clone();
        let dns = dns.clone();
        let dialer = dialer.clone();
        attempts.spawn(async move { outbound.open_udp(dns.as_ref(), &dialer).await.err() });
    }
    dns.entered.notified().await;
    outbound.close();
    while let Some(result) = tokio::time::timeout(Duration::from_secs(1), attempts.join_next())
        .await
        .unwrap()
    {
        assert!(matches!(
            result.unwrap(),
            Some(CoreError::Hysteria(HysteriaError::Closed))
        ));
    }
    assert_eq!(dns.active.load(Ordering::SeqCst), 0);
    assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        outbound.open_udp(dns.as_ref(), &dialer).await,
        Err(CoreError::Hysteria(HysteriaError::Closed))
    ));
}

#[tokio::test(start_paused = true)]
async fn hysteria_total_deadline_and_caller_cancellation_release_single_flight() {
    let outbound = HysteriaOutbound::new(&configured()).unwrap();
    let dns = PendingDns::default();
    let dialer = TransportDialer::system().unwrap();
    let start = tokio::time::Instant::now();
    assert!(matches!(
        outbound.open_udp(&dns, &dialer).await,
        Err(CoreError::Hysteria(HysteriaError::Timeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    assert_eq!(dns.active.load(Ordering::SeqCst), 0);
    for _ in 0..2 {
        assert!(
            tokio::time::timeout(Duration::from_millis(1), outbound.open_udp(&dns, &dialer))
                .await
                .is_err()
        );
        assert_eq!(dns.active.load(Ordering::SeqCst), 0);
    }
    assert_eq!(
        dns.calls.load(Ordering::SeqCst),
        3,
        "cancelled owner must release the connection admission lock"
    );
}

#[test]
fn connect_attempts_share_the_dial_deadline_by_address_count() {
    // The dial's deadline is the default policy `handshake`, which also
    // bounds the open waiting on it.
    assert_eq!(
        DIAL_DEADLINE,
        crate::policy::EffectivePolicy::default().handshake
    );
    // A lone address gets eight seconds, leaving two for admission and DNS.
    assert_eq!(attempt_timeout(1, DIAL_DEADLINE), Duration::from_secs(8));
    // Several get three each while others wait, and the last what is left.
    assert_eq!(attempt_timeout(2, DIAL_DEADLINE), Duration::from_secs(3));
    assert_eq!(
        attempt_timeout(1, Duration::from_secs(7)),
        Duration::from_secs(7)
    );
    // No attempt outlives the deadline.
    assert_eq!(
        attempt_timeout(8, Duration::from_secs(1)),
        Duration::from_secs(1)
    );
    assert_eq!(attempt_timeout(1, Duration::ZERO), Duration::ZERO);
}

/// A UDP socket that reads every datagram and answers none, with the time
/// since `start` when its first datagram came.
async fn silent_server(
    start: tokio::time::Instant,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<Duration>,
    tokio::task::JoinHandle<()>,
) {
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = socket.local_addr().unwrap();
    let (first, first_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut first = Some(first);
        let mut buffer = [0; 2048];
        while socket.recv_from(&mut buffer).await.is_ok() {
            if let Some(first) = first.take() {
                let _ = first.send(start.elapsed());
            }
        }
    });
    (address, first_rx, task)
}

struct FixedDns(Vec<SocketAddr>);
#[async_trait]
impl DnsResolver for FixedDns {
    async fn resolve(&self, _domain: &str, _port: u16) -> Result<SocketAddr, TransportError> {
        Ok(self.0[0])
    }
    async fn resolve_all(
        &self,
        _domain: &str,
        _port: u16,
    ) -> Result<xray_transport::DnsLookup, TransportError> {
        Ok(xray_transport::DnsLookup::new(self.0.iter().copied(), None))
    }
}

#[tokio::test(start_paused = true)]
async fn a_lone_server_address_gets_eight_seconds_to_connect() {
    let start = tokio::time::Instant::now();
    let (server, first, silent) = silent_server(start).await;
    let mut config = configured();
    let OutboundSettings::Hysteria(settings) = &mut config.settings else {
        panic!()
    };
    settings.server = TargetAddr::Ip(server.ip());
    settings.port = server.port();
    let outbound = HysteriaOutbound::new(&config).unwrap();
    let dialer = TransportDialer::system().unwrap();
    assert!(matches!(
        outbound.open_udp(&PendingDns::default(), &dialer).await,
        Err(CoreError::Hysteria(HysteriaError::Timeout))
    ));
    assert_eq!(start.elapsed(), LAST_ATTEMPT_TIMEOUT);
    // The paused clock may run on before the datagram is read, so its time
    // is an upper bound.
    assert!(first.await.unwrap() < CANDIDATE_ATTEMPT_TIMEOUT);
    silent.abort();
}

#[tokio::test(start_paused = true)]
async fn later_server_addresses_get_three_seconds_and_the_last_the_rest() {
    let start = tokio::time::Instant::now();
    let (first_server, first_reached, first_silent) = silent_server(start).await;
    let (last_server, last_reached, last_silent) = silent_server(start).await;
    let outbound = HysteriaOutbound::new(&configured()).unwrap();
    let dialer = TransportDialer::system().unwrap();
    let dns = FixedDns(vec![first_server, last_server]);
    assert!(matches!(
        outbound.open_udp(&dns, &dialer).await,
        Err(CoreError::Hysteria(HysteriaError::Timeout))
    ));
    assert_eq!(start.elapsed(), DIAL_DEADLINE);
    // The first address had three seconds, and the last the seven left. The
    // paused clock may run on before a datagram is read, so its time is an
    // upper bound.
    assert!(first_reached.await.unwrap() < CANDIDATE_ATTEMPT_TIMEOUT);
    let last = last_reached.await.unwrap();
    assert!(
        (CANDIDATE_ATTEMPT_TIMEOUT..DIAL_DEADLINE - CANDIDATE_ATTEMPT_TIMEOUT).contains(&last),
        "{last:?}"
    );
    first_silent.abort();
    last_silent.abort();
}

/// A dial that is waiting for its server when the network changes goes on
/// from a fresh socket at once: the one it has may belong to a network that
/// is gone, and its next ClientHello from there would be seconds away. Its
/// time stays the attempt's.
#[tokio::test]
async fn a_dial_in_progress_starts_afresh_when_the_network_changes() {
    let server = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    let mut config = configured();
    let OutboundSettings::Hysteria(settings) = &mut config.settings else {
        panic!()
    };
    settings.server = TargetAddr::Ip(address.ip());
    settings.port = address.port();
    let outbound = HysteriaOutbound::new(&config).unwrap();
    let dialer = TransportDialer::system().unwrap();
    let dns = PendingDns::default();
    let start = tokio::time::Instant::now();
    let flow = async {
        let result = outbound.open_udp(&dns, &dialer).await;
        (result.is_err(), start.elapsed())
    };
    let network = async {
        let mut datagram = [0; 2048];
        let (_, first) = server.recv_from(&mut datagram).await.unwrap();
        for _ in 0..2 {
            let mut known = vec![first];
            while let Ok(received) =
                tokio::time::timeout(Duration::from_millis(200), server.recv_from(&mut datagram))
                    .await
            {
                known.push(received.unwrap().1);
            }
            assert!(!outbound.rebind(), "a dial is not a session to move");
            tokio::time::timeout(Duration::from_secs(5), async {
                while known.contains(&server.recv_from(&mut datagram).await.unwrap().1) {}
            })
            .await
            .expect("a ClientHello from a fresh socket");
        }
    };
    let ((failed, took), ()) = tokio::join!(flow, network);
    assert!(failed);
    assert!(took >= LAST_ATTEMPT_TIMEOUT, "{took:?}");
    assert!(took < DIAL_DEADLINE, "{took:?}");
}

#[path = "../../../../xray-transport/tests/hysteria/support.rs"]
mod rebind_reference;

#[tokio::test]
#[ignore = "requires pinned Xray/native Hysteria; use the interop scripts"]
async fn hysteria_stream_budgets_bound_overflow_and_release_slots_without_reconnecting() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(20), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let _echo = rebind_reference::Task(tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        tasks.spawn(async move {
                            let (mut read, mut write) = stream.split();
                            let _ = tokio::io::copy(&mut read, &mut write).await;
                        });
                    },
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        }));
        let server = rebind_reference::ReferenceServer::start().await;
        let mut config = configured();
        let OutboundSettings::Hysteria(settings) = &mut config.settings else {
            panic!()
        };
        settings.server = TargetAddr::Ip(server.address.ip());
        settings.port = server.address.port();
        let StreamSecurity::Tls(tls) = &mut config.stream.security else {
            panic!()
        };
        tls.server_name = Some("localhost".into());
        let StreamTransport::Hysteria(auth) = &mut config.stream.transport else {
            panic!()
        };
        auth.auth = zeroize::Zeroizing::new(rebind_reference::AUTH.into());
        let dialer = TransportDialer::with_tls_connector(server.connector.clone());
        let dns = PendingDns::default();
        let target = Target::new(
            RoutingTargetAddr::Ip(target_addr.ip()),
            target_addr.port(),
            RoutingNetwork::Tcp,
        );
        for limits in [
            crate::HysteriaStreamLimits::default(),
            crate::HysteriaStreamLimits::new(80, 48).unwrap(),
        ] {
            let outbound = HysteriaOutbound::with_stream_limits(&config, limits).unwrap();
            let mut streams = Vec::new();
            for _ in 0..limits.max_tcp_streams() {
                streams.push(outbound.open_tcp(&target, &dns, &dialer).await.unwrap());
            }
            assert!(matches!(
                outbound.open_tcp(&target, &dns, &dialer).await,
                Err(CoreError::Hysteria(HysteriaError::SessionLimit))
            ));
            drop(streams.pop());
            streams.push(outbound.open_tcp(&target, &dns, &dialer).await.unwrap());
            let mut sessions = Vec::new();
            for _ in 0..limits.max_udp_sessions() {
                sessions.push(outbound.open_udp(&dns, &dialer).await.unwrap());
            }
            // A UDP session past the cap takes the place of the least
            // recently active one, here the oldest, which ends.
            sessions.push(outbound.open_udp(&dns, &dialer).await.unwrap());
            assert_eq!(sessions[0].recv().await.err(), Some(HysteriaError::Closed));
            drop(sessions.remove(0));
            streams[0].write_all(b"still live").await.unwrap();
            let mut reply = [0; 10];
            streams[0].read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"still live");
            let client = outbound.client(&dns, &dialer).await.unwrap();
            assert_eq!(
                client.active_udp_sessions(),
                limits.max_udp_sessions() as usize
            );
            assert_eq!(client.evicted_udp_sessions(), 1);
            outbound.close();
            assert!(!client.is_live());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires pinned Xray/native Hysteria; use the interop scripts"]
async fn hysteria_rebind_during_auth_is_not_lost_and_idle_clients_stay_lazy() {
    struct DuringProtect {
        owner: std::sync::Weak<SessionOwner>,
        calls: AtomicUsize,
    }
    impl xray_transport::SocketProtector for DuringProtect {
        fn protect(&self, _: xray_transport::SocketHandle) -> std::io::Result<()> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let outbound = HysteriaOutbound {
                    inner: self.owner.upgrade().unwrap(),
                };
                assert!(!outbound.rebind());
            }
            Ok(())
        }
    }
    let server = rebind_reference::ReferenceServer::start().await;
    let mut config = configured();
    let OutboundSettings::Hysteria(settings) = &mut config.settings else {
        panic!()
    };
    settings.server = TargetAddr::Ip(server.address.ip());
    settings.port = server.address.port();
    let StreamSecurity::Tls(tls) = &mut config.stream.security else {
        panic!()
    };
    tls.server_name = Some("localhost".into());
    let StreamTransport::Hysteria(auth) = &mut config.stream.transport else {
        panic!()
    };
    auth.auth = zeroize::Zeroizing::new(rebind_reference::AUTH.into());
    let outbound = HysteriaOutbound::new(&config).unwrap();
    assert!(!outbound.rebind());
    assert!(outbound.inner.session.lock().unwrap().is_none());
    let protector = Arc::new(DuringProtect {
        owner: Arc::downgrade(&outbound.inner),
        calls: AtomicUsize::new(0),
    });
    let dialer = TransportDialer::with_tls_connector(server.connector.clone())
        .with_socket_protector(protector.clone());
    let dns = PendingDns::default();
    let _flow = outbound.open_udp(&dns, &dialer).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while protector.calls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(protector.calls.load(Ordering::SeqCst), 2);
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
    outbound.close();
    assert!(!outbound.rebind());
}
