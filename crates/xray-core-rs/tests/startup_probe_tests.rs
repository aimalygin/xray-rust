use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use xray_config::{
    CoreConfig, DnsQueryStrategy, DnsServerConfig, InboundConfig, InboundProtocol, Network,
    OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig, RoutingConfig, RoutingRule,
    StreamSecurity, StreamSettings, StreamTransport,
};
use xray_core_rs::{
    Core, CoreError, CoreState, DnsBootstrapMode, OutboundHealthFailure, OutboundProbeError,
    OutboundProbeOutcome, RuntimeLogConfig, RuntimeLogger, StartupProbeError, StartupProbeOptions,
    TunRuntimeOptions, MAX_OUTBOUND_PROBE_TIMEOUT,
};
use xray_transport::{DnsResolver, TransportDialer, TransportError};

fn freedom(tag: &str) -> OutboundConfig {
    OutboundConfig {
        mux: None,
        tag: Some(tag.to_owned()),
        proxy_settings: None,
        stream: StreamSettings {
            tcp_proxy_protocol: None,
            network: Network::Tcp,
            transport: StreamTransport::Raw,
            security: StreamSecurity::None,
            quic_params: None,
            tcp_fragment: None,
            tcp_header_custom: None,
            udp_header_custom: None,
            tcp_sudoku: None,
            tcp_xmc: None,
            udp_xdns: None,
            udp_realm: None,
            udp_xicmp: None,
            udp_salamander: None,
            raw_http_header: None,
            udp_sudoku: None,
            udp_noise: None,
            socket_options: None,
        },
        settings: OutboundSettings::Freedom(Default::default()),
    }
}

fn config_with_outbounds(outbounds: Vec<OutboundConfig>, default: Option<&str>) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("socks-in".to_owned()),
            protocol: InboundProtocol::Socks(Default::default()),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds,
        default_outbound_tag: default.map(ToOwned::to_owned),
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

#[derive(Debug)]
struct StaticDnsResolver {
    domain: &'static str,
    addr: SocketAddr,
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        if domain == self.domain && port == self.addr.port() {
            Ok(self.addr)
        } else {
            Err(TransportError::NoResolvedAddress(domain.to_owned(), port))
        }
    }
}

#[derive(Debug)]
struct DelayedDnsResolver {
    domain: &'static str,
    addr: SocketAddr,
    delay: Duration,
}

#[async_trait]
impl DnsResolver for DelayedDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        tokio::time::sleep(self.delay).await;
        if domain == self.domain && port == self.addr.port() {
            Ok(self.addr)
        } else {
            Err(TransportError::NoResolvedAddress(domain.to_owned(), port))
        }
    }
}

async fn spawn_http_status_once(status: u16, expected_target: &'static str) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 512];
        let read = stream.read(&mut request).await.unwrap();
        assert!(String::from_utf8_lossy(&request[..read])
            .starts_with(&format!("GET {expected_target} HTTP/1.1\r\n")));
        let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n");
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    addr
}

async fn spawn_udp_dns_a_once(answer: Ipv4Addr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 1232];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = &buffer[..len];
        assert!(query.len() >= 16, "DNS query must contain one question");
        let record_type = u16::from_be_bytes([query[len - 4], query[len - 3]]);
        assert_eq!(record_type, 1, "fixture expects one IPv4 query");

        let mut response = Vec::with_capacity(query.len() + 16);
        response.extend_from_slice(&query[..2]);
        response.extend_from_slice(&0x8180_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&0xC00C_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&answer.octets());
        socket.send_to(&response, peer).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_http_status_then_echo_once(
    status: u16,
    expected_target: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut probe, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 512];
        let read = probe.read(&mut request).await.unwrap();
        assert!(String::from_utf8_lossy(&request[..read])
            .starts_with(&format!("GET {expected_target} HTTP/1.1\r\n")));
        let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n");
        probe.write_all(response.as_bytes()).await.unwrap();
        drop(probe);

        let (mut tunneled, _) = listener.accept().await.unwrap();
        let mut byte = [0_u8; 1];
        tunneled.read_exact(&mut byte).await.unwrap();
        tunneled.write_all(&byte).await.unwrap();
    });
    (addr, handle)
}

async fn socks5_connect_domain(client: &mut TcpStream, domain: &str, port: u16) {
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
}

async fn spawn_http_split_status_once(status: u16) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 512];
        let read = stream.read(&mut request).await.unwrap();
        assert!(String::from_utf8_lossy(&request[..read]).starts_with("GET /health HTTP/1.1\r\n"));
        stream.write_all(b"HTTP/1.1 ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let response = format!("{status} Test\r\nContent-Length: 0\r\n\r\n");
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    addr
}

async fn spawn_http_expect_custom_host_once() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_host = format!("probe.test:{}", addr.port());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 1024];
        let read = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..read]);
        assert!(request.starts_with("GET /health HTTP/1.1\r\n"));
        assert!(request.contains(&format!("\r\nHost: {expected_host}\r\n")));
        stream
            .write_all(b"HTTP/1.1 204 Test\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    addr
}

async fn spawn_stalled_http_once() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    addr
}

fn probe_url(addr: SocketAddr) -> String {
    format!("http://probe.test:{}/health", addr.port())
}

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir should be created");
    dir
}

#[tokio::test]
async fn preflight_probe_does_not_bind_listeners_and_keeps_core_created() {
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut config = config_with_outbounds(vec![freedom("direct")], Some("direct"));
    config.inbounds[0].port = occupied.local_addr().unwrap().port();
    let addr = spawn_http_status_once(204, "/health").await;
    let mut core = Core::with_runtime_dependencies(
        config,
        Arc::new(StaticDnsResolver {
            domain: "probe.test",
            addr,
        }),
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.preflight_startup_probe().await.unwrap();
    assert_eq!(core.state(), CoreState::Created);
    assert!(core.inbound_addr(Some("socks-in")).is_none());
    drop(occupied);
    core.set_startup_probe(None);
    // The one-shot probe server has already exited: start must not probe again.
    core.start().await.unwrap();
    assert!(matches!(
        core.preflight_startup_probe().await,
        Err(CoreError::AlreadyRunning)
    ));
    core.stop().await.unwrap();
    assert!(matches!(
        core.preflight_startup_probe().await,
        Err(CoreError::AlreadyStopped)
    ));
}

#[tokio::test]
async fn preflight_probe_uses_original_tun_config_and_static_only_routed_dns() {
    let addr = spawn_http_status_once(204, "/health").await;
    let (dns_server, dns_handle) = spawn_udp_dns_a_once(Ipv4Addr::LOCALHOST).await;
    let mut config = config_with_outbounds(vec![freedom("direct")], Some("direct"));
    config.inbounds[0].protocol = InboundProtocol::Tun;
    config.dns.query_strategy = DnsQueryStrategy::UseIpv4;
    config.dns.servers = vec![DnsServerConfig::Ip(dns_server)];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: None,
    });
    core.preflight_startup_probe().await.unwrap();
    assert_eq!(core.state(), CoreState::Created);
    assert!(core.inbound_addr(None).is_none());
    core.stop().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn preflight_probe_failure_and_timeout_leave_core_unstarted() {
    for (addr, timed_out) in [
        (spawn_http_status_once(503, "/health").await, false),
        (spawn_stalled_http_once().await, true),
    ] {
        let mut core = Core::with_runtime_dependencies(
            config_with_outbounds(vec![freedom("direct")], Some("direct")),
            Arc::new(StaticDnsResolver {
                domain: "probe.test",
                addr,
            }),
            Arc::new(TransportDialer::system().unwrap()),
        )
        .unwrap()
        .with_startup_probe(StartupProbeOptions {
            url: probe_url(addr),
            timeout: Duration::from_millis(100),
            outbound_tag: None,
        });
        let error = core.preflight_startup_probe().await.unwrap_err();
        if timed_out {
            assert!(matches!(
                error,
                CoreError::StartupProbe(StartupProbeError::Timeout { .. })
            ));
        } else {
            assert!(matches!(
                error,
                CoreError::StartupProbe(StartupProbeError::HttpStatus { status: 503, .. })
            ));
        }
        assert_eq!(core.state(), CoreState::Created);
        assert!(core.inbound_addr(None).is_none());
        core.stop().await.unwrap();
    }
}

#[tokio::test]
async fn preflight_probe_cancels_promptly_and_rejects_late_calls() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut core = Core::new(config_with_outbounds(
        vec![freedom("direct")],
        Some("direct"),
    ))
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: format!("http://{addr}/health"),
        timeout: Duration::from_secs(60),
        outbound_tag: None,
    });
    let (probe, ()) = tokio::join!(core.preflight_startup_probe(), async {
        let (_stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        core.cancel_outbound_probes();
    });
    assert!(matches!(probe, Err(CoreError::StartupProbeCancelled)));
    assert_eq!(core.state(), CoreState::Created);
    assert!(matches!(
        core.preflight_startup_probe().await,
        Err(CoreError::StartupProbeCancelled)
    ));
    core.stop().await.unwrap();
}

#[tokio::test]
async fn preflight_without_probe_is_noop_and_legacy_start_still_probes() {
    let mut core = Core::new(config_with_outbounds(
        vec![freedom("direct")],
        Some("direct"),
    ))
    .unwrap();
    core.preflight_startup_probe().await.unwrap();
    assert_eq!(core.state(), CoreState::Created);
    let addr = spawn_http_status_once(204, "/health").await;
    core.set_startup_probe(Some(StartupProbeOptions {
        url: format!("http://{addr}/health"),
        timeout: Duration::from_secs(2),
        outbound_tag: None,
    }));
    // Lifecycle cancellation before start must not disable the legacy probe.
    core.cancel_outbound_probes();
    core.start().await.unwrap();
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_succeeds_for_http_2xx_response() {
    let addr = spawn_http_status_once(204, "/health").await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_warms_shared_routed_dns_for_listener_in_static_only_mode() {
    let (addr, target_handle) = spawn_http_status_then_echo_once(204, "/health").await;
    let (dns_server, dns_handle) = spawn_udp_dns_a_once(Ipv4Addr::LOCALHOST).await;
    let mut config = config_with_outbounds(vec![freedom("direct")], Some("direct"));
    config.dns.query_strategy = DnsQueryStrategy::UseIpv4;
    config.dns.servers = vec![DnsServerConfig::Ip(dns_server)];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        socks5_connect_domain(&mut client, "probe.test", addr.port()),
    )
    .await
    .unwrap();
    client.write_all(b"x").await.unwrap();
    let mut echoed = [0_u8; 1];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"x");
    drop(client);
    core.stop().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), target_handle)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn startup_probe_fails_for_http_4xx_response_and_rolls_back_start() {
    let addr = spawn_http_status_once(404, "/health").await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    let error = core.start().await.unwrap_err();

    assert!(matches!(error, CoreError::StartupProbe(_)));
    assert_eq!(core.state(), CoreState::Stopped);
}

#[tokio::test]
async fn startup_probe_failure_is_written_to_runtime_error_log() {
    let addr = spawn_http_status_once(404, "/health?token=private").await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let log_dir = unique_temp_dir("xray-startup-probe-log");
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: format!("http://probe.test:{}/health?token=private", addr.port()),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });
    core.set_runtime_logger(
        RuntimeLogger::new(RuntimeLogConfig::directory(&log_dir))
            .expect("runtime logger should open files"),
    );

    let error = core.start().await.unwrap_err();

    assert!(matches!(error, CoreError::StartupProbe(_)));
    drop(core);
    let error_log =
        std::fs::read_to_string(log_dir.join("xray-error.log")).expect("error log should exist");
    assert!(error_log.contains("Debug startupProbe start"));
    assert!(error_log.contains("Debug startupProbe fail"));
    assert!(error_log.contains(" error=http-status\n"));
    assert!(error_log.contains("Debug core startFailed error=http-status\n"));
    assert!(!error_log.contains("HTTP status 404"));
    assert!(error_log.contains(&format!("url=http://<redacted-host>:{}", addr.port())));
    assert!(!error_log.contains("probe.test"));
    assert!(!error_log.contains("/health"));
    assert!(!error_log.contains("token=private"));
}

#[tokio::test]
async fn startup_probe_accepts_http_3xx_response() {
    let addr = spawn_http_status_once(302, "/health").await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_timeout_rolls_back_start() {
    let addr = spawn_stalled_http_once().await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_millis(100),
        outbound_tag: Some("direct".to_owned()),
    });

    let error = core.start().await.unwrap_err();

    assert!(
        matches!(
            error,
            CoreError::StartupProbe(StartupProbeError::Timeout { .. })
        ),
        "expected startup probe timeout, got {error:?}"
    );
    assert_eq!(core.state(), CoreState::Stopped);
}

#[tokio::test]
async fn startup_probe_uses_probe_timeout_when_policy_handshake_is_short() {
    let addr = spawn_http_status_once(204, "/health").await;
    let mut config = config_with_outbounds(vec![freedom("direct")], Some("direct"));
    config.policy = PolicyConfig {
        levels: BTreeMap::from([(
            0,
            PolicyLevelConfig {
                handshake: Some(1),
                ..Default::default()
            },
        )]),
        system: Default::default(),
    };
    let mut core = Core::with_runtime_dependencies(
        config,
        Arc::new(DelayedDnsResolver {
            domain: "probe.test",
            addr,
            delay: Duration::from_millis(1500),
        }),
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_uses_default_outbound_directly_without_routing_rules() {
    let addr = spawn_http_status_once(204, "/health").await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut config = config_with_outbounds(vec![freedom("direct")], Some("direct"));
    config.routing = RoutingConfig {
        rules: vec![RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: Vec::new(),
            networks: None,
            port_ranges: None,
            domain_matchers: None,
            ip_matchers: None,
            target: xray_config::RoutingRuleTarget::Outbound("missing".to_owned()),
            local_os: Vec::new(),
        }],
        ..Default::default()
    };
    let mut core = Core::with_runtime_dependencies(
        config,
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: None,
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_succeeds_when_http_status_line_is_split_across_reads() {
    let addr = spawn_http_split_status_once(204).await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn startup_probe_sends_custom_port_in_host_header() {
    let addr = spawn_http_expect_custom_host_once().await;
    let resolver = Arc::new(StaticDnsResolver {
        domain: "probe.test",
        addr,
    });
    let mut core = Core::with_runtime_dependencies(
        config_with_outbounds(vec![freedom("direct")], Some("direct")),
        resolver,
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: probe_url(addr),
        timeout: Duration::from_secs(2),
        outbound_tag: Some("direct".to_owned()),
    });

    core.start().await.unwrap();

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

async fn spawn_http_status_times(
    status: u16,
    times: usize,
) -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut requests = Vec::with_capacity(times);
        for _ in 0..times {
            let (mut stream, _) = listener.accept().await.unwrap();
            // The masqueraded browser head is larger than one small read.
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "probe closed before the end of its head");
                request.extend_from_slice(&chunk[..read]);
            }
            requests.push(String::from_utf8_lossy(&request).into_owned());
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
        }
        requests
    });
    (addr, handle)
}

fn outbound_probe(url: String, timeout: Duration, tag: Option<&str>) -> StartupProbeOptions {
    StartupProbeOptions {
        url,
        timeout,
        outbound_tag: tag.map(ToOwned::to_owned),
    }
}

fn outbound_probe_core(addr: SocketAddr) -> Core {
    let mut config = config_with_outbounds(
        vec![freedom("direct"), freedom("alternate")],
        Some("direct"),
    );
    // Routing would reject every flow; the host probe must dial leaves directly.
    config.routing = RoutingConfig {
        rules: vec![RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: Vec::new(),
            networks: None,
            port_ranges: None,
            domain_matchers: None,
            ip_matchers: None,
            target: xray_config::RoutingRuleTarget::Outbound("missing".to_owned()),
            local_os: Vec::new(),
        }],
        ..Default::default()
    };
    Core::with_runtime_dependencies(
        config,
        Arc::new(StaticDnsResolver {
            domain: "probe.test",
            addr,
        }),
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap()
}

#[tokio::test]
async fn outbound_probe_reports_delay_through_tagged_and_default_leaves() {
    let (addr, server) = spawn_http_status_times(204, 2).await;
    let mut core = outbound_probe_core(addr);
    core.start().await.unwrap();
    let health_before = core.outbound_health_snapshot();

    for tag in [Some("alternate"), None] {
        let outcome = core
            .probe_outbound_url(outbound_probe(probe_url(addr), Duration::from_secs(2), tag))
            .await
            .unwrap();
        let OutboundProbeOutcome::Reachable { delay } = outcome else {
            panic!("expected reachable outcome for {tag:?}, got {outcome:?}");
        };
        assert!(delay <= Duration::from_secs(2), "delay {delay:?}");
    }

    let requests = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    for request in requests {
        assert!(request.starts_with("GET /health HTTP/1.1\r\n"), "{request}");
        assert!(
            request.contains("\r\nUser-Agent: Mozilla/5.0 "),
            "{request}"
        );
        assert!(
            request.contains("\r\nSec-Fetch-Mode: navigate\r\n"),
            "{request}"
        );
        assert!(!request.to_ascii_lowercase().contains("xray"), "{request}");
    }
    assert_eq!(core.outbound_health_snapshot(), health_before);
    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn outbound_probe_reports_typed_failures_and_keeps_core_running() {
    let (status_addr, status_server) = spawn_http_status_times(503, 1).await;
    let stalled_addr = spawn_stalled_http_once().await;
    let refused_addr = {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap()
    };
    let mut core = outbound_probe_core(status_addr);
    core.start().await.unwrap();

    let outcome = core
        .probe_outbound_url(outbound_probe(
            probe_url(status_addr),
            Duration::from_secs(2),
            Some("direct"),
        ))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        OutboundProbeOutcome::Failed(OutboundHealthFailure::HttpStatus(503))
    );
    status_server.await.unwrap();

    let started = tokio::time::Instant::now();
    let outcome = core
        .probe_outbound_url(outbound_probe(
            format!("http://127.0.0.1:{}/health", stalled_addr.port()),
            Duration::from_millis(150),
            Some("direct"),
        ))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        OutboundProbeOutcome::Failed(OutboundHealthFailure::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout must bound the probe, took {:?}",
        started.elapsed()
    );

    let outcome = core
        .probe_outbound_url(outbound_probe(
            format!("http://127.0.0.1:{}/health", refused_addr.port()),
            Duration::from_secs(2),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        OutboundProbeOutcome::Failed(OutboundHealthFailure::Transport)
    );

    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn outbound_probe_rejects_invalid_requests_without_network_activity() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://127.0.0.1:{}/health", addr.port());
    let mut core = outbound_probe_core(addr);

    assert_eq!(
        core.probe_outbound_url(outbound_probe(url.clone(), Duration::from_secs(1), None))
            .await,
        Err(OutboundProbeError::NotRunning)
    );

    core.start().await.unwrap();
    for (options, expected) in [
        (
            outbound_probe(
                "ftp://probe.test/health".to_owned(),
                Duration::from_secs(1),
                None,
            ),
            OutboundProbeError::UnsupportedUrl,
        ),
        (
            outbound_probe(
                format!("http://user:secret@127.0.0.1:{}/health", addr.port()),
                Duration::from_secs(1),
                None,
            ),
            OutboundProbeError::UnsupportedUrl,
        ),
        (
            outbound_probe(url.clone(), Duration::ZERO, None),
            OutboundProbeError::InvalidTimeout,
        ),
        (
            outbound_probe(
                url.clone(),
                MAX_OUTBOUND_PROBE_TIMEOUT + Duration::from_millis(1),
                None,
            ),
            OutboundProbeError::InvalidTimeout,
        ),
        (
            outbound_probe(url.clone(), Duration::from_secs(1), Some("missing")),
            OutboundProbeError::UnknownOutbound,
        ),
        (
            outbound_probe(url.clone(), Duration::from_secs(1), Some("")),
            OutboundProbeError::UnknownOutbound,
        ),
    ] {
        let error = core.probe_outbound_url(options).await.unwrap_err();
        assert_eq!(error, expected);
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains("secret"));
    }
    assert_eq!(
        listener.accept().map(|_| ()).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "rejected probes must not dial"
    );

    core.stop().await.unwrap();
    assert_eq!(
        core.probe_outbound_url(outbound_probe(url, Duration::from_secs(1), None))
            .await,
        Err(OutboundProbeError::NotRunning)
    );
}

#[tokio::test]
async fn outbound_probe_cancellation_drains_all_probes_and_rejects_late_dials() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut core = outbound_probe_core(addr);
    // Adapter initialization must not accidentally disable probes.
    core.cancel_outbound_probes();
    core.start().await.unwrap();
    let health_before = core.outbound_health_snapshot();
    let options = outbound_probe(probe_url(addr), MAX_OUTBOUND_PROBE_TIMEOUT, None);
    let probes = async {
        tokio::join!(
            core.probe_outbound_url(options.clone()),
            core.probe_outbound_url(options.clone()),
        )
    };
    let cancel = async {
        let (_first, _) = listener.accept().await.unwrap();
        let (_second, _) = listener.accept().await.unwrap();
        core.cancel_outbound_probes();
        core.cancel_outbound_probes();
        // Keep both peers open until the cancelled futures return.
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let ((first, second), ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(probes, cancel)
    })
    .await
    .expect("60-second probes must promptly drain on cancellation");
    assert_eq!(first, Err(OutboundProbeError::Cancelled));
    assert_eq!(second, Err(OutboundProbeError::Cancelled));
    assert_eq!(
        core.probe_outbound_url(options).await,
        Err(OutboundProbeError::Cancelled)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(core.outbound_health_snapshot(), health_before);
    assert_eq!(core.state(), CoreState::Running);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn outbound_probe_inflight_cancellation_leaves_later_probes_enabled() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut core = outbound_probe_core(addr);
    // Nothing is in flight before start, so this must not disable later probes.
    core.cancel_inflight_outbound_probes();
    core.start().await.unwrap();
    let health_before = core.outbound_health_snapshot();
    let options = outbound_probe(probe_url(addr), MAX_OUTBOUND_PROBE_TIMEOUT, None);
    let probes = async {
        tokio::join!(
            core.probe_outbound_url(options.clone()),
            core.probe_outbound_url(options.clone()),
        )
    };
    let cancel = async {
        let (_first, _) = listener.accept().await.unwrap();
        let (_second, _) = listener.accept().await.unwrap();
        core.cancel_inflight_outbound_probes();
        // Keep both peers open until the cancelled futures return.
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let ((first, second), ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(probes, cancel)
    })
    .await
    .expect("60-second probes must promptly return on in-flight cancellation");
    assert_eq!(first, Err(OutboundProbeError::CancelledInFlight));
    assert_eq!(second, Err(OutboundProbeError::CancelledInFlight));

    let respond = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 512];
        let read = stream.read(&mut request).await.unwrap();
        assert!(String::from_utf8_lossy(&request[..read]).starts_with("GET /health HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let (later, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            core.probe_outbound_url(outbound_probe(
                probe_url(addr),
                Duration::from_secs(5),
                None
            )),
            respond,
        )
    })
    .await
    .expect("a probe started after in-flight cancellation must run");
    assert!(matches!(later, Ok(OutboundProbeOutcome::Reachable { .. })));
    assert_eq!(core.outbound_health_snapshot(), health_before);

    // The teardown latch still wins over a later probe.
    core.cancel_outbound_probes();
    assert_eq!(
        core.probe_outbound_url(options).await,
        Err(OutboundProbeError::Cancelled)
    );
    core.stop().await.unwrap();
}

#[tokio::test]
async fn inflight_probe_cancellation_does_not_cancel_startup_preflight() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut core = Core::new(config_with_outbounds(
        vec![freedom("direct")],
        Some("direct"),
    ))
    .unwrap()
    .with_startup_probe(StartupProbeOptions {
        url: format!("http://{addr}/health"),
        timeout: Duration::from_secs(60),
        outbound_tag: None,
    });
    let probe = {
        let preflight = core.preflight_startup_probe();
        tokio::pin!(preflight);
        let _stream = tokio::select! {
            _ = &mut preflight => panic!("preflight finished before reaching the server"),
            accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()) => {
                accepted.unwrap().unwrap()
            }
        };
        core.cancel_inflight_outbound_probes();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut preflight)
                .await
                .is_err(),
            "in-flight probe cancellation must not end a startup preflight"
        );
        // Only the teardown latch ends a pending preflight.
        core.cancel_outbound_probes();
        tokio::time::timeout(Duration::from_secs(2), preflight)
            .await
            .expect("teardown cancellation must end the preflight")
    };
    assert!(matches!(probe, Err(CoreError::StartupProbeCancelled)));
    assert_eq!(core.state(), CoreState::Created);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn outbound_probe_reports_missing_default_outbound() {
    let mut config = config_with_outbounds(Vec::new(), None);
    config.default_outbound_tag = None;
    let mut core = Core::with_runtime_dependencies(
        config,
        Arc::new(StaticDnsResolver {
            domain: "probe.test",
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        }),
        Arc::new(TransportDialer::system().unwrap()),
    )
    .unwrap();
    core.start().await.unwrap();

    assert_eq!(
        core.probe_outbound_url(outbound_probe(
            "http://127.0.0.1:9/health".to_owned(),
            Duration::from_secs(1),
            None,
        ))
        .await,
        Err(OutboundProbeError::NoDefaultOutbound)
    );
    core.stop().await.unwrap();
}
