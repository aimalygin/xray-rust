use std::collections::{BTreeMap, VecDeque};
use std::future::pending;
use std::io::{Cursor, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::task::{Context, Poll};

use xray_transport::stream::{TransportLayer, XhttpHttpVersion, XhttpScheme};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload as AeadPayload};
use aes_gcm::{Aes128Gcm, Nonce};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use hkdf::Hkdf;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Sha256;
use smoltcp::iface::{
    Config as SmolInterfaceConfig, Interface as SmolInterface, SocketHandle, SocketSet,
};
use smoltcp::phy::{
    ChecksumCapabilities, Device as SmolDevice, DeviceCapabilities as SmolDeviceCapabilities,
    Medium as SmolMedium, RxToken as SmolRxToken, TxToken as SmolTxToken,
};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress as SmolHardwareAddress, IpAddress as SmolIpAddress, IpCidr as SmolIpCidr,
    Ipv4Address as SmolIpv4Address,
};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout, Duration, Instant as TokioInstant};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use xray_config::{
    compile_dns_domain_matchers, compile_domain_matchers, parse_xray_json, CoreConfig, DnsConfig,
    DnsFakeIpConfig, DnsHostTarget, DnsNameServerConfig, DnsOutboundRule, DnsOutboundRuleAction,
    DnsOutboundSettings, DnsQTypeRange, DnsQueryStrategy, DnsServerConfig, DnsServerEndpoint,
    DomainHostIndex, DomainMatcher, DomainMatcherSet, InboundConfig, InboundProtocol,
    InboundSniffingConfig, IpCidr, IpMatcherSet, Network, OutboundConfig, OutboundSettings,
    PolicyConfig, PolicyLevelConfig, RealitySettings, RealityShortId, RoutingConfig,
    RoutingDomainStrategy, RoutingPortRange, RoutingRule, RoutingRuleTarget, SniffingDestination,
    SocksInboundSettings, StreamSecurity, StreamSettings, StreamTransport, TargetAddr, TlsSettings,
    VlessOutboundSettings, VlessUser,
};
use xray_core_rs::{
    ConnectionState, Core, CoreError, DnsBootstrapMode, FakeIpStore, OutboundAccounting,
    OutboundRouter, RuntimeLogConfig, RuntimeLogger, TcpOutbound, TunMtu, TunRuntimeOptions,
    TunRuntimeProfile, VlessTcpOutbound,
};
use xray_proxy::inbound::{
    encode_socks5_udp_datagram, parse_socks5_udp_datagram, SocksAccount, SocksInboundAuth,
};
use xray_proxy::vless::{
    encode_udp_packet, encode_xudp_keep_packet, read_udp_packet, read_xudp_packet,
    unpad_vision_block, VisionCommand, VisionPadding,
};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};
use xray_transport::{
    BoxedTransportStream, DnsResolver, RealityClientConfig, RealityTlsEngine, TlsConnector,
    TransportDialer, TransportError, TransportStream,
};
use xray_tun::{TunEndpoint, TunError, TunStats};

mod loopback_ports;
#[path = "runtime_data_path_tests/tun_admission.rs"]
mod tun_admission;

#[path = "runtime_data_path_tests/blackhole.rs"]
mod blackhole;
#[path = "runtime_data_path_tests/chain_udp_dns.rs"]
mod chain_udp_dns;
#[path = "runtime_data_path_tests/dns_outbound_burst.rs"]
mod dns_outbound_burst;
#[path = "runtime_data_path_tests/dns_use_system.rs"]
mod dns_use_system;
#[path = "runtime_data_path_tests/fake_dns_split.rs"]
mod fake_dns_split;
#[path = "runtime_data_path_tests/finalmask_filter.rs"]
mod finalmask_filter;
#[path = "runtime_data_path_tests/freedom_domain_strategy.rs"]
mod freedom_domain_strategy;
#[path = "runtime_data_path_tests/freedom_noises.rs"]
mod freedom_noises;
#[path = "runtime_data_path_tests/freedom_settings.rs"]
mod freedom_settings;
#[path = "runtime_data_path_tests/http_inbound.rs"]
mod http_inbound;
#[path = "runtime_data_path_tests/loopback_outbound.rs"]
mod loopback_outbound;
#[path = "runtime_data_path_tests/masque_tun.rs"]
mod masque_tun;
#[path = "runtime_data_path_tests/network_change.rs"]
mod network_change;
#[path = "runtime_data_path_tests/proxy_protocol.rs"]
mod proxy_protocol;
#[path = "runtime_data_path_tests/routing_attributes.rs"]
mod routing_attributes;
#[path = "runtime_data_path_tests/routing_origin.rs"]
mod routing_origin;
#[path = "runtime_data_path_tests/routing_protocol.rs"]
mod routing_protocol;
#[path = "runtime_data_path_tests/socket_options.rs"]
mod socket_options;
#[path = "runtime_data_path_tests/socks_inbound_udp.rs"]
mod socks_inbound_udp;
#[path = "runtime_data_path_tests/socks_inbound_wire.rs"]
mod socks_inbound_wire;
#[path = "runtime_data_path_tests/socks_outbound.rs"]
mod socks_outbound;

#[path = "runtime_data_path_tests/tun_dns_burst.rs"]
mod tun_dns_burst;
#[path = "runtime_data_path_tests/tun_download_backpressure.rs"]
mod tun_download_backpressure;

#[path = "runtime_data_path_tests/tun_upload_backpressure.rs"]
mod tun_upload_backpressure;

#[path = "runtime_data_path_tests/udp_open_deadline.rs"]
mod udp_open_deadline;

fn ip_matcher_set(cidr: IpCidr) -> IpMatcherSet {
    let mut matchers = IpMatcherSet::builder();
    matchers.insert_cidr(cidr.cidr(), false);
    matchers.build()
}

const ICMPV4_PROTOCOL: u8 = 1;
const ICMPV6_PROTOCOL: u8 = 58;
const UDP_PROTOCOL: u8 = 17;
const TEST_UUID_BYTES: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

/// Compile-only config assertions deliberately do not exercise runtime pool
/// reuse. Runtime code must retain one `OutboundRouter` for the config lifetime.
fn compile_vless_tcp_outbound_one_shot(config: &CoreConfig) -> Result<VlessTcpOutbound, CoreError> {
    match OutboundRouter::new(Arc::new(config.clone())).select_tcp_outbound()? {
        TcpOutbound::Vless(outbound) => Ok(*outbound),
        TcpOutbound::Freedom(_)
        | TcpOutbound::Trojan(_)
        | TcpOutbound::Socks(_)
        | TcpOutbound::Http(_)
        | TcpOutbound::Vmess(_)
        | TcpOutbound::Shadowsocks2022(_)
        | TcpOutbound::Hysteria(_)
        | TcpOutbound::Wireguard(_)
        | TcpOutbound::Masque(_)
        | TcpOutbound::Chained { .. } => Err(CoreError::NoSupportedOutbound),
    }
}

fn vless_outbound(security: StreamSecurity, server: TargetAddr, port: u16) -> OutboundConfig {
    OutboundConfig {
        mux: None,
        tag: Some("proxy".to_owned()),
        proxy_settings: None,
        stream: StreamSettings {
            tcp_proxy_protocol: None,
            network: Network::Tcp,
            transport: StreamTransport::Raw,
            security,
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
        settings: OutboundSettings::Vless(VlessOutboundSettings {
            server,
            port,
            users: vec![VlessUser {
                id: Uuid::parse_str("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap(),
                encryption: Default::default(),
                flow: None,
                level: 0,
                vision_seed: xray_proxy::vless::DEFAULT_VISION_SEED,
                pre_connections: 0,
            }],
            reverse: None,
        }),
    }
}

fn freedom_outbound() -> OutboundConfig {
    OutboundConfig {
        mux: None,
        tag: Some("direct".to_owned()),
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

fn dns_outbound(settings: DnsOutboundSettings) -> OutboundConfig {
    OutboundConfig {
        mux: None,
        tag: Some("dns-out".to_owned()),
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
        settings: OutboundSettings::Dns(settings),
    }
}

fn tagged_dns_server(endpoint: DnsServerEndpoint, tag: &str) -> DnsServerConfig {
    tagged_dns_server_with_transport(endpoint, tag, xray_config::DnsServerTransport::Classic)
}

fn tagged_dns_server_with_transport(
    endpoint: DnsServerEndpoint,
    tag: &str,
    transport: xray_config::DnsServerTransport,
) -> DnsServerConfig {
    DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
        endpoint,
        transport,
        https_path: None,
        domains: DomainMatcherSet::default(),
        expected_ips: Default::default(),
        unexpected_ips: Default::default(),
        tag: tag.to_owned(),
        timeout_ms: 0,
        skip_fallback: false,
        query_strategy: DnsQueryStrategy::UseIp,
        check_system_routes: false,
        final_query: false,
        client_ip: None,
        policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
    }))
}

fn config_with_outbound(outbound: OutboundConfig) -> CoreConfig {
    CoreConfig {
        inbounds: Vec::new(),
        outbounds: vec![outbound],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn allocate_unused_loopback_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("read local addr")
        .port()
}

fn full_xray_core_fixture_config() -> CoreConfig {
    let fixture =
        include_str!("../../../tests/fixtures/configs/xray_core_reality_split_routing_full.json");
    parse_xray_json(fixture)
        .expect("xray-core-compatible fixture should parse")
        .config
}

#[derive(Debug, Clone, Default)]
struct EmptyDnsResolver;

#[async_trait]
impl DnsResolver for EmptyDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        Err(TransportError::NoResolvedAddress(domain.to_owned(), port))
    }
}

#[derive(Debug, Clone, Default)]
struct PendingDnsResolver;

#[async_trait]
impl DnsResolver for PendingDnsResolver {
    async fn resolve(&self, _domain: &str, _port: u16) -> Result<SocketAddr, TransportError> {
        pending().await
    }
}

#[derive(Debug, Clone)]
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

#[derive(Debug, Default)]
struct PendingRealityOpenState {
    started: AtomicUsize,
    active: AtomicUsize,
}

impl PendingRealityOpenState {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
struct PendingRealityEngine {
    state: Arc<PendingRealityOpenState>,
}

struct PendingRealityOpenGuard {
    state: Arc<PendingRealityOpenState>,
}

impl Drop for PendingRealityOpenGuard {
    fn drop(&mut self) {
        self.state.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl RealityTlsEngine for PendingRealityEngine {
    async fn connect(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.state.active.fetch_add(1, Ordering::SeqCst);
        self.state.started.fetch_add(1, Ordering::SeqCst);
        let _guard = PendingRealityOpenGuard {
            state: Arc::clone(&self.state),
        };
        pending::<Result<BoxedTransportStream, TransportError>>().await
    }
}

#[derive(Debug, Clone)]
struct FailingRealityEngine {
    attempts: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, Copy)]
struct PanickingRealityEngine;

#[async_trait]
impl RealityTlsEngine for PanickingRealityEngine {
    async fn connect(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        panic!("injected Reality engine panic");
    }
}

#[async_trait]
impl RealityTlsEngine for FailingRealityEngine {
    async fn connect(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(TransportError::Tls(std::io::Error::new(
            ErrorKind::ConnectionReset,
            "injected Reality handshake failure",
        )))
    }
}

#[derive(Debug, Clone)]
struct StalledWriteRealityEngine;

#[async_trait]
impl RealityTlsEngine for StalledWriteRealityEngine {
    async fn connect(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        Ok(Box::new(StalledAfterFirstWriteStream {
            accepted_first_write: false,
        }))
    }
}

struct StalledAfterFirstWriteStream {
    accepted_first_write: bool,
}

impl AsyncRead for StalledAfterFirstWriteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for StalledAfterFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.accepted_first_write {
            Poll::Pending
        } else {
            self.accepted_first_write = true;
            Poll::Ready(Ok(input.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl TransportStream for StalledAfterFirstWriteStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

fn runtime_config_with_freedom_outbound() -> CoreConfig {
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
        outbounds: vec![freedom_outbound()],
        default_outbound_tag: Some("direct".to_owned()),
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_socks_config_with_level_0_policy(policy: PolicyLevelConfig) -> CoreConfig {
    let mut config = runtime_config_with_freedom_outbound();
    config.policy = PolicyConfig {
        levels: BTreeMap::from([(0, policy)]),
        system: Default::default(),
    };
    config
}

/// A store of its own for a core this binary starts with fake IP. The tests
/// share one process, and through the process-wide store a core would adopt
/// the fake-IP mappings another test's core left.
fn own_fake_ip_store() -> FakeIpStore {
    FakeIpStore::new()
}

/// Fake IP allocation starts at a random point of the pool, so a test can
/// only expect an address inside the 198.18.0.0/15 pool its config sets.
fn assert_in_fake_ip_pool(ip: Ipv4Addr) {
    const POOL_HOST_BITS: u32 = 32 - 15;
    assert_eq!(
        u32::from(ip) >> POOL_HOST_BITS,
        u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> POOL_HOST_BITS,
        "{ip} is outside the 198.18.0.0/15 fake IP pool"
    );
}

fn runtime_tun_config_with_freedom_outbound() -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_owned()),
            protocol: InboundProtocol::Tun,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![freedom_outbound()],
        default_outbound_tag: Some("direct".to_owned()),
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_tun_config_with_dns_outbound(
    settings: DnsOutboundSettings,
    networks: Vec<Network>,
) -> CoreConfig {
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.outbounds.insert(0, dns_outbound(settings));
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["tun-in".to_owned()],
        networks: Some(networks),
        port_ranges: Some(vec![RoutingPortRange::single(53)]),
        domain_matchers: None,
        ip_matchers: None,
        target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
        local_os: Vec::new(),
    }];
    config
}

fn runtime_listener_config_with_dns_outbound(
    protocol: InboundProtocol,
    inbound_tag: &str,
    settings: DnsOutboundSettings,
    networks: Vec<Network>,
) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some(inbound_tag.to_owned()),
            protocol,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![dns_outbound(settings), freedom_outbound()],
        default_outbound_tag: Some("direct".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: vec![inbound_tag.to_owned()],
                networks: Some(networks),
                port_ranges: Some(vec![RoutingPortRange::single(53)]),
                domain_matchers: None,
                ip_matchers: None,
                target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
                local_os: Vec::new(),
            }],
            ..RoutingConfig::default()
        },
        observatory: None,
        burst_observatory: None,
        dns: DnsConfig::default(),
        policy: PolicyConfig::default(),
    }
}

fn runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port: u16) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_owned()),
            protocol: InboundProtocol::Tun,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![
            vless_outbound(
                StreamSecurity::None,
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                unused_proxy_port,
            ),
            freedom_outbound(),
        ],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: vec!["tun-in".to_owned()],
                networks: None,
                port_ranges: None,
                domain_matchers: None,
                ip_matchers: None,
                target: RoutingRuleTarget::Outbound("direct".to_owned()),
                local_os: Vec::new(),
            }],
            ..Default::default()
        },
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_tun_config_with_route_only_quic_sniffing(unused_proxy_port: u16) -> CoreConfig {
    let mut config = runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Quic],
        metadata_only: false,
        route_only: true,
        ..Default::default()
    });
    config.routing.rules[0].inbound_tags = Vec::new();
    config.routing.rules[0].domain_matchers =
        Some(compile_domain_matchers(&[DomainMatcher::Suffix("quic.example".to_owned())]).unwrap());
    config
}

fn runtime_tun_config_with_fake_ip_route_only_http_sniffing(unused_proxy_port: u16) -> CoreConfig {
    let mut config = runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Http],
        metadata_only: false,
        route_only: true,
        ..Default::default()
    });
    config.routing.rules[0].domain_matchers =
        Some(compile_domain_matchers(&[DomainMatcher::Full("routed.example".to_owned())]).unwrap());
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("routed.example".to_owned()),
        DnsHostTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )]);
    config
}

/// HTTP sniffing on TUN with only `routed.example` routed to the freedom
/// outbound, which reaches it at the loopback address; the default outbound
/// is a dead proxy.
fn runtime_tun_config_with_http_sniffing(unused_proxy_port: u16, route_only: bool) -> CoreConfig {
    let mut config = runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Http],
        metadata_only: false,
        route_only,
        ..Default::default()
    });
    config.routing.rules[0].domain_matchers =
        Some(compile_domain_matchers(&[DomainMatcher::Full("routed.example".to_owned())]).unwrap());
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("routed.example".to_owned()),
        DnsHostTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )]);
    config
}

fn runtime_tun_config_with_fake_ip_quic_sniffing_routed_to_dns_outbound() -> CoreConfig {
    let mut config =
        runtime_tun_config_with_dns_outbound(DnsOutboundSettings::default(), vec![Network::Udp]);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Quic],
        metadata_only: false,
        route_only: true,
        ..Default::default()
    });
    config.routing.rules[0].port_ranges = None;
    config.routing.rules[0].domain_matchers = Some(
        compile_domain_matchers(&[DomainMatcher::Full("dns-route.example".to_owned())]).unwrap(),
    );
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    config
}

fn runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(
    unused_proxy_port: u16,
) -> CoreConfig {
    let mut config = runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port);
    config.routing.rules[0].domain_matchers =
        Some(compile_domain_matchers(&[DomainMatcher::Suffix("example.com".to_owned())]).unwrap());
    config.dns = DnsConfig {
        fake_ip: Some(DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
            pool_size: 32_768,
            ttl: 60,
        }),
        ..Default::default()
    };
    config
}

fn runtime_tun_config_with_mobile_fake_dns_freedom(dns_server: SocketAddr) -> CoreConfig {
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns = DnsConfig {
        servers: vec![DnsServerConfig::Ip(dns_server)],
        fake_ip: Some(DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
            pool_size: 32_768,
            ttl: 60,
        }),
        ..Default::default()
    };
    config
}

fn runtime_tun_config_with_dns_proxy_servers(servers: Vec<SocketAddr>) -> CoreConfig {
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = servers.into_iter().map(DnsServerConfig::Ip).collect();
    config
}

fn runtime_tun_dns_proxy_config_routing_second_upstream_to_freedom(
    first: SocketAddr,
    second: SocketAddr,
) -> CoreConfig {
    let broken_vless = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let mut config = runtime_tun_config_with_vless_server(broken_vless);
    config.outbounds.push(freedom_outbound());
    let prefix = if second.is_ipv4() { 32 } else { 128 };
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["dns-route".to_owned()],
        networks: None,
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(IpCidr::new(second.ip(), prefix).unwrap())),
        target: RoutingRuleTarget::Outbound("direct".to_owned()),
        local_os: Vec::new(),
    }];
    config.dns.tag = "dns-global".to_owned();
    config.dns.servers = vec![
        DnsServerConfig::Ip(first),
        tagged_dns_server(DnsServerEndpoint::Ip(second), "dns-route"),
    ];
    config
}

fn runtime_tun_config_with_fake_ip_ip_if_non_match_routed_freedom_outbound(
    unused_proxy_port: u16,
) -> CoreConfig {
    let mut config = runtime_tun_config_with_routed_freedom_outbound(unused_proxy_port);
    config.routing.rules[0].ip_matchers = Some(ip_matcher_set(
        IpCidr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8).unwrap(),
    ));
    config.routing.domain_strategy = RoutingDomainStrategy::IpIfNonMatch;
    config.dns = DnsConfig {
        fake_ip: Some(DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
            pool_size: 32_768,
            ttl: 60,
        }),
        ..Default::default()
    };
    config
}

fn runtime_tun_config_with_vless_server(vless_addr: SocketAddr) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_owned()),
            protocol: InboundProtocol::Tun,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![vless_outbound(
            StreamSecurity::None,
            TargetAddr::Ip(vless_addr.ip()),
            vless_addr.port(),
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_socks_config_with_vless_server(vless_addr: SocketAddr) -> CoreConfig {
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
        outbounds: vec![vless_outbound(
            StreamSecurity::None,
            TargetAddr::Ip(vless_addr.ip()),
            vless_addr.port(),
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_socks_config_with_vless_server_user_level(
    vless_addr: SocketAddr,
    user_level: u32,
) -> CoreConfig {
    let mut config = runtime_socks_config_with_vless_server(vless_addr);
    let OutboundSettings::Vless(settings) = &mut config.outbounds[0].settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].level = user_level;
    config
}

fn runtime_tun_config_with_tls_vision_vless_domain_server(
    domain: &str,
    port: u16,
    server_name: &str,
) -> CoreConfig {
    let mut outbound = vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: Some(server_name.to_owned()),
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Domain(domain.to_owned()),
        port,
    );
    let OutboundSettings::Vless(settings) = &mut outbound.settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());

    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_owned()),
            protocol: InboundProtocol::Tun,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![outbound],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_tun_config_with_reality_vision_vless_server(port: u16) -> CoreConfig {
    let mut outbound = vless_outbound(
        reality_security(),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port,
    );
    let OutboundSettings::Vless(settings) = &mut outbound.settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());

    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_owned()),
            protocol: InboundProtocol::Tun,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![outbound],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_socks_config_with_tls_vision_vless_domain_server(
    domain: &str,
    port: u16,
    server_name: &str,
) -> CoreConfig {
    let mut config =
        runtime_tun_config_with_tls_vision_vless_domain_server(domain, port, server_name);
    config.inbounds[0].tag = Some("socks-in".to_owned());
    config.inbounds[0].protocol = InboundProtocol::Socks(Default::default());
    config
}

fn runtime_config_with_routed_freedom_outbound(unused_proxy_port: u16) -> CoreConfig {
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
        outbounds: vec![
            vless_outbound(
                StreamSecurity::None,
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                unused_proxy_port,
            ),
            freedom_outbound(),
        ],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: vec!["socks-in".to_owned()],
                networks: None,
                port_ranges: None,
                domain_matchers: None,
                ip_matchers: None,
                target: RoutingRuleTarget::Outbound("direct".to_owned()),
                local_os: Vec::new(),
            }],
            ..Default::default()
        },
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_config_with_domain_routed_freedom_outbound(unused_proxy_port: u16) -> CoreConfig {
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
        outbounds: vec![
            vless_outbound(
                StreamSecurity::None,
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                unused_proxy_port,
            ),
            freedom_outbound(),
        ],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: Vec::new(),
                networks: None,
                port_ranges: None,
                domain_matchers: Some(
                    compile_domain_matchers(&[DomainMatcher::Suffix("example.com".to_owned())])
                        .unwrap(),
                ),
                ip_matchers: None,
                target: RoutingRuleTarget::Outbound("direct".to_owned()),
                local_os: Vec::new(),
            }],
            ..Default::default()
        },
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_socks_config_with_route_only_http_sniffing(unused_proxy_port: u16) -> CoreConfig {
    let mut config = runtime_config_with_domain_routed_freedom_outbound(unused_proxy_port);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Http],
        metadata_only: false,
        route_only: true,
        ..Default::default()
    });
    config.routing.rules[0].domain_matchers = Some(
        compile_domain_matchers(&[DomainMatcher::Suffix("routed.example".to_owned())]).unwrap(),
    );
    config
}

fn runtime_socks_config_with_route_only_quic_sniffing(unused_proxy_port: u16) -> CoreConfig {
    let mut config = runtime_config_with_domain_routed_freedom_outbound(unused_proxy_port);
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Quic],
        metadata_only: false,
        route_only: true,
        ..Default::default()
    });
    config.routing.rules[0].domain_matchers =
        Some(compile_domain_matchers(&[DomainMatcher::Suffix("quic.example".to_owned())]).unwrap());
    config
}

fn runtime_config_with_ip_routed_freedom_outbound(unused_proxy_port: u16) -> CoreConfig {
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
        outbounds: vec![
            vless_outbound(
                StreamSecurity::None,
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                unused_proxy_port,
            ),
            freedom_outbound(),
        ],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: Vec::new(),
                networks: None,
                port_ranges: None,
                domain_matchers: None,
                ip_matchers: Some(ip_matcher_set(
                    IpCidr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8).unwrap(),
                )),
                target: RoutingRuleTarget::Outbound("direct".to_owned()),
                local_os: Vec::new(),
            }],
            ..Default::default()
        },
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_config_with_ip_if_non_match_routed_freedom_outbound(
    inbound_protocol: InboundProtocol,
    inbound_tag: &str,
    unused_proxy_port: u16,
) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some(inbound_tag.to_owned()),
            protocol: inbound_protocol,
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![
            vless_outbound(
                StreamSecurity::None,
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                unused_proxy_port,
            ),
            freedom_outbound(),
        ],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig {
            rules: vec![RoutingRule {
                attributes: None,
                protocols: None,
                origin: Default::default(),
                inbound_tags: Vec::new(),
                networks: None,
                port_ranges: None,
                domain_matchers: None,
                ip_matchers: Some(ip_matcher_set(
                    IpCidr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8).unwrap(),
                )),
                target: RoutingRuleTarget::Outbound("direct".to_owned()),
                local_os: Vec::new(),
            }],
            balancers: Vec::new(),
            domain_strategy: RoutingDomainStrategy::IpIfNonMatch,
        },
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_config_with_vless_server(vless_addr: SocketAddr) -> CoreConfig {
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
        outbounds: vec![vless_outbound(
            StreamSecurity::None,
            TargetAddr::Ip(vless_addr.ip()),
            vless_addr.port(),
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_http_config_with_vless_server(vless_addr: SocketAddr) -> CoreConfig {
    CoreConfig {
        inbounds: vec![InboundConfig {
            tag: Some("http-in".to_owned()),
            protocol: InboundProtocol::Http(Default::default()),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            allow_unauthenticated_lan: false,
            sniffing: None,
            user_level: None,
        }],
        outbounds: vec![vless_outbound(
            StreamSecurity::None,
            TargetAddr::Ip(vless_addr.ip()),
            vless_addr.port(),
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_config_with_vless_domain_server(domain: &str, port: u16) -> CoreConfig {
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
        outbounds: vec![vless_outbound(
            StreamSecurity::None,
            TargetAddr::Domain(domain.to_owned()),
            port,
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn runtime_config_with_tls_vless_domain_server(
    domain: &str,
    port: u16,
    server_name: &str,
) -> CoreConfig {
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
        outbounds: vec![vless_outbound(
            StreamSecurity::Tls(TlsSettings {
                server_name: Some(server_name.to_owned()),
                fingerprint: None,
                allow_insecure: false,
                pinned_peer_cert_sha256: Vec::new(),
                verify_peer_cert_by_name: Vec::new(),
                alpn: Vec::new(),
            }),
            TargetAddr::Domain(domain.to_owned()),
            port,
        )],
        default_outbound_tag: None,
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    }
}

fn reality_security() -> StreamSecurity {
    reality_security_with_fingerprint("chrome")
}

fn reality_security_with_fingerprint(fingerprint: &str) -> StreamSecurity {
    StreamSecurity::Reality(RealitySettings {
        server_name: "example.com".to_owned(),
        fingerprint: fingerprint.to_owned(),
        public_key: [7; 32],
        short_id: RealityShortId::try_from_slice(&[1, 2, 3, 4]).unwrap(),
        spider_x: "/".to_owned(),
        mldsa65_verify: None,
    })
}

#[test]
fn selects_raw_tcp_vless_outbound_with_ip_server() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.server().port, 443);
}

#[test]
fn full_xray_core_fixture_builds_core() {
    let config = full_xray_core_fixture_config();

    Core::new(config).expect("full xray-core fixture should build a core");
}

#[test]
fn full_xray_core_fixture_routes_reserved_domain_direct() {
    let config = full_xray_core_fixture_config();
    let router = OutboundRouter::new(Arc::new(config));
    let target = Target::new(
        RoutingTargetAddr::Domain("api.direct.example".to_owned()),
        443,
        RoutingNetwork::Tcp,
    );

    let outbound = router
        .select_tcp_outbound_for_session(None, &target)
        .expect("reserved domain rule should select direct");

    assert!(matches!(outbound, TcpOutbound::Freedom(_)));
}

#[test]
fn full_xray_core_fixture_routes_reserved_cidr_direct() {
    let config = full_xray_core_fixture_config();
    let router = OutboundRouter::new(Arc::new(config));
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
        443,
        RoutingNetwork::Tcp,
    );

    let outbound = router
        .select_tcp_outbound_for_session(None, &target)
        .expect("reserved CIDR rule should select direct");

    assert!(matches!(outbound, TcpOutbound::Freedom(_)));
}

#[tokio::test]
async fn full_xray_core_fixture_routes_inbound_rule_before_ip_if_non_match_dns() {
    let config = full_xray_core_fixture_config();
    let router = OutboundRouter::new(Arc::new(config));
    let target = Target::new(
        RoutingTargetAddr::Domain("not-ru.example".to_owned()),
        443,
        RoutingNetwork::Tcp,
    );

    let outbound = router
        .select_tcp_outbound_for_session_with_resolver(
            Some("inbound_49783"),
            &target,
            &EmptyDnsResolver,
        )
        .await
        .expect("inbound-tag rule should select proxy before DNS second pass");

    assert!(matches!(outbound, TcpOutbound::Vless(_)));
}

#[test]
fn full_xray_core_fixture_missing_api_outbound_fails_only_when_selected() {
    let config = full_xray_core_fixture_config();
    let router = OutboundRouter::new(Arc::new(config));
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
        RoutingNetwork::Tcp,
    );

    let error = router
        .select_tcp_outbound_for_session(Some("api"), &target)
        .unwrap_err();

    assert!(matches!(error, CoreError::NoSupportedOutbound));
}

#[test]
fn selects_default_outbound_tag_when_present() {
    let mut first = vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        1080,
    );
    first.tag = Some("direct".to_owned());
    let mut second = vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        443,
    );
    second.tag = Some("proxy".to_owned());
    let config = CoreConfig {
        inbounds: Vec::new(),
        outbounds: vec![first, second],
        default_outbound_tag: Some("proxy".to_owned()),
        routing: RoutingConfig::default(),
        observatory: None,
        burst_observatory: None,
        dns: Default::default(),
        policy: Default::default(),
    };

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.server().port, 443);
}

#[test]
fn selects_reality_vless_outbound_for_handshake_provider_path() {
    let config = config_with_outbound(vless_outbound(
        reality_security(),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.server().port, 443);
    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Reality(config)
            if config.server_name == "example.com"
                && config.fingerprint == "chrome"
                && config.public_key == [7; 32]
                && config.short_id == vec![1, 2, 3, 4]
                && config.spider_x == "/"
    ));
}

#[test]
fn selects_reality_vless_outbound_preserves_non_default_fingerprint() {
    let config = config_with_outbound(vless_outbound(
        reality_security_with_fingerprint("hellochrome_131"),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Reality(config)
            if config.fingerprint == "hellochrome_131"
    ));
}

#[test]
fn parsed_config_reality_fingerprint_reaches_transport_config() {
    let raw = r#"{
        "inbounds": [],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "203.0.113.10",
                            "port": 443,
                            "users": [
                                {
                                    "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                                    "encryption": "none",
                                    "flow": "xtls-rprx-vision"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "example.com",
                        "fingerprint": "hellochrome_131",
                        "publicKey": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
                        "shortId": "01020304",
                        "spiderX": "/"
                    }
                }
            }
        ]
    }"#;
    let parsed = parse_xray_json(raw).unwrap();

    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Reality(config)
            if config.fingerprint == "hellochrome_131"
    ));
}

/// The gap this closes: for a while every piece of a plain-TLS config parsed
/// cleanly and then failed to build, because the parser had started filling in
/// the default `chrome` fingerprint while the builder still rejected any
/// fingerprint at all. Nothing caught it, because nothing ran a plain-TLS
/// config through both halves.
#[test]
fn parsed_plain_tls_config_builds_an_outbound_with_the_default_fingerprint() {
    let raw = r#"{
        "inbounds": [],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "203.0.113.10",
                            "port": 443,
                            "users": [
                                {
                                    "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                                    "encryption": "none"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "server.example"
                    }
                }
            }
        ]
    }"#;
    let parsed = parse_xray_json(raw).expect("a plain-TLS config should parse");

    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("a plain-TLS config should also build");

    let xray_transport::ConnectorConfig::Tls(tls) = selected.transport() else {
        panic!("expected a TLS transport");
    };
    assert_eq!(tls.server_name, "server.example");
    // An absent `tlsSettings.fingerprint` means chrome, as it does in Xray.
    assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
    assert!(tls.alpn.is_empty());

    // The parser and the transport normalize fingerprints separately; this
    // proves the name one emits is a name the other can still shape with.
    TlsConnector::system()
        .expect("build a system TLS connector")
        .client_config_for(tls)
        .expect("the parsed fingerprint must build a client config");

    // The per-session router compiles the same outbound through its own cache,
    // and that is the path a live tunnel takes.
    let router = OutboundRouter::new(Arc::new(parsed.config));
    let routed = router
        .select_tcp_outbound_for_session(
            None,
            &Target::new(
                RoutingTargetAddr::Domain("destination.example".to_owned()),
                443,
                RoutingNetwork::Tcp,
            ),
        )
        .expect("a plain-TLS outbound should be selectable for a session");
    let TcpOutbound::Vless(routed) = routed else {
        panic!("expected the VLESS outbound");
    };
    assert!(matches!(
        routed.transport(),
        xray_transport::ConnectorConfig::Tls(config)
            if config.fingerprint.as_deref() == Some("chrome")
    ));
}

#[test]
fn parsed_config_tls_shape_and_pin_reach_transport_config() {
    let raw = r#"{
        "inbounds": [],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "203.0.113.10",
                            "port": 443,
                            "users": [
                                {
                                    "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                                    "encryption": "none",
                                    "flow": "xtls-rprx-vision"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "server.example",
                        "fingerprint": "firefox",
                        "pinnedPeerCertSha256": "1111111111111111111111111111111111111111111111111111111111111111",
                        "verifyPeerCertByName": "cert-a.example, 127.0.0.1",
                        "alpn": ["h2", "http/1.1"]
                    }
                }
            }
        ]
    }"#;
    let parsed = parse_xray_json(raw).expect("an explicitly shaped TLS config should parse");

    let selected =
        compile_vless_tcp_outbound_one_shot(&parsed.config).expect("build the shaped outbound");

    let xray_transport::ConnectorConfig::Tls(tls) = selected.transport() else {
        panic!("expected a TLS transport");
    };
    assert_eq!(tls.fingerprint.as_deref(), Some("firefox"));
    assert_eq!(tls.pinned_peer_cert_sha256, vec![[0x11; 32]]);
    assert_eq!(
        tls.verify_peer_cert_by_name,
        ["cert-a.example", "127.0.0.1"]
    );
    assert_eq!(tls.alpn, vec!["h2".to_owned(), "http/1.1".to_owned()]);
}

#[test]
fn parsed_apple_xhttp_tls_allow_insecure_fails_closed() {
    let raw = include_str!("../../../tests/fixtures/configs/vless_xhttp_tls_importer.json");
    let error = match parse_xray_json(raw) {
        Ok(_) => panic!("legacy allowInsecure must not reach a dial-ready TLS transport"),
        Err(error) => error,
    };
    assert!(error.diagnostics.iter().any(|diagnostic| {
        diagnostic.path.as_deref()
            == Some("$.outbounds[0].streamSettings.tlsSettings.allowInsecure")
    }));
}

#[test]
fn parsed_apple_xhttp_reality_config_reaches_the_dial_ready_h2_transport() {
    let raw = include_str!("../../../tests/fixtures/configs/vless_xhttp_reality_importer.json");
    let parsed = parse_xray_json(raw).expect("Apple XHTTP+REALITY config should parse");
    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("Apple XHTTP+REALITY config should compile");

    let xray_transport::ConnectorConfig::Reality(reality) = selected.transport() else {
        panic!("expected REALITY connector");
    };
    assert_eq!(reality.server_name, "reality.example");
    assert_eq!(reality.fingerprint, "chrome");
    assert_eq!(reality.public_key, [1; 32]);
    assert_eq!(reality.short_id, [2, 3, 4, 5]);
    assert_eq!(reality.spider_x, "/spider");
    assert!(reality.mldsa65_verify.is_none());
    assert!(selected.user().flow.is_none());

    let TransportLayer::Xhttp(xhttp) = selected.transport_layer() else {
        panic!("expected XHTTP transport");
    };
    assert_eq!(xhttp.http_version(), XhttpHttpVersion::Http2);
    assert_eq!(xhttp.endpoint().scheme, XhttpScheme::Https);
    assert_eq!(xhttp.endpoint().authority, "front.example");
    assert_eq!(
        xhttp.config().mode,
        xray_transport::stream::XhttpMode::StreamOne,
        "REALITY turns importer mode=auto into Xray's stream-one mode"
    );
    assert_eq!(xhttp.config().path, "/reality/");
    assert_eq!(xhttp.config().padding.range.from, 10);
    assert_eq!(xhttp.config().padding.range.to, 20);
}

#[test]
fn parsed_xhttp_custom_session_id_policy_reaches_the_dial_ready_transport() {
    let mut candidate: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/vless_xhttp_reality_importer.json"
    ))
    .unwrap();
    let extra = candidate
        .pointer_mut("/outbounds/0/streamSettings/xhttpSettings/extra")
        .and_then(serde_json::Value::as_object_mut)
        .expect("effective XHTTP extra object");
    extra.insert(
        "sessionIDTable".to_owned(),
        serde_json::Value::String("Base62".to_owned()),
    );
    extra.insert(
        "sessionIDLength".to_owned(),
        serde_json::Value::String("9-6".to_owned()),
    );

    let parsed = parse_xray_json(&candidate.to_string()).expect("custom session ID config");
    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("custom session ID config should compile");
    let TransportLayer::Xhttp(xhttp) = selected.transport_layer() else {
        panic!("expected XHTTP transport");
    };

    assert_eq!(
        xhttp.config().session_id.table,
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    );
    assert_eq!(xhttp.config().session_id.length.from, 6);
    assert_eq!(xhttp.config().session_id.length.to, 9);
}

#[test]
fn parsed_apple_xhttp_reality_optional_mldsa_reaches_the_connector() {
    let mut candidate: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/vless_xhttp_reality_importer.json"
    ))
    .unwrap();
    // 1952 bytes of 0x5a encoded as unpadded base64url. Keeping this generated
    // avoids burying the representative importer fixture under a 2603-byte key.
    let mldsa65_verify = format!("{}Wlo", "Wlpa".repeat(650));
    candidate
        .pointer_mut("/outbounds/0/streamSettings/realitySettings")
        .and_then(serde_json::Value::as_object_mut)
        .unwrap()
        .insert(
            "mldsa65Verify".to_owned(),
            serde_json::Value::String(mldsa65_verify),
        );

    let parsed = parse_xray_json(&candidate.to_string())
        .expect("Apple XHTTP+REALITY config with pqv should parse");
    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("Apple XHTTP+REALITY config with pqv should compile");

    let xray_transport::ConnectorConfig::Reality(reality) = selected.transport() else {
        panic!("expected REALITY connector");
    };
    let verifying_key = reality
        .mldsa65_verify
        .as_deref()
        .expect("mldsa65Verify must reach the dial-ready connector");
    assert_eq!(verifying_key.len(), 1952);
    assert!(verifying_key.iter().all(|byte| *byte == 0x5a));
}

#[test]
fn parsed_apple_xhttp_tls_alpn_selects_h1_h2_and_h3_exactly_like_xray() {
    let mut base: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/vless_xhttp_tls_importer.json"
    ))
    .unwrap();
    base.pointer_mut("/outbounds/0/streamSettings/tlsSettings")
        .and_then(serde_json::Value::as_object_mut)
        .expect("TLS settings")
        .remove("allowInsecure");
    let cases: Vec<(Option<Vec<&str>>, XhttpHttpVersion)> = vec![
        (None, XhttpHttpVersion::Http2),
        (Some(vec![]), XhttpHttpVersion::Http2),
        (Some(vec!["http/1.1"]), XhttpHttpVersion::Http1),
        (Some(vec!["h2"]), XhttpHttpVersion::Http2),
        (Some(vec!["h2", "http/1.1"]), XhttpHttpVersion::Http2),
        (Some(vec!["h3", "h2"]), XhttpHttpVersion::Http2),
        (Some(vec!["h3"]), XhttpHttpVersion::Http3),
    ];

    for (alpn, expected) in cases {
        let mut candidate = base.clone();
        let tls = candidate
            .pointer_mut("/outbounds/0/streamSettings/tlsSettings")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap();
        match &alpn {
            Some(alpn) => {
                tls.insert("alpn".to_owned(), serde_json::json!(alpn));
            }
            None => {
                tls.remove("alpn");
            }
        }

        let parsed = parse_xray_json(&candidate.to_string())
            .unwrap_or_else(|error| panic!("importer ALPN {alpn:?} should parse: {error:?}"));
        let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
            .unwrap_or_else(|error| panic!("importer ALPN {alpn:?} should compile: {error:?}"));
        let xray_transport::ConnectorConfig::Tls(connector) = selected.transport() else {
            panic!("expected TLS connector for ALPN {alpn:?}");
        };
        assert_eq!(connector.alpn, alpn.clone().unwrap_or_default());
        let TransportLayer::Xhttp(xhttp) = selected.transport_layer() else {
            panic!("expected XHTTP transport for ALPN {alpn:?}");
        };
        assert_eq!(xhttp.http_version(), expected, "ALPN {alpn:?}");
    }
}

#[tokio::test]
async fn parsed_xhttp_vision_is_rejected_before_dns_or_transport_dial() {
    for raw in [
        include_str!("../../../tests/fixtures/configs/vless_xhttp_tls_importer.json"),
        include_str!("../../../tests/fixtures/configs/vless_xhttp_reality_importer.json"),
    ] {
        let mut candidate: serde_json::Value = serde_json::from_str(raw).unwrap();
        if let Some(tls) = candidate
            .pointer_mut("/outbounds/0/streamSettings/tlsSettings")
            .and_then(serde_json::Value::as_object_mut)
        {
            tls.remove("allowInsecure");
        }
        candidate
            .pointer_mut("/outbounds/0/settings/vnext/0/users/0")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(
                "flow".to_owned(),
                serde_json::Value::String("xtls-rprx-vision".to_owned()),
            );
        let parsed = parse_xray_json(&candidate.to_string())
            .expect("Xray config-build accepts Vision with XHTTP");
        let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
            .expect("the connector guard runs when the stream is opened");
        let target = Target::new(
            RoutingTargetAddr::Domain("destination.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );

        let error = match xray_core_rs::open_vless_tcp_stream_with_resolver(
            &selected,
            &target,
            &EmptyDnsResolver,
        )
        .await
        {
            Ok(_) => panic!("Vision over XHTTP must not reach a transport dial"),
            Err(error) => error,
        };
        assert!(matches!(error, CoreError::UnsupportedOutboundFlow));
    }
}

#[test]
fn selects_tls_vless_outbound_without_fingerprint() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: Some("server.example".to_owned()),
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.server().port, 443);
    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(config) if config.server_name == "server.example"
    ));
}

#[test]
fn selects_tls_explicit_server_name_over_domain_outbound() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: Some("override.example".to_owned()),
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Domain("vless.test".to_owned()),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(config) if config.server_name == "override.example"
    ));
}

#[test]
fn selects_tls_server_name_from_domain_outbound_when_missing() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: None,
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Domain("vless.test".to_owned()),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(config) if config.server_name == "vless.test"
    ));
}

#[test]
fn empty_tls_server_name_falls_back_to_domain_outbound() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: Some("".to_owned()),
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Domain("vless.test".to_owned()),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(config) if config.server_name == "vless.test"
    ));
}

#[test]
fn missing_tls_server_name_falls_back_to_ip_outbound() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: None,
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(config) if config.server_name == "203.0.113.10"
    ));
}

#[test]
fn selects_domain_vless_server_for_dns_resolution() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::None,
        TargetAddr::Domain("vless.test".to_owned()),
        443,
    ));

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.server().port, 443);
    assert_eq!(
        selected.server().addr,
        RoutingTargetAddr::Domain("vless.test".to_owned())
    );
}

#[test]
fn rejects_vision_flow_for_raw_tcp_runtime_path() {
    let mut outbound = vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    );
    let OutboundSettings::Vless(settings) = &mut outbound.settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());
    let config = config_with_outbound(outbound);

    let result = compile_vless_tcp_outbound_one_shot(&config);

    assert!(matches!(result, Err(CoreError::UnsupportedOutboundFlow)));
}

#[test]
fn selects_tls_vision_outbound_for_protected_stream_boundary() {
    let mut outbound = vless_outbound(
        StreamSecurity::Tls(TlsSettings {
            server_name: Some("example.com".to_owned()),
            fingerprint: None,
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
        }),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    );
    let OutboundSettings::Vless(settings) = &mut outbound.settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());
    let config = config_with_outbound(outbound);

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.user().flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Tls(_)
    ));
}

#[test]
fn selects_reality_vision_outbound_for_protected_stream_boundary() {
    let mut outbound = vless_outbound(
        reality_security(),
        TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    );
    let OutboundSettings::Vless(settings) = &mut outbound.settings else {
        panic!("expected vless outbound");
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());
    let config = config_with_outbound(outbound);

    let selected = compile_vless_tcp_outbound_one_shot(&config).unwrap();

    assert_eq!(selected.user().flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(matches!(
        selected.transport(),
        xray_transport::ConnectorConfig::Reality(_)
    ));
}

#[tokio::test]
async fn vless_tcp_open_reports_dns_failure_for_unresolved_server_domain() {
    let config = config_with_outbound(vless_outbound(
        StreamSecurity::None,
        TargetAddr::Domain("missing.test".to_owned()),
        443,
    ));
    let outbound = compile_vless_tcp_outbound_one_shot(&config).unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        80,
        RoutingNetwork::Tcp,
    );

    let result =
        xray_core_rs::open_vless_tcp_stream_with_resolver(&outbound, &target, &EmptyDnsResolver)
            .await;

    assert!(matches!(
        result,
        Err(CoreError::Transport(TransportError::NoResolvedAddress(domain, 443)))
            if domain == "missing.test"
    ));
}

#[tokio::test]
async fn socks_client_reaches_echo_target_through_vless_tcp_outbound() {
    timeout(Duration::from_secs(2), run_socks_to_vless_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn socks_client_reaches_echo_target_through_freedom_outbound() {
    timeout(Duration::from_secs(2), run_socks_to_freedom_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn socks_tcp_inventory_close_and_per_outbound_accounting_share_runtime_state() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_handle) = spawn_multi_echo_server(2).await;
        let mut core = Core::new(runtime_config_with_freedom_outbound()).unwrap();
        core.start().await.unwrap();
        let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

        let payload = b"accounted socks flow";
        let mut graceful = TcpStream::connect(socks_addr).await.unwrap();
        socks5_connect(&mut graceful, echo_addr).await;
        graceful.write_all(payload).await.unwrap();
        let mut echoed = vec![0; payload.len()];
        graceful.read_exact(&mut echoed).await.unwrap();
        graceful.shutdown().await.unwrap();
        let mut eof = Vec::new();
        graceful.read_to_end(&mut eof).await.unwrap();

        let deadline = TokioInstant::now() + Duration::from_secs(1);
        while !core.connection_snapshot().connections.is_empty() {
            assert!(
                TokioInstant::now() < deadline,
                "graceful flow stayed registered"
            );
            tokio::task::yield_now().await;
        }

        let mut managed = TcpStream::connect(socks_addr).await.unwrap();
        socks5_connect(&mut managed, echo_addr).await;
        let snapshot = core.connection_snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let connection = &snapshot.connections[0];
        assert_eq!(connection.state, ConnectionState::Active);
        assert_eq!(connection.inbound_tag.as_deref(), Some("socks-in"));
        assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));
        assert_eq!(connection.target.port, echo_addr.port());

        managed.write_all(payload).await.unwrap();
        let mut echoed = vec![0; payload.len()];
        managed.read_exact(&mut echoed).await.unwrap();
        let (live_revision, live) =
            wait_for_live_direct_bytes(&core, payload.len() as u64, payload.len() as u64).await;
        assert_eq!(live_revision, snapshot.revision);
        assert_eq!(live.completed_connections, 1);
        assert_eq!(live.uplink_bytes, payload.len() as u64);
        assert_eq!(live.downlink_bytes, payload.len() as u64);

        core.close_connection(connection.id).unwrap();
        let mut byte = [0u8; 1];
        let read = managed.read(&mut byte).await.unwrap();
        assert_eq!(read, 0);

        let deadline = TokioInstant::now() + Duration::from_secs(1);
        while !core.connection_snapshot().connections.is_empty() {
            assert!(
                TokioInstant::now() < deadline,
                "closed flow stayed registered"
            );
            tokio::task::yield_now().await;
        }
        let accounting = core.outbound_accounting_snapshot();
        let direct = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        assert_eq!(direct.opened_connections, 2);
        assert_eq!(direct.completed_connections, 2);
        assert_eq!(direct.host_closed_connections, 1);
        assert_eq!(direct.uplink_bytes, 2 * payload.len() as u64);
        assert_eq!(direct.downlink_bytes, 2 * payload.len() as u64);
        assert_eq!(direct.active_uplink_bytes, 0);
        assert_eq!(direct.active_downlink_bytes, 0);

        core.stop().await.unwrap();
        echo_handle.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_tcp_connection_is_visible_and_host_close_cancels_the_relay() {
    timeout(Duration::from_secs(2), async {
        let (echo_addr, echo_handle) = spawn_echo_server().await;
        let mut config = runtime_config_with_freedom_outbound();
        config.inbounds[0].protocol = InboundProtocol::Http(Default::default());
        config.inbounds[0].tag = Some("http-in".to_owned());
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let mut client = TcpStream::connect(core.inbound_addr(Some("http-in")).unwrap())
            .await
            .unwrap();
        http_connect(&mut client, echo_addr).await;
        // As in Xray-core, the 200 comes before routing, so the tunnel is
        // open once bytes come back through it.
        assert_echoes(&mut client, b"open").await;
        let snapshot = core.connection_snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].state, ConnectionState::Active);
        assert_eq!(
            snapshot.connections[0].inbound_tag.as_deref(),
            Some("http-in")
        );

        core.close_connection(snapshot.connections[0].id).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);

        core.stop().await.unwrap();
        echo_handle.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_dns_runtime_is_shared_per_core_and_isolated_between_cores() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_handle) = spawn_multi_echo_server(3).await;
        let IpAddr::V4(echo_ip) = echo_addr.ip() else {
            panic!("test echo server must bind IPv4");
        };
        let upstream =
            spawn_observed_udp_dns_a_server_with_delay(echo_ip, Duration::from_millis(50)).await;
        let probe = upstream.probe();

        let mut single_config = runtime_config_with_freedom_outbound();
        single_config.dns.query_strategy = DnsQueryStrategy::UseIpv4;
        single_config.dns.servers = vec![DnsServerConfig::Ip(upstream.addr())];

        let mut shared_config = single_config.clone();
        shared_config.inbounds[0].tag = Some("socks-a".to_owned());
        let mut second_inbound = shared_config.inbounds[0].clone();
        second_inbound.tag = Some("socks-b".to_owned());
        shared_config.inbounds.push(second_inbound);

        let mut shared_core = Core::new(shared_config).unwrap();
        shared_core.start().await.unwrap();
        let connect = |tag: &'static str, payload: &'static [u8]| {
            let shared_core = &shared_core;
            async move {
                let mut client = TcpStream::connect(shared_core.inbound_addr(Some(tag)).unwrap())
                    .await
                    .unwrap();
                socks5_connect_domain(&mut client, "shared-runtime.test", echo_addr.port()).await;
                client.write_all(payload).await.unwrap();
                let mut echoed = vec![0; payload.len()];
                client.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
            }
        };
        tokio::join!(connect("socks-a", b"first"), connect("socks-b", b"second"));
        shared_core.stop().await.unwrap();

        let shared_queries = probe.snapshot();
        assert_eq!(shared_queries.len(), 1);
        assert_eq!(dns_query_record_type(&shared_queries[0]), Some(1));

        let mut isolated_core = Core::new(single_config).unwrap();
        isolated_core.start().await.unwrap();
        let mut client = TcpStream::connect(isolated_core.inbound_addr(Some("socks-in")).unwrap())
            .await
            .unwrap();
        socks5_connect_domain(&mut client, "shared-runtime.test", echo_addr.port()).await;
        client.write_all(b"third").await.unwrap();
        let mut echoed = [0; 5];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"third");
        drop(client);
        isolated_core.stop().await.unwrap();

        assert_eq!(probe.snapshot().len(), 2);
        echo_handle.await.unwrap();
        upstream.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_policy_handshake_timeout_closes_idle_client() {
    timeout(
        Duration::from_secs(2),
        run_socks_policy_handshake_timeout_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_policy_conn_idle_timeout_closes_idle_tunnel() {
    timeout(
        Duration::from_secs(2),
        run_socks_policy_conn_idle_timeout_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_policy_vless_user_level_conn_idle_closes_idle_tunnel() {
    timeout(
        Duration::from_secs(2),
        run_socks_policy_vless_user_level_conn_idle_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_inbound_also_serves_socks4_socks4a_and_http_connect_like_xray() {
    timeout(Duration::from_secs(4), run_socks_inbound_mixed_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn password_socks_inbound_refuses_socks4_and_requires_http_basic_credentials() {
    timeout(
        Duration::from_secs(4),
        run_password_socks_inbound_mixed_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_password_inbound_tunnels_only_after_rfc1929_success() {
    timeout(
        Duration::from_secs(2),
        run_socks_password_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_password_udp_association_refuses_undeclared_client_endpoint() {
    timeout(
        Duration::from_secs(2),
        run_socks_password_udp_undeclared_client_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_password_udp_association_ignores_other_local_senders() {
    timeout(
        Duration::from_secs(2),
        run_socks_password_udp_client_lock_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_client_reaches_echo_target_through_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_inventory_close_and_accounting_share_runtime_state() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
        let mut core = Core::new(runtime_config_with_freedom_outbound()).unwrap();
        core.start().await.unwrap();
        let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

        let mut control = TcpStream::connect(socks_addr).await.unwrap();
        let relay_addr = socks5_udp_associate(&mut control).await;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = Target::new(
            RoutingTargetAddr::Ip(echo_addr.ip()),
            echo_addr.port(),
            RoutingNetwork::Udp,
        );
        let payload = b"accounted socks udp";
        let request = encode_socks5_udp_datagram(&target, payload).unwrap();
        socket.send_to(&request, relay_addr).await.unwrap();
        let mut response = vec![0; 2048];
        let (len, _) = socket.recv_from(&mut response).await.unwrap();
        let response = parse_socks5_udp_datagram(&response[..len]).unwrap();
        assert_eq!(response.target, target);
        assert_eq!(&response.payload[..], payload);

        let snapshot = core.connection_snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let connection = &snapshot.connections[0];
        assert_eq!(connection.state, ConnectionState::Active);
        assert_eq!(connection.inbound_tag.as_deref(), Some("socks-in"));
        assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));
        assert_eq!(connection.network, RoutingNetwork::Udp);
        assert_eq!(connection.target, target);

        core.close_connection(connection.id).unwrap();
        wait_for_empty_connection_snapshot(&core).await;
        let accounting = core.outbound_accounting_snapshot();
        let direct = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        assert_eq!(direct.opened_connections, 1);
        assert_eq!(direct.completed_connections, 1);
        assert_eq!(direct.host_closed_connections, 1);
        assert_eq!(direct.uplink_bytes, payload.len() as u64);
        assert_eq!(direct.downlink_bytes, payload.len() as u64);

        drop(socket);
        drop(control);
        core.stop().await.unwrap();
        echo_handle.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_close_cancels_an_opening_flow() {
    timeout(Duration::from_secs(3), async {
        let mut core = Core::with_dns_resolver(
            runtime_config_with_freedom_outbound(),
            Arc::new(PendingDnsResolver),
        )
        .unwrap();
        core.start().await.unwrap();
        let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

        let mut control = TcpStream::connect(socks_addr).await.unwrap();
        let relay_addr = socks5_udp_associate(&mut control).await;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = Target::new(
            RoutingTargetAddr::Domain("pending.example".to_owned()),
            53,
            RoutingNetwork::Udp,
        );
        let request = encode_socks5_udp_datagram(&target, b"pending socks udp").unwrap();
        socket.send_to(&request, relay_addr).await.unwrap();

        let deadline = TokioInstant::now() + Duration::from_secs(1);
        let connection = loop {
            let snapshot = core.connection_snapshot();
            if let Some(connection) = snapshot.connections.into_iter().next() {
                break connection;
            }
            assert!(
                TokioInstant::now() < deadline,
                "opening SOCKS UDP flow was not registered"
            );
            tokio::task::yield_now().await;
        };
        assert_eq!(connection.state, ConnectionState::Opening);
        assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));
        assert_eq!(connection.target, target);

        core.close_connection(connection.id).unwrap();
        wait_for_empty_connection_snapshot(&core).await;
        let accounting = core.outbound_accounting_snapshot();
        let direct = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        assert_eq!(direct.opened_connections, 1);
        assert_eq!(direct.completed_connections, 1);
        assert_eq!(direct.host_closed_connections, 1);
        assert_eq!(direct.uplink_bytes, 0);
        assert_eq!(direct.downlink_bytes, 0);

        drop(socket);
        drop(control);
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_client_reaches_echo_target_through_vless_udp_outbound() {
    timeout(Duration::from_secs(2), run_socks_udp_vless_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn socks_udp_client_reaches_echo_target_through_vless_xudp_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_vless_xudp_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_client_reaches_echo_target_through_vision_xudp_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_vision_xudp_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_client_completes_handshake_through_freedom_outbound() {
    timeout(Duration::from_secs(2), run_tun_tcp_handshake_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_tcp_client_reaches_echo_target_through_freedom_outbound() {
    timeout(Duration::from_secs(2), run_tun_tcp_freedom_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_tcp_inventory_close_and_accounting_share_runtime_state() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_handle) = spawn_echo_server().await;
        let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
        core.start().await.unwrap();

        let mut client = TunTcpClient::new();
        client.connect(echo_addr);
        pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

        let payload = b"accounted tun tcp";
        client.send_payload(payload);
        let mut received = Vec::new();
        pump_tun_until(&mut client, core.tun(), |client| {
            received.extend_from_slice(&client.recv_available());
            received.len() >= payload.len()
        })
        .await;
        assert_eq!(received, payload);

        let snapshot = core.connection_snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let connection = &snapshot.connections[0];
        assert_eq!(connection.state, ConnectionState::Active);
        assert_eq!(connection.inbound_tag.as_deref(), Some("tun-in"));
        assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));
        assert_eq!(connection.target.port, echo_addr.port());
        let (live_revision, live) =
            wait_for_live_direct_bytes(&core, payload.len() as u64, payload.len() as u64).await;
        assert_eq!(live_revision, snapshot.revision);
        assert_eq!((live.uplink_bytes, live.downlink_bytes), (0, 0));

        core.close_connection(connection.id).unwrap();
        wait_for_empty_connection_snapshot(&core).await;
        let deadline = TokioInstant::now() + Duration::from_secs(1);
        loop {
            let stats = core.tun().stats().await;
            if stats.active_tcp_flows == 0 {
                break;
            }
            assert!(
                TokioInstant::now() < deadline,
                "host-closed TUN flow stayed active without a client FIN acknowledgement: {stats:?}"
            );
            tokio::task::yield_now().await;
        }
        let accounting = core.outbound_accounting_snapshot();
        let direct = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        assert_eq!(direct.opened_connections, 1);
        assert_eq!(direct.completed_connections, 1);
        assert_eq!(direct.host_closed_connections, 1);
        assert_eq!(direct.uplink_bytes, payload.len() as u64);
        assert_eq!(direct.downlink_bytes, payload.len() as u64);
        assert_eq!(direct.active_uplink_bytes, 0);
        assert_eq!(direct.active_downlink_bytes, 0);

        core.stop().await.unwrap();
        echo_handle.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_clients_reach_same_target_concurrently_through_freedom_outbound() {
    timeout(
        Duration::from_secs(3),
        run_tun_tcp_concurrent_same_target_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_jumbo_mtu_carries_full_size_segments_both_ways() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::with_tun_runtime_options(
        runtime_tun_config_with_freedom_outbound(),
        TunRuntimeOptions {
            mtu: TunMtu::new(9000).unwrap(),
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(core.tun().mtu(), 9000);
    core.start().await.unwrap();

    let mut client = TunTcpClient::with_mtu(9000, 64 * 1024);
    client.connect(echo_addr);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    let payload: Vec<u8> = (0..48 * 1024u32).map(|i| (i % 251) as u8).collect();
    client.send_payload(&payload);

    let mut received = Vec::new();
    let (mut largest_in, mut largest_out) = (0, 0);
    let deadline = TokioInstant::now() + Duration::from_secs(3);
    while received.len() < payload.len() {
        client.poll();
        while let Some(packet) = client.device.pop_outbound() {
            largest_in = packet.len().max(largest_in);
            core.tun().push_inbound(packet).await.unwrap();
        }
        while let Some(packet) = core.tun().try_poll_outbound().await.unwrap() {
            largest_out = packet.len().max(largest_out);
            client.device.push_inbound(packet);
        }
        client.poll();
        received.extend_from_slice(&client.recv_available());
        assert!(TokioInstant::now() < deadline, "jumbo echo timed out");
        sleep(Duration::from_millis(1)).await;
    }

    assert_eq!(received, payload);
    // Full 8960-byte segments cross the link in both directions.
    assert_eq!(largest_in, 9000);
    assert_eq!(largest_out, 9000);
    assert_eq!(core.tun().stats().await.dropped_packets, 0);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tun_tcp_timings_stay_zero_when_collection_disabled() {
    let stats = timeout(
        Duration::from_secs(2),
        run_tun_tcp_freedom_echo_scenario_with_options(TunRuntimeOptions::default()),
    )
    .await
    .unwrap();

    assert_eq!(stats.tcp_open_events, 0);
    assert_eq!(stats.tcp_first_byte_events, 0);
}

#[tokio::test]
async fn tun_path_counters_count_loop_turns_and_stack_polls() {
    let stats = timeout(
        Duration::from_secs(2),
        run_tun_tcp_freedom_echo_scenario_with_options(TunRuntimeOptions::default()),
    )
    .await
    .unwrap();

    // The SYN, the handshake ACK and the payload each wake the loop, and each
    // reaches a stack poll; the packets here bypass any fd pump.
    assert!(stats.inbound_packets >= 3, "{stats:?}");
    assert!(stats.tun_loop_turns >= 3, "{stats:?}");
    assert!(stats.tun_stack_polls >= 3, "{stats:?}");
    assert_eq!(stats.tun_fd_read_calls, 0);
    assert_eq!(stats.tun_fd_write_calls, 0);
}

#[tokio::test]
async fn tun_tcp_timings_record_when_collection_enabled() {
    let stats = timeout(
        Duration::from_secs(2),
        run_tun_tcp_freedom_echo_scenario_with_options(TunRuntimeOptions {
            collect_tcp_timings: true,
            ..TunRuntimeOptions::default()
        }),
    )
    .await
    .unwrap();

    assert!(stats.tcp_open_events >= 1);
    assert!(stats.tcp_first_byte_events >= 1);
}

#[tokio::test]
async fn tun_tcp_timings_record_when_runtime_logger_enabled() {
    let stats = timeout(
        Duration::from_secs(5),
        run_tun_tcp_freedom_echo_scenario_with_runtime_logger(),
    )
    .await
    .unwrap();

    assert!(stats.tcp_open_events >= 1);
    assert!(stats.tcp_first_byte_events >= 1);
}

#[tokio::test]
async fn tun_tcp_client_reaches_echo_target_through_vless_tcp_outbound() {
    timeout(Duration::from_secs(2), run_tun_tcp_vless_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_tcp_upload_backpressures_instead_of_aborting_when_remote_write_stalls() {
    timeout(
        Duration::from_secs(2),
        run_tun_tcp_upload_backpressure_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_blackhole_respects_policy_handshake_timeout() {
    timeout(
        Duration::from_secs(4),
        run_tun_reality_blackhole_handshake_timeout_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_blackhole_pending_opens_are_cancelled_on_core_stop() {
    timeout(
        Duration::from_secs(3),
        run_tun_reality_blackhole_stop_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_blackhole_bounds_pending_opens_for_low_memory_profile() {
    timeout(
        Duration::from_secs(3),
        run_tun_reality_pending_open_budget_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_blackhole_keeps_upload_in_tcp_window_until_remote_open() {
    timeout(
        Duration::from_secs(3),
        run_tun_reality_pre_open_upload_backpressure_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_open_error_burst_keeps_tun_runtime_available() {
    timeout(
        Duration::from_secs(3),
        run_tun_reality_open_error_burst_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_reality_bridge_panic_isolated_and_logged_without_stopping_runtime() {
    timeout(
        Duration::from_secs(5),
        run_tun_reality_bridge_panic_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_client_uses_inbound_tag_routing_rule_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_tun_tcp_routed_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_replies_to_ipv4_icmp_echo_request() {
    timeout(Duration::from_secs(2), run_tun_icmp_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_replies_to_ipv6_icmp_echo_request() {
    timeout(Duration::from_secs(2), run_tun_icmpv6_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_icmpv6_parameter_problem_points_to_the_quoted_next_header() {
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let source = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let destination = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    // An unsupported Fragment header, an experimental protocol directly
    // after IPv6, and that same protocol after Hop-by-Hop with PadN.
    for (next_header, payload, expected_offset) in [
        (44, [17, 0, 0, 1, 0, 0, 0, 1, 0xc0, 0, 0, 7, 0, 16, 0, 1], 6),
        (253, [0xab; 16], 6),
        (0, [253, 0, 1, 4, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8], 40),
    ] {
        let mut original = vec![0u8; 40];
        original[0] = 0x60;
        original[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        original[6] = next_header;
        original[7] = 64;
        original[8..24].copy_from_slice(&source.octets());
        original[24..40].copy_from_slice(&destination.octets());
        original.extend_from_slice(&payload);
        let original = Bytes::from(original);
        core.tun().push_inbound(original.clone()).await.unwrap();

        let reply = poll_tun_outbound_until(core.tun(), |p| {
            p.len() >= 48 && p[6] == ICMPV6_PROTOCOL && p[40] == 4
        })
        .await;
        let icmp = &reply[40..];
        assert_eq!(icmp[1], 1);
        assert_eq!(
            ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, icmp),
            0
        );
        let offset = u32::from_be_bytes(icmp[4..8].try_into().unwrap()) as usize;
        assert_eq!(offset, expected_offset);
        assert_eq!(&icmp[8..], original.as_ref());
    }
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_malformed_packet_storm_keeps_runtime_available() {
    timeout(
        Duration::from_secs(3),
        run_tun_malformed_packet_storm_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_client_reaches_echo_target_through_freedom_outbound() {
    timeout(Duration::from_secs(2), run_tun_udp_freedom_echo_scenario())
        .await
        .unwrap();
}

/// A TUN UDP flow through freedom goes under `finalmask.udp`, as Xray-core's
/// freedom dials it: the noise inside a header-custom prefix, which the
/// server checks and answers with its own. The reply reaches the client
/// with the prefix taken off.
#[tokio::test]
async fn tun_udp_freedom_flow_runs_under_masks() {
    timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(server_addr) = server.local_addr().unwrap() else {
            unreachable!("bound to IPv4");
        };
        let mut config = runtime_tun_config_with_freedom_outbound();
        let raw = serde_json::json!({"outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"finalmask": {"udp": [
                {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "noise"}]}},
                {"type": "header-custom", "settings": {"mode": "prefix",
                    "client": [{"type": "str", "packet": "hello"}],
                    "server": [{"type": "str", "packet": "world"}]}}]}}}]});
        config.outbounds = xray_config::parse_xray_json(&raw.to_string())
            .unwrap()
            .config
            .outbounds;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let request = ipv4_udp_packet(
            client_addr,
            49154,
            *server_addr.ip(),
            server_addr.port(),
            b"masked tun udp",
        );
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        let mut seen = Vec::new();
        let mut buffer = [0; 256];
        while seen.len() < 2 {
            let (n, peer) = server.recv_from(&mut buffer).await.unwrap();
            let datagram = &buffer[..n];
            assert!(datagram.starts_with(b"hello"), "{datagram:?}");
            seen.push(datagram[5..].to_vec());
            let mut reply = b"world".to_vec();
            reply.extend_from_slice(&datagram[5..]);
            server.send_to(&reply, peer).await.unwrap();
        }
        assert_eq!(seen, [b"noise".to_vec(), b"masked tun udp".to_vec()]);
        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| payload == b"masked tun udp")
        })
        .await;
        assert_ipv4_udp_packet(
            &reply,
            *server_addr.ip(),
            server_addr.port(),
            client_addr,
            49154,
            b"masked tun udp",
        );
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

/// A standalone header-custom mask holds a freedom flow's first datagram
/// until the server answers its request, as Xray-core's write blocks; the
/// flow must read that answer while the datagram waits.
#[tokio::test]
async fn tun_udp_freedom_flow_waits_out_a_standalone_header() {
    timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(server_addr) = server.local_addr().unwrap() else {
            unreachable!("bound to IPv4");
        };
        let mut config = runtime_tun_config_with_freedom_outbound();
        let raw = serde_json::json!({"outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"finalmask": {"udp": [
                {"type": "header-custom", "settings": {"mode": "standalone",
                    "client": [{"type": "str", "packet": "hello"}],
                    "server": [{"type": "str", "packet": "world"}]}}]}}}]});
        config.outbounds = xray_config::parse_xray_json(&raw.to_string())
            .unwrap()
            .config
            .outbounds;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let request = ipv4_udp_packet(
            client_addr,
            49155,
            *server_addr.ip(),
            server_addr.port(),
            b"standalone tun udp",
        );
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        let mut buffer = [0; 256];
        let mut requests = 0;
        loop {
            let (n, peer) = server.recv_from(&mut buffer).await.unwrap();
            if &buffer[..n] == b"hello" {
                requests += 1;
                server.send_to(b"world", peer).await.unwrap();
                continue;
            }
            assert_eq!(
                &buffer[..n],
                b"standalone tun udp",
                "after {requests} requests"
            );
            server.send_to(&buffer[..n], peer).await.unwrap();
            break;
        }
        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| payload == b"standalone tun udp")
        })
        .await;
        assert_ipv4_udp_packet(
            &reply,
            *server_addr.ip(),
            server_addr.port(),
            client_addr,
            49155,
            b"standalone tun udp",
        );
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

/// A query the TUN DNS proxy sends through freedom goes under its
/// `finalmask.udp`, as every UDP flow through freedom does: a standalone
/// header's request first, then the query once the upstream answered it,
/// and the upstream's response back to the client.
#[tokio::test]
async fn tun_dns_proxy_query_through_freedom_runs_under_masks() {
    timeout(Duration::from_secs(5), async {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut config = runtime_tun_config_with_freedom_outbound();
        let raw = serde_json::json!({"outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"finalmask": {"udp": [
                {"type": "header-custom", "settings": {"mode": "standalone",
                    "client": [{"type": "str", "packet": "hello"}],
                    "server": [{"type": "str", "packet": "world"}]}}]}}}]});
        config.outbounds = xray_config::parse_xray_json(&raw.to_string())
            .unwrap()
            .config
            .outbounds;
        config.dns.servers = vec![DnsServerConfig::Ip(upstream.local_addr().unwrap())];
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        // An HTTPS query is proxied, where an A query is resolved.
        let query = build_dns_query(0x2212, "masked-proxy.example", 65, 1);
        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let anchor = Ipv4Addr::new(198, 18, 0, 1);
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                53_021,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let (n, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], b"hello", "the query went out unmasked");
        upstream.send_to(b"world", peer).await.unwrap();
        let (n, _) = upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], query.as_slice());
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        upstream.send_to(&response, peer).await.unwrap();

        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet) == Some(response.as_slice())
        })
        .await;
        assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, 53_021, &response);
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_inventory_close_and_accounting_share_runtime_state() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
        let SocketAddr::V4(echo_addr_v4) = echo_addr else {
            panic!("UDP TUN test expects IPv4 echo server");
        };
        let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
        core.start().await.unwrap();

        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let payload = b"accounted tun udp";
        let request = ipv4_udp_packet(
            client_addr,
            49154,
            *echo_addr_v4.ip(),
            echo_addr_v4.port(),
            payload,
        );
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|reply_payload| reply_payload == payload)
        })
        .await;
        assert_ipv4_udp_packet(
            &reply,
            *echo_addr_v4.ip(),
            echo_addr_v4.port(),
            client_addr,
            49154,
            payload,
        );

        let snapshot = core.connection_snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let connection = &snapshot.connections[0];
        assert_eq!(connection.state, ConnectionState::Active);
        assert_eq!(connection.inbound_tag.as_deref(), Some("tun-in"));
        assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));
        assert_eq!(connection.target.port, echo_addr.port());

        core.close_connection(connection.id).unwrap();
        wait_for_empty_connection_snapshot(&core).await;
        let accounting = core.outbound_accounting_snapshot();
        let direct = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        assert_eq!(direct.opened_connections, 1);
        assert_eq!(direct.completed_connections, 1);
        assert_eq!(direct.host_closed_connections, 1);
        assert_eq!(direct.uplink_bytes, payload.len() as u64);
        assert_eq!(direct.downlink_bytes, payload.len() as u64);

        core.stop().await.unwrap();
        echo_handle.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_route_only_quic_sniffing_uses_sni_for_routing() {
    timeout(
        Duration::from_secs(2),
        run_tun_udp_route_only_quic_sniffing_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_quic_sniffing_reassembles_a_client_hello_split_over_datagrams() {
    timeout(
        Duration::from_secs(2),
        run_tun_udp_split_client_hello_quic_sniffing_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_udp_flow_uses_domain_routing_rule() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_udp_domain_routing_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_restored_domain_reaches_udp_freedom_through_routed_static_only_dns() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_static_only_udp_freedom_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_restored_domain_reaches_ipv6_udp_freedom_through_routed_static_only_dns() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_static_only_ipv6_udp_freedom_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_restored_domain_reaches_tcp_freedom_through_routed_static_only_dns() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_static_only_tcp_freedom_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_routed_resolver_preserves_domain_upstream_through_vless() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_domain_upstream_vless_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_without_servers_preserves_domain_for_default_vless() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_static_only_vless_remote_resolution_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_https_query_returns_nodata_from_original_resolver_address() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_https_nodata_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_full_pool_fails_closed_before_ttl() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_full_pool_fail_closed_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_forwards_udp_wire_response_from_local_anchor() {
    timeout(Duration::from_secs(2), run_tun_dns_proxy_udp_scenario())
        .await
        .unwrap();
}

/// The log says why an outbound did not open, and not where it leads.
#[tokio::test]
async fn failed_opens_are_logged_with_their_cause_and_without_the_address() {
    timeout(Duration::from_secs(5), run_tun_failed_open_log_scenario())
        .await
        .unwrap();
}

/// Xray-core's `localhost` server answers addresses only. Another question
/// must reach the next upstream, not end the proxy's walk with an empty
/// NOERROR from the platform resolver.
#[tokio::test]
async fn tun_dns_proxy_asks_the_next_upstream_what_localhost_cannot_answer() {
    timeout(Duration::from_secs(2), async {
        // The trailing bytes tell the upstream's answer from an empty one.
        let (upstream, upstream_handle) = spawn_udp_dns_responder(4).await;
        let mut config = runtime_tun_config_with_freedom_outbound();
        config.dns.servers = vec![
            tagged_dns_server_with_transport(
                DnsServerEndpoint::Domain {
                    domain: "localhost".to_owned(),
                    port: 53,
                },
                "dns-local",
                xray_config::DnsServerTransport::System,
            ),
            DnsServerConfig::Ip(upstream),
        ];
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let anchor = Ipv4Addr::new(198, 18, 0, 1);
        let client_port = 53_033;
        // SRV, which the platform resolver cannot answer.
        let query = build_dns_query(0x2233, "_sip._udp.proxy.example", 33, 1);
        let mut expected = query.clone();
        expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        expected.extend_from_slice(&[0x5a; 4]);
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                client_port,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();

        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet) == Some(expected.as_slice())
        })
        .await;
        assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

        core.stop().await.unwrap();
        timeout(Duration::from_secs(1), upstream_handle)
            .await
            .unwrap()
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_in_pool_unmapped_route_only_dials_the_sniffed_http_host() {
    timeout(
        Duration::from_secs(3),
        run_tun_tcp_in_pool_unmapped_route_only_http_sniffing_scenario(),
    )
    .await
    .unwrap();
}

/// An app that connects to an address it looked up itself, by its own DoH
/// or from a cache, is routed by the host it names, as Xray-core routes it,
/// and dials that address under `routeOnly` or the host without it.
#[tokio::test]
async fn tun_tcp_to_an_ip_address_routes_by_the_sniffed_http_host() {
    for route_only in [true, false] {
        timeout(
            Duration::from_secs(3),
            run_tun_tcp_ip_address_http_sniffing_scenario(route_only),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn tun_in_pool_unmapped_quic_sniffing_dispatches_to_dns_outbound() {
    timeout(
        Duration::from_secs(3),
        run_tun_in_pool_unmapped_quic_sniffing_to_dns_outbound_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_udp_return_rule_uses_configured_rcode_without_upstream_io() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_udp_return_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_routes_nonstandard_destination_port() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_nonstandard_port_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_udp_direct_rewrites_to_tcp_and_preserves_wire_query() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_udp_direct_tcp_rewrite_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_udp_direct_preserves_update_opcode_wire_message() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_udp_direct_update_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_tcp_drop_then_return_keeps_connection_open() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_tcp_drop_then_return_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_tcp_direct_preserves_axfr_and_ixfr_streams() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_outbound_tcp_direct_transfer_scenarios(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_tcp_direct_reuses_one_upstream_connection() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_outbound_tcp_direct_reuse_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_tcp_direct_streams_axfr_after_regular_query() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_outbound_tcp_late_transfer_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_default_hijacks_a_and_returns_noerror_for_non_ip_query() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_default_policy_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_dns_outbound_direct_rewrites_to_tcp_and_preserves_wire_query() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_dns_outbound_direct_tcp_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_tcp_dns_outbound_applies_each_policy_to_coalesced_frames() {
    timeout(
        Duration::from_secs(2),
        run_socks_tcp_dns_outbound_policy_stream_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_dns_outbound_direct_rewrites_tcp_client_to_udp() {
    timeout(
        Duration::from_secs(2),
        run_http_dns_outbound_direct_udp_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn external_dns_tag_cannot_spoof_managed_own_link_bypass() {
    timeout(
        Duration::from_secs(2),
        run_external_dns_tag_cannot_bypass_drop_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn fake_dns_mapping_is_shared_from_socks_dns_to_http_connect() {
    timeout(
        Duration::from_secs(2),
        run_core_wide_fake_dns_socks_to_http_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_preserves_the_original_domain_on_the_vless_wire() {
    timeout(
        Duration::from_secs(3),
        run_domain_target_preservation_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_tun_dns_udp_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_outbound_fake_ip_domain_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_tun_dns_tcp_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_outbound_tcp_fake_ip_domain_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_socks_tcp_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_socks_to_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_socks_udp_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_socks_udp_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_http_connect_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_http_to_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_tun_fake_dns_udp_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_tun_fake_dns_udp_resolved_ip_routed_freedom_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_static_bootstrap_skip_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_static_ip_skip_routing_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ip_on_demand_dynamic_bootstrap_skip_uses_managed_routing() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_dynamic_ip_skip_routing_scenario(RoutingDomainStrategy::IpOnDemand),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_ip_if_non_match_routes_the_domain_behind_fake_ip() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_fake_ip_domain_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_outbound_tcp_ip_if_non_match_routes_the_domain_behind_fake_ip() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_outbound_tcp_fake_ip_domain_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_udp_answers_static_host_locally_with_xray_ttl() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_hijack_udp_static_host_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_udp_uses_a_only_matched_policy_and_cache() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_hijack_udp_matched_policy_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_races_servers_by_policy_group_in_parallel() {
    timeout(
        Duration::from_secs(4),
        run_tun_dns_hijack_parallel_query_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_sends_each_servers_client_subnet() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_hijack_client_subnet_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_adapts_to_local_tcp_upstream_without_routing() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_to_local_tcp_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_reuses_one_tcp_upstream_connection_sequentially() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_tcp_sequential_reuse_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_reconnects_once_after_reusing_a_stale_tcp_stream() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_tcp_stale_reconnect_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_fresh_retries_after_reused_tcp_stream_timeout() {
    timeout(
        Duration::from_secs(5),
        run_tun_dns_proxy_udp_tcp_reused_timeout_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_mobile_pool_excludes_queueing_from_network_attempt_timeout() {
    timeout(
        Duration::from_secs(7),
        run_tun_dns_proxy_udp_mobile_delayed_concurrency_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_mobile_reserves_total_budget_for_healthy_tcp_fallback() {
    timeout(
        Duration::from_secs(7),
        run_tun_dns_proxy_udp_mobile_tcp_fallback_burst_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_adapts_to_routed_tcp_upstream_over_vless() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_to_routed_tcp_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_tcp_servfail_fails_over_to_next_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_to_tcp_status_failover_scenario(0x8182, 0x2221),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_tcp_truncated_response_fails_over_to_next_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_to_tcp_status_failover_scenario(0x8380, 0x2222),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_fails_over_to_second_server() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_returns_servfail_when_all_servers_time_out() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_servfail_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_truncates_response_larger_than_tun_mtu() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_truncated_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_rejects_oversized_response_with_wrong_transaction_id() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_oversized_wrong_id_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_ignores_wrong_question_from_selected_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_wrong_question_then_valid_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_uses_vless_outbound_and_keeps_anchor_source() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_vless_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_sends_domain_upstream_to_vless_without_local_resolution() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_vless_domain_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_freedom_uses_static_bootstrap_mapping() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_static_bootstrap_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_freedom_resolves_terminal_bootstrap_alias() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_bootstrap_alias_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_ip_if_non_match_skips_static_bootstrap_ip_routing() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_static_ip_skip_routing_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_ip_if_non_match_skips_bootstrap_resolver_ip_routing() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_dynamic_ip_skip_routing_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_static_only_skips_unbootstrapped_domain_and_fails_over() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_static_only_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_static_only_returns_servfail_without_usable_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_static_only_failure_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_allows_cold_vless_attempt_beyond_freedom_timeout() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_udp_delayed_vless_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_uses_vision_xudp_with_independent_global_id() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_vision_xudp_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_udp_reselects_outbound_for_each_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_udp_routed_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_forwards_pipelined_tcp_stream_through_freedom() {
    timeout(Duration::from_secs(2), run_tun_dns_proxy_tcp_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_tcp_delivers_a_before_delayed_raw_https_response() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_hijack_tcp_mixed_pipeline_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_local_bypasses_configured_routing() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_local_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_fails_over_to_second_server() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_reselects_outbound_for_each_upstream() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_routed_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_routed_domain_uses_second_bootstrap_candidate() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_routed_domain_candidate_fallback_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_matches_reverse_order_pipelined_responses() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_tcp_reverse_response_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_timeout_rolls_back_collateral_query_candidate_end_to_end() {
    timeout(
        Duration::from_secs(5),
        run_tun_dns_proxy_tcp_collateral_timeout_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_replays_only_unanswered_query_after_partial_close() {
    timeout(
        Duration::from_secs(3),
        run_tun_dns_proxy_tcp_partial_response_failover_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_retries_tc_and_servfail_responses() {
    timeout(
        Duration::from_secs(4),
        run_tun_dns_proxy_tcp_retryable_status_scenarios(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_forwards_nxdomain_and_nodata_without_fallback() {
    timeout(
        Duration::from_secs(4),
        run_tun_dns_proxy_tcp_terminal_status_scenarios(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_retries_wrong_question_malformed_and_read_timeout() {
    timeout(
        Duration::from_secs(6),
        run_tun_dns_proxy_tcp_invalid_response_scenarios(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_keeps_client_open_and_recovers_after_exhausted_cycle() {
    timeout(
        Duration::from_secs(4),
        run_tun_dns_proxy_tcp_exhausted_then_recovered_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_stop_closes_hanging_upstream_with_eof_bounded() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_hanging_shutdown_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_transparent_queries_preserve_multiple_response_frames() {
    timeout(
        Duration::from_secs(6),
        run_tun_dns_proxy_tcp_transparent_scenarios(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_uses_vless_outbound() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_vless_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_proxy_tcp_sends_domain_upstream_to_vless_without_local_resolution() {
    timeout(
        Duration::from_secs(2),
        run_tun_dns_proxy_tcp_vless_domain_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_mode_answers_pipelined_tcp_queries_at_anchor() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_tcp_scenario(Ipv4Addr::new(198, 18, 0, 1)),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_mode_intercepts_pipelined_tcp_queries_to_external_resolver() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_tcp_scenario(Ipv4Addr::new(8, 8, 8, 8)),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_fake_dns_udp_ip_if_non_match_uses_dns_second_pass_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_tun_fake_dns_udp_resolved_ip_routed_freedom_scenario(
            RoutingDomainStrategy::IpIfNonMatch,
        ),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_client_reaches_echo_target_through_vless_udp_outbound() {
    timeout(Duration::from_secs(2), run_tun_udp_vless_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn tun_vless_xudp_drops_an_oversize_first_datagram_and_opens_with_the_next() {
    const PAYLOAD: &[u8] = &[0xa5; 8192];

    timeout(Duration::from_secs(2), async {
        let (vless_addr, vless_handle) = spawn_fake_vless_xudp_server_for_payload(PAYLOAD).await;
        let echo_port = allocate_unused_loopback_port();
        let mut core = Core::with_tun_runtime_options(
            runtime_tun_config_with_vless_server(vless_addr),
            TunRuntimeOptions {
                mtu: TunMtu::new(9000).unwrap(),
                ..TunRuntimeOptions::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let datagram = |payload: &[u8]| {
            Bytes::from(ipv4_udp_packet(
                client_addr,
                49155,
                Ipv4Addr::LOCALHOST,
                echo_port,
                payload,
            ))
        };

        // 8193 bytes fit the TUN but not one Xray XUDP buffer.
        core.tun()
            .push_inbound(datagram(&[0x5a; 8193]))
            .await
            .unwrap();
        let icmp = poll_tun_outbound_until(core.tun(), |packet| packet.get(9) == Some(&1)).await;
        assert_eq!((icmp[20], icmp[21]), (3, 4));
        assert_eq!(icmp[26..28], (8192u16 + 28).to_be_bytes());

        core.tun().push_inbound(datagram(PAYLOAD)).await.unwrap();
        let reply =
            poll_tun_outbound_until(core.tun(), |packet| ipv4_udp_payload(packet).is_some()).await;
        assert_eq!(ipv4_udp_payload(&reply), Some(PAYLOAD));
        let stats = core.tun().stats().await;
        assert_eq!(stats.udp_oversize_datagrams, 1);
        assert_eq!(stats.udp_remote_write_errors, 0);
        core.stop().await.unwrap();
        timeout(Duration::from_secs(1), vless_handle)
            .await
            .unwrap()
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_client_reaches_echo_target_through_vless_xudp_outbound() {
    timeout(
        Duration::from_secs(2),
        run_tun_udp_vless_xudp_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_udp_client_reaches_echo_target_through_vision_xudp_outbound() {
    timeout(
        Duration::from_secs(2),
        run_tun_udp_vision_xudp_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_regular_vision_udp443_is_rejected_with_icmp() {
    timeout(
        Duration::from_secs(2),
        run_tun_regular_vision_udp443_rejection_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_regular_vision_udp443_is_rejected_beside_a_full_cone_leg() {
    timeout(
        Duration::from_secs(2),
        run_tun_regular_vision_udp443_beside_a_leg_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_regular_vision_udp443_storm_releases_flows_with_logging_on_and_off() {
    timeout(
        Duration::from_secs(15),
        run_tun_regular_vision_udp443_rejection_storm_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_uses_inbound_tag_routing_rule_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_to_routed_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_uses_domain_routing_rule_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_to_domain_routed_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_route_only_http_sniffing_uses_host_for_routing() {
    timeout(
        Duration::from_secs(2),
        run_socks_route_only_http_sniffing_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_route_only_http_sniffing_handles_split_host_header() {
    timeout(
        Duration::from_secs(2),
        run_socks_route_only_http_sniffing_split_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_uses_ip_routing_rule_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_to_ip_routed_freedom_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_ip_if_non_match_uses_dns_second_pass_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_to_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_client_ip_if_non_match_uses_dns_second_pass_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_client_route_only_quic_sniffing_uses_sni_for_routing() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_route_only_quic_sniffing_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_quic_sniffing_reassembles_a_client_hello_split_over_datagrams() {
    timeout(
        Duration::from_secs(2),
        run_socks_udp_split_client_hello_quic_sniffing_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_reaches_echo_target_through_domain_vless_server() {
    timeout(
        Duration::from_secs(2),
        run_domain_vless_server_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_preserves_domain_target_through_domain_vless_server() {
    timeout(
        Duration::from_secs(2),
        run_domain_target_preservation_scenario(RoutingDomainStrategy::AsIs),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_client_reaches_echo_target_through_vless_tls_outbound() {
    timeout(
        Duration::from_secs(2),
        run_socks_to_vless_tls_echo_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn http_client_reaches_echo_target_through_vless_tcp_outbound() {
    timeout(Duration::from_secs(2), run_http_to_vless_echo_scenario())
        .await
        .unwrap();
}

#[tokio::test]
async fn socks_mapped_fake_ip_takes_priority_over_conflicting_http_host() {
    timeout(
        Duration::from_secs(3),
        run_socks_mapped_fake_ip_http_sniffing_precedence_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_in_pool_unmapped_route_only_dials_the_sniffed_http_host() {
    timeout(
        Duration::from_secs(3),
        run_socks_in_pool_unmapped_route_only_http_sniffing_scenario(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn http_client_ip_if_non_match_uses_dns_second_pass_to_reach_freedom_outbound() {
    timeout(
        Duration::from_secs(2),
        run_http_to_resolved_ip_routed_freedom_echo_scenario(RoutingDomainStrategy::IpIfNonMatch),
    )
    .await
    .unwrap();
}

async fn run_socks_to_vless_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (vless_addr, vless_handle) = spawn_fake_vless_server().await;
    let config = runtime_config_with_vless_server(vless_addr);

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello runtime").await.unwrap();
    let mut echoed = vec![0; "hello runtime".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello runtime");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_to_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config = runtime_config_with_freedom_outbound();

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello freedom runtime").await.unwrap();
    let mut echoed = vec![0; "hello freedom runtime".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello freedom runtime");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

fn runtime_config_with_password_socks_inbound() -> CoreConfig {
    let mut config = runtime_config_with_freedom_outbound();
    config.inbounds[0].protocol = InboundProtocol::Socks(SocksInboundSettings {
        auth: SocksInboundAuth::Password(vec![SocksAccount::new(
            b"synthetic-user",
            b"synthetic-pass",
        )
        .unwrap()]),
        udp: true,
        udp_address: None,
    });
    config
}

async fn socks5_password_login(client: &mut TcpStream, user: &[u8], pass: &[u8]) -> u8 {
    client.write_all(&[5, 1, 2]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 2]);

    let mut request = vec![1, u8::try_from(user.len()).unwrap()];
    request.extend_from_slice(user);
    request.push(u8::try_from(pass.len()).unwrap());
    request.extend_from_slice(pass);
    client.write_all(&request).await.unwrap();
    let mut status = [0; 2];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(status[0], 1);
    status[1]
}

fn socks4_connect_request(
    command: u8,
    port: u16,
    ip: [u8; 4],
    user: &[u8],
    domain: Option<&[u8]>,
) -> Vec<u8> {
    let mut request = vec![4, command];
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&ip);
    request.extend_from_slice(user);
    request.push(0);
    if let Some(domain) = domain {
        request.extend_from_slice(domain);
        request.push(0);
    }
    request
}

/// Sends one SOCKS 4 request and returns the reply status (90 granted).
async fn socks4_status(socks_addr: SocketAddr, request: &[u8]) -> (TcpStream, u8) {
    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut reply = [0; 8];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0);
    assert_eq!(reply[2..], [0; 6]);
    (client, reply[1])
}

/// Sends one HTTP request head and returns the response head.
async fn http_proxy_head(socks_addr: SocketAddr, request: &str) -> (TcpStream, String) {
    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0; 1];
        if client.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    (client, String::from_utf8(head).unwrap())
}

async fn assert_echoes(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn run_socks_inbound_mixed_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let SocketAddr::V4(echo_v4) = echo_addr else {
        panic!("echo server binds IPv4 loopback");
    };
    let resolver = StaticDnsResolver {
        domain: "socks4a.example.test",
        addr: echo_addr,
    };
    let mut core =
        Core::with_dns_resolver(runtime_config_with_freedom_outbound(), Arc::new(resolver))
            .unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    // SOCKS 4a names its target; the user ID is ignored.
    let request = socks4_connect_request(
        1,
        echo_v4.port(),
        [0, 0, 0, 1],
        b"any-user",
        Some(b"socks4a.example.test"),
    );
    let (mut client, status) = socks4_status(socks_addr, &request).await;
    assert_eq!(status, 90);
    assert_echoes(&mut client, b"hello socks4a").await;
    drop(client);
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();

    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let request = socks4_connect_request(1, echo_addr.port(), [127, 0, 0, 1], b"", None);
    let (mut client, status) = socks4_status(socks_addr, &request).await;
    assert_eq!(status, 90);
    assert_echoes(&mut client, b"hello socks4").await;
    drop(client);
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();

    // BIND is refused, as Xray refuses every SOCKS 4 command but CONNECT.
    let request = socks4_connect_request(2, 80, [127, 0, 0, 1], b"", None);
    assert_eq!(socks4_status(socks_addr, &request).await.1, 91);

    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (mut client, head) = http_proxy_head(
        socks_addr,
        &format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(head, "HTTP/1.1 200 Connection established\r\n\r\n");
    assert_echoes(&mut client, b"hello http on socks").await;
    drop(client);
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();

    // A request that names no host gets Xray-core's 400.
    let (_, head) =
        http_proxy_head(socks_addr, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");
    core.stop().await.unwrap();
}

async fn run_password_socks_inbound_mixed_scenario() {
    let mut core = Core::new(runtime_config_with_password_socks_inbound()).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    // Xray: "socks 4 is not allowed when auth is required."
    let request = socks4_connect_request(1, 9, [127, 0, 0, 1], b"synthetic-user", None);
    let (mut client, status) = socks4_status(socks_addr, &request).await;
    assert_eq!(status, 91);
    let mut byte = [0; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);

    let required = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n";
    for credentials in [
        None,
        Some("Basic c3ludGhldGljLXVzZXI6d3JvbmctcGFzcw=="),
        // Go's prefix check is case-sensitive.
        Some("basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3M="),
    ] {
        let authorization = credentials
            .map(|value| format!("Proxy-Authorization: {value}\r\n"))
            .unwrap_or_default();
        let (_, head) = http_proxy_head(
            socks_addr,
            &format!("CONNECT 127.0.0.1:9 HTTP/1.1\r\n{authorization}\r\n"),
        )
        .await;
        assert_eq!(head, required, "{credentials:?}");
    }

    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (mut client, head) = http_proxy_head(
        socks_addr,
        &format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nproxy-authorization:  Basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3M= \r\n\r\n"
        ),
    )
    .await;
    assert_eq!(head, "HTTP/1.1 200 Connection established\r\n\r\n");
    assert_echoes(&mut client, b"hello basic auth").await;
    drop(client);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_password_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let SocketAddr::V4(echo_v4) = echo_addr else {
        panic!("echo server binds IPv4 loopback");
    };
    let mut core = Core::new(runtime_config_with_password_socks_inbound()).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut rejected = TcpStream::connect(socks_addr).await.unwrap();
    // Xray-core refuses a login with status 0xFF.
    assert_eq!(
        socks5_password_login(&mut rejected, b"synthetic-user", b"wrong-pass").await,
        0xff
    );
    let mut byte = [0; 1];
    assert_eq!(rejected.read(&mut byte).await.unwrap(), 0);

    let mut no_auth = TcpStream::connect(socks_addr).await.unwrap();
    no_auth.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    no_auth.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0xff]);

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    assert_eq!(
        socks5_password_login(&mut client, b"synthetic-user", b"synthetic-pass").await,
        0
    );
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&echo_v4.ip().octets());
    request.extend_from_slice(&echo_v4.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..2], [5, 0]);

    client.write_all(b"hello password socks").await.unwrap();
    let mut echoed = vec![0; "hello password socks".len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello password socks");

    drop(client);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_password_udp_client_lock_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let mut core = Core::new(runtime_config_with_password_socks_inbound()).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let intruder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    assert_eq!(
        socks5_password_login(&mut control, b"synthetic-user", b"synthetic-pass").await,
        0
    );
    let mut associate = vec![5, 3, 0, 1, 127, 0, 0, 1];
    associate.extend_from_slice(&client.local_addr().unwrap().port().to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    let relay_addr = socks5_ipv4_reply_addr(reply);
    let target = Target::new(
        RoutingTargetAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RoutingNetwork::Udp,
    );
    let mut response = vec![0; 2048];

    intruder.send_to(&[0xff; 3], relay_addr).await.unwrap();
    let foreign = encode_socks5_udp_datagram(&target, b"foreign sender").unwrap();
    intruder.send_to(&foreign, relay_addr).await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(200),
            intruder.recv_from(&mut response)
        )
        .await
        .is_err(),
        "a datagram from another local socket must not use the association"
    );

    let request = encode_socks5_udp_datagram(&target, b"declared client").unwrap();
    client.send_to(&request, relay_addr).await.unwrap();
    let (len, _) = client.recv_from(&mut response).await.unwrap();
    let response = parse_socks5_udp_datagram(&response[..len]).unwrap();
    assert_eq!(&response.payload[..], b"declared client");

    drop(control);
    core.stop().await.unwrap();
    echo_handle.abort();
}

async fn run_socks_password_udp_undeclared_client_scenario() {
    let mut core = Core::new(runtime_config_with_password_socks_inbound()).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    assert_eq!(
        socks5_password_login(&mut control, b"synthetic-user", b"synthetic-pass").await,
        0
    );
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        reply,
        [5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
        "an association without a declared client endpoint must not expose a relay"
    );
    let mut byte = [0; 1];
    assert_eq!(control.read(&mut byte).await.unwrap(), 0);

    core.stop().await.unwrap();
}

async fn run_socks_policy_handshake_timeout_scenario() {
    let config = runtime_socks_config_with_level_0_policy(PolicyLevelConfig {
        handshake: Some(0),
        ..Default::default()
    });

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    let mut byte = [0; 1];
    let read = timeout(Duration::from_millis(200), client.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    core.stop().await.unwrap();
}

async fn run_socks_policy_conn_idle_timeout_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config = runtime_socks_config_with_level_0_policy(PolicyLevelConfig {
        conn_idle: Some(0),
        ..Default::default()
    });

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    let mut byte = [0; 1];
    let read = timeout(Duration::from_millis(200), client.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_policy_vless_user_level_conn_idle_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let vless_addr = listener.local_addr().unwrap();
    // The tunnel idles out before any payload, so, as in Xray-core, the held
    // VLESS header is never sent.
    let vless_handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        inbound.read_to_end(&mut received).await.unwrap();
        assert!(received.is_empty());
    });
    let mut config = runtime_socks_config_with_vless_server_user_level(vless_addr, 8);
    config.policy = PolicyConfig {
        levels: BTreeMap::from([(
            8,
            PolicyLevelConfig {
                conn_idle: Some(0),
                ..Default::default()
            },
        )]),
        system: Default::default(),
    };

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    let mut byte = [0; 1];
    let read = timeout(Duration::from_millis(200), client.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    echo_handle.abort();
}

async fn run_socks_udp_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let config = runtime_config_with_freedom_outbound();

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    let relay_addr = socks5_udp_associate(&mut control).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RoutingNetwork::Udp,
    );
    let request = encode_socks5_udp_datagram(&target, b"hello socks udp").unwrap();

    socket.send_to(&request, relay_addr).await.unwrap();
    let mut response = vec![0; 2048];
    let (len, _) = socket.recv_from(&mut response).await.unwrap();
    let response = parse_socks5_udp_datagram(&response[..len]).unwrap();

    assert_eq!(response.target, target);
    assert_eq!(&response.payload[..], b"hello socks udp");
    drop(socket);
    drop(control);
    core.stop().await.unwrap();
    echo_handle.abort();
}

async fn socks_udp_roundtrip(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) -> Bytes {
    let target = Target::new(
        RoutingTargetAddr::Ip(target_addr.ip()),
        target_addr.port(),
        RoutingNetwork::Udp,
    );
    socks_udp_roundtrip_target(socks_addr, target, payload).await
}

async fn socks_udp_roundtrip_target(
    socks_addr: SocketAddr,
    target: Target,
    payload: &[u8],
) -> Bytes {
    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    let relay_addr = socks5_udp_associate(&mut control).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let request = encode_socks5_udp_datagram(&target, payload).unwrap();

    socket.send_to(&request, relay_addr).await.unwrap();
    let mut response = vec![0; 2048];
    let (len, _) = socket.recv_from(&mut response).await.unwrap();
    let response = parse_socks5_udp_datagram(&response[..len]).unwrap();
    drop(socket);
    drop(control);
    response.payload
}

async fn run_socks_udp_resolved_ip_routed_freedom_echo_scenario(strategy: RoutingDomainStrategy) {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let resolver = StaticDnsResolver {
        domain: "udp-ip-route.example.test",
        addr: echo_addr,
    };
    let mut config = runtime_config_with_ip_if_non_match_routed_freedom_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        allocate_unused_loopback_port(),
    );
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_dns_resolver(config, Arc::new(resolver)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();
    let target = Target::new(
        RoutingTargetAddr::Domain("udp-ip-route.example.test".to_owned()),
        echo_addr.port(),
        RoutingNetwork::Udp,
    );

    let payload =
        socks_udp_roundtrip_target(socks_addr, target, b"hello udp ip if non match").await;

    assert_eq!(&payload[..], b"hello udp ip if non match");
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_udp_route_only_quic_sniffing_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let config =
        runtime_socks_config_with_route_only_quic_sniffing(allocate_unused_loopback_port());

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let payload = quic_initial_packet_with_sni("quic.example");
    let echoed = socks_udp_roundtrip(socks_addr, echo_addr, &payload).await;

    assert_eq!(echoed, Bytes::from(payload));
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_udp_split_client_hello_quic_sniffing_scenario() {
    let datagrams = chrome_parrot_client_initials();
    let (echo_addr, echo_handle) = spawn_recording_udp_echo_server(datagrams.len()).await;
    let mut config =
        runtime_socks_config_with_route_only_quic_sniffing(allocate_unused_loopback_port());
    config.routing.rules[0].domain_matchers = Some(
        compile_domain_matchers(&[DomainMatcher::Full("chrome-parrot.example".to_owned())])
            .unwrap(),
    );
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    let relay_addr = socks5_udp_associate(&mut control).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RoutingNetwork::Udp,
    );
    for datagram in &datagrams {
        let request = encode_socks5_udp_datagram(&target, datagram).unwrap();
        socket.send_to(&request, relay_addr).await.unwrap();
    }
    let mut echoed = Vec::new();
    let mut response = vec![0; 2048];
    while echoed.len() < datagrams.len() {
        let (len, _) = socket.recv_from(&mut response).await.unwrap();
        echoed.push(
            parse_socks5_udp_datagram(&response[..len])
                .unwrap()
                .payload
                .to_vec(),
        );
    }
    assert_eq!(echoed, datagrams);
    let received = timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, datagrams);
    drop(socket);
    drop(control);
    core.stop().await.unwrap();
}

async fn run_socks_udp_vless_echo_scenario() {
    let expected = b"hello socks vless udp";
    let (vless_addr, vless_handle) = spawn_fake_vless_udp_server_for_payload(expected).await;
    let echo_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let mut core = Core::new(runtime_socks_config_with_vless_server(vless_addr)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let payload = socks_udp_roundtrip(socks_addr, echo_addr, expected).await;

    assert_eq!(&payload[..], expected);
    wait_for_empty_connection_snapshot(&core).await;
    let accounting = core.outbound_accounting_snapshot();
    let proxy = accounting
        .outbounds
        .iter()
        .find(|outbound| outbound.outbound_tag.as_deref() == Some("proxy"))
        .unwrap();
    assert_eq!(proxy.opened_connections, 1);
    assert_eq!(proxy.completed_connections, 1);
    assert_eq!(proxy.host_closed_connections, 0);
    assert_eq!(proxy.uplink_bytes, expected.len() as u64);
    assert_eq!(proxy.downlink_bytes, expected.len() as u64);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_udp_vless_xudp_echo_scenario() {
    let (vless_addr, vless_handle) =
        spawn_fake_vless_xudp_server_for_payload(b"hello socks vless xudp").await;
    let echo_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let mut core = Core::new(runtime_socks_config_with_vless_server(vless_addr)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let payload = socks_udp_roundtrip(socks_addr, echo_addr, b"hello socks vless xudp").await;

    assert_eq!(&payload[..], b"hello socks vless xudp");
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_udp_vision_xudp_echo_scenario() {
    let (client_config, server_config) = tls_test_configs();
    let echo_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let (vless_addr, vless_handle) =
        spawn_fake_tls_vision_xudp_server(server_config, echo_addr).await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config = runtime_socks_config_with_tls_vision_vless_domain_server(
        "vless.test",
        vless_addr.port(),
        "vless.test",
    );
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));
    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(resolver), Arc::new(dialer)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let payload = socks_udp_roundtrip(socks_addr, echo_addr, b"hello vision xudp").await;

    assert_eq!(&payload[..], b"hello vision xudp");
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_tcp_handshake_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(echo_addr);

    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    assert!(client.may_send());
    core.stop().await.unwrap();
    echo_handle.abort();
}

async fn wait_for_empty_connection_snapshot(core: &Core) {
    let deadline = TokioInstant::now() + Duration::from_secs(1);
    while !core.connection_snapshot().connections.is_empty() {
        assert!(
            TokioInstant::now() < deadline,
            "managed connection stayed registered"
        );
        tokio::task::yield_now().await;
    }
}

/// Waits until the `direct` outbound reports the given live bytes for its
/// active connections. Relays count a chunk after forwarding it, so the peer
/// can observe the data just before the counter moves.
async fn wait_for_live_direct_bytes(
    core: &Core,
    active_uplink_bytes: u64,
    active_downlink_bytes: u64,
) -> (u64, OutboundAccounting) {
    let deadline = TokioInstant::now() + Duration::from_secs(1);
    loop {
        let snapshot = core.outbound_accounting_snapshot();
        let direct = snapshot
            .outbounds
            .into_iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("direct"))
            .unwrap();
        if (direct.active_uplink_bytes, direct.active_downlink_bytes)
            == (active_uplink_bytes, active_downlink_bytes)
        {
            return (snapshot.revision, direct);
        }
        assert!(
            TokioInstant::now() < deadline,
            "live direct bytes stayed at {direct:?}"
        );
        tokio::task::yield_now().await;
    }
}

async fn run_tun_tcp_freedom_echo_scenario() {
    let _ = run_tun_tcp_freedom_echo_scenario_with_options(TunRuntimeOptions::default()).await;
}

async fn run_tun_tcp_concurrent_same_target_echo_scenario() {
    let flow_count = 8usize;
    let (echo_addr, echo_handle) = spawn_multi_echo_server(flow_count).await;
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpMultiClient::new(flow_count);
    client.connect_all(echo_addr);
    pump_multi_tun_until(&mut client, core.tun(), TunTcpMultiClient::all_may_send).await;

    let expected = (0..flow_count)
        .map(|index| format!("hello concurrent tun {index}").into_bytes())
        .collect::<Vec<_>>();
    for (index, payload) in expected.iter().enumerate() {
        client.send_payload(index, payload);
    }

    let mut received = vec![Vec::new(); flow_count];
    pump_multi_tun_until(&mut client, core.tun(), |client| {
        for (index, received) in received.iter_mut().enumerate() {
            received.extend_from_slice(&client.recv_available(index));
        }
        received
            .iter()
            .zip(expected.iter())
            .all(|(actual, expected)| actual.len() >= expected.len())
    })
    .await;

    assert_eq!(received, expected);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_tcp_freedom_echo_scenario_with_options(
    tun_runtime_options: TunRuntimeOptions,
) -> TunStats {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::with_tun_runtime_options(
        runtime_tun_config_with_freedom_outbound(),
        tun_runtime_options,
    )
    .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(echo_addr);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(b"hello tun");
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= "hello tun".len()
    })
    .await;

    assert_eq!(received, b"hello tun");
    let stats = core.tun().stats().await;
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    stats
}

async fn run_tun_tcp_freedom_echo_scenario_with_runtime_logger() -> TunStats {
    let _log_dir = create_runtime_log_temp_dir("xray-rust-runtime-data-path");
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.set_runtime_logger(
        RuntimeLogger::new(RuntimeLogConfig::directory(&_log_dir.path)).unwrap(),
    );
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(echo_addr);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(b"hello tun logger");
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= "hello tun logger".len()
    })
    .await;

    assert_eq!(received, b"hello tun logger");
    let stats = core.tun().stats().await;
    core.stop().await.unwrap();
    drop(core);
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    stats
}

async fn run_tun_failed_open_log_scenario() {
    let log_dir = create_runtime_log_temp_dir("xray-rust-failed-open");
    let port = allocate_unused_loopback_port();
    let mut config = runtime_tun_config_with_freedom_outbound();
    let raw = serde_json::json!({"outbounds": [{
        "protocol": "trojan",
        "tag": "secret-tag",
        "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": "pw"}]}
    }]});
    config.outbounds = xray_config::parse_xray_json(&raw.to_string())
        .unwrap()
        .config
        .outbounds;
    config.default_outbound_tag = Some("secret-tag".to_owned());
    let mut core = Core::new(config).unwrap();
    core.set_runtime_logger(
        RuntimeLogger::new(RuntimeLogConfig::directory(&log_dir.path)).unwrap(),
    );
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::from(([203, 0, 113, 8], 443)));
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            40_001,
            Ipv4Addr::new(203, 0, 113, 9),
            8443,
            b"probe",
        )))
        .await
        .unwrap();
    loop {
        pump_tun_once(&mut client, core.tun()).await;
        let stats = core.tun().stats().await;
        if stats.tcp_open_errors == 1 && stats.udp_open_errors == 1 {
            break;
        }
    }
    core.stop().await.unwrap();
    drop(core);

    let error_log = std::fs::read_to_string(log_dir.path.join("xray-error.log")).unwrap();
    let access_log = std::fs::read_to_string(log_dir.path.join("xray-access.log")).unwrap();
    for line in [
        "Debug tcpOpenError target=<redacted-ip>:443 outbound=<configured> error=refused\n",
        "Debug udpOpenError target=<redacted-ip>:8443 outbound=trojan error=refused\n",
    ] {
        assert!(error_log.contains(line), "{error_log}");
    }
    for line in [
        "from tun rejected <redacted-ip>:443 reason=refused\n",
        "from tun rejected <redacted-ip>:8443 reason=refused\n",
    ] {
        assert!(access_log.contains(line), "{access_log}");
    }
    for secret in ["127.0.0.1", "203.0.113", "secret-tag", &port.to_string()] {
        assert!(!error_log.contains(secret), "{secret}: {error_log}");
        assert!(!access_log.contains(secret), "{secret}: {access_log}");
    }
}

async fn run_tun_tcp_vless_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (vless_addr, vless_handle) = spawn_fake_vless_server().await;
    let mut core = Core::new(runtime_tun_config_with_vless_server(vless_addr)).unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(echo_addr);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(b"hello tun vless");
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= "hello tun vless".len()
    })
    .await;

    assert_eq!(received, b"hello tun vless");
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_tcp_upload_backpressure_scenario() {
    let (client_config, _) = tls_test_configs();
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_reality_engine(Arc::new(StalledWriteRealityEngine));
    let mut core = Core::with_runtime_dependencies(
        runtime_tun_config_with_reality_vision_vless_server(443),
        Arc::new(EmptyDnsResolver),
        Arc::new(dialer),
    )
    .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    let payload = vec![0x5a; 1024 * 1024];
    let mut sent = 0;
    let deadline = TokioInstant::now() + Duration::from_millis(750);

    while sent < payload.len() {
        client.poll();
        if client.may_send() {
            let remaining = payload.len() - sent;
            let chunk_len = remaining.min(8192);
            client.send_payload(&payload[sent..sent + chunk_len]);
            sent += chunk_len;
        }
        pump_tun_once(&mut client, core.tun()).await;

        assert!(
            client.is_open(),
            "TUN TCP flow should stay open and apply backpressure when remote writes stall"
        );
        assert!(
            TokioInstant::now() < deadline,
            "timed out filling stalled upload path"
        );
    }

    core.stop().await.unwrap();
}

const TUN_REALITY_BLACKHOLE_FLOW_COUNT: usize = 32;

async fn start_tun_reality_blackhole(
    handshake_seconds: Option<u32>,
) -> (Core, TunTcpMultiClient, Arc<PendingRealityOpenState>) {
    let state = Arc::new(PendingRealityOpenState::default());
    let (client_config, _) = tls_test_configs();
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_reality_engine(Arc::new(PendingRealityEngine {
                state: Arc::clone(&state),
            }));
    let mut config = runtime_tun_config_with_reality_vision_vless_server(443);
    if let Some(handshake) = handshake_seconds {
        config.policy = PolicyConfig {
            levels: BTreeMap::from([(
                0,
                PolicyLevelConfig {
                    handshake: Some(handshake),
                    ..Default::default()
                },
            )]),
            system: Default::default(),
        };
    }
    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(EmptyDnsResolver), Arc::new(dialer))
            .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpMultiClient::new(TUN_REALITY_BLACKHOLE_FLOW_COUNT);
    client.connect_all(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
        443,
    ));
    pump_multi_tun_until(&mut client, core.tun(), |client| {
        client.all_may_send() && state.started() == TUN_REALITY_BLACKHOLE_FLOW_COUNT
    })
    .await;

    assert_eq!(state.active(), TUN_REALITY_BLACKHOLE_FLOW_COUNT);
    let stats = core.tun().stats().await;
    assert_eq!(
        stats.active_tcp_flows as usize,
        TUN_REALITY_BLACKHOLE_FLOW_COUNT
    );

    (core, client, state)
}

async fn run_tun_reality_blackhole_handshake_timeout_scenario() {
    let (mut core, _client, state) = start_tun_reality_blackhole(Some(1)).await;

    sleep(Duration::from_millis(1_100)).await;
    let active_after_timeout = state.active();
    let stats = core.tun().stats().await;
    core.stop().await.unwrap();

    assert_eq!(
        active_after_timeout, 0,
        "TUN Reality opens ignored policy.levels[0].handshake"
    );
    assert!(
        stats.tcp_open_errors >= TUN_REALITY_BLACKHOLE_FLOW_COUNT as u64,
        "timed-out TUN opens were not recorded as errors: {stats:?}"
    );
}

async fn run_tun_reality_blackhole_stop_scenario() {
    let (mut core, _client, state) = start_tun_reality_blackhole(None).await;

    core.stop().await.unwrap();
    sleep(Duration::from_millis(100)).await;

    assert_eq!(
        state.active(),
        0,
        "Core::stop left detached TUN Reality open tasks alive"
    );
}

async fn run_tun_reality_pending_open_budget_scenario() {
    const FLOW_COUNT: usize = 64;
    const LOW_MEMORY_PENDING_OPEN_LIMIT: usize = 32;

    let state = Arc::new(PendingRealityOpenState::default());
    let (client_config, _) = tls_test_configs();
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_reality_engine(Arc::new(PendingRealityEngine {
                state: Arc::clone(&state),
            }));
    let mut core = Core::with_runtime_dependencies_and_tun_options(
        runtime_tun_config_with_reality_vision_vless_server(443),
        Arc::new(EmptyDnsResolver),
        Arc::new(dialer),
        TunRuntimeOptions::with_profile(TunRuntimeProfile::LowMemory),
    )
    .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpMultiClient::new(FLOW_COUNT);
    client.connect_targets(|index| {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
            10_000 + u16::try_from(index).unwrap(),
        )
    });
    pump_multi_tun_until(&mut client, core.tun(), |_| {
        state.started() == LOW_MEMORY_PENDING_OPEN_LIMIT
    })
    .await;
    sleep(Duration::from_millis(100)).await;

    let stats = core.tun().stats().await;
    assert_eq!(state.started(), LOW_MEMORY_PENDING_OPEN_LIMIT);
    assert_eq!(state.active(), LOW_MEMORY_PENDING_OPEN_LIMIT);
    assert_eq!(
        stats.active_tcp_flows as usize,
        LOW_MEMORY_PENDING_OPEN_LIMIT
    );
    assert!(stats.tcp_open_errors >= (FLOW_COUNT - LOW_MEMORY_PENDING_OPEN_LIMIT) as u64);

    core.stop().await.unwrap();
    sleep(Duration::from_millis(50)).await;
    assert_eq!(state.active(), 0);
}

async fn run_tun_reality_pre_open_upload_backpressure_scenario() {
    let (mut core, mut client, state) = start_tun_reality_blackhole(None).await;
    let payload = vec![0x5a; 8 * 1024];
    for index in 0..TUN_REALITY_BLACKHOLE_FLOW_COUNT {
        client.send_payload(index, &payload);
    }
    for _ in 0..25 {
        pump_multi_tun_once(&mut client, core.tun()).await;
    }

    let stats = core.tun().stats().await;
    assert_eq!(state.active(), TUN_REALITY_BLACKHOLE_FLOW_COUNT);
    assert_eq!(stats.tcp_stack_to_remote_bytes, 0);
    assert_eq!(stats.tcp_pending_upload_bytes, 0);

    core.stop().await.unwrap();
}

async fn run_tun_reality_open_error_burst_scenario() {
    const FLOW_COUNT: usize = 128;

    let attempts = Arc::new(AtomicUsize::new(0));
    let (client_config, _) = tls_test_configs();
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_reality_engine(Arc::new(FailingRealityEngine {
                attempts: Arc::clone(&attempts),
            }));
    let config = runtime_tun_config_with_reality_vision_vless_server(443);
    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(EmptyDnsResolver), Arc::new(dialer))
            .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpMultiClient::new(FLOW_COUNT);
    client.connect_all(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
        443,
    ));
    pump_multi_tun_until(&mut client, core.tun(), |_| {
        attempts.load(Ordering::SeqCst) == FLOW_COUNT
    })
    .await;

    let deadline = TokioInstant::now() + Duration::from_secs(1);
    let stats = loop {
        let stats = core.tun().stats().await;
        if stats.tcp_open_errors >= FLOW_COUNT as u64 {
            break stats;
        }
        assert!(
            TokioInstant::now() < deadline,
            "timed out waiting for injected Reality failures: {stats:?}"
        );
        sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(stats.tcp_open_events, 0);

    let request = ipv4_icmp_echo_request(
        Ipv4Addr::new(10, 10, 0, 2),
        Ipv4Addr::new(10, 10, 0, 1),
        0x1301,
        8,
        b"alive after Reality failures",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();
    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_echo_reply).await;
    assert_ipv4_icmp_echo_reply(
        &reply,
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        0x1301,
        8,
        b"alive after Reality failures",
    );

    core.stop().await.unwrap();
}

async fn run_tun_reality_bridge_panic_scenario() {
    let log_dir = create_runtime_log_temp_dir("xray-rust-tun-bridge-panic");
    let (client_config, _) = tls_test_configs();
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_reality_engine(Arc::new(PanickingRealityEngine));
    let mut core = Core::with_runtime_dependencies(
        runtime_tun_config_with_reality_vision_vless_server(443),
        Arc::new(EmptyDnsResolver),
        Arc::new(dialer),
    )
    .unwrap();
    core.set_runtime_logger(
        RuntimeLogger::new(RuntimeLogConfig::directory(&log_dir.path)).unwrap(),
    );
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
        443,
    ));

    let deadline = TokioInstant::now() + Duration::from_secs(3);
    loop {
        pump_tun_once(&mut client, core.tun()).await;
        let stats = core.tun().stats().await;
        if stats.active_tcp_flows == 0 {
            break;
        }
        assert!(
            TokioInstant::now() < deadline,
            "timed out waiting for TUN bridge panic isolation: {stats:?}"
        );
    }

    let request = ipv4_icmp_echo_request(
        Ipv4Addr::new(10, 10, 0, 2),
        Ipv4Addr::new(10, 10, 0, 1),
        0x1302,
        9,
        b"alive after bridge panic",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();
    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_echo_reply).await;
    assert_ipv4_icmp_echo_reply(
        &reply,
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        0x1302,
        9,
        b"alive after bridge panic",
    );

    core.stop().await.unwrap();
    drop(core);
    let log = std::fs::read_to_string(log_dir.path.join("xray-error.log")).unwrap();
    assert!(log.contains("Debug tunBridgeTask failed error=panic"));
    assert!(!log.contains("injected Reality engine panic"));
}

async fn run_tun_tcp_routed_freedom_echo_scenario() {
    let unused_proxy_port = allocate_unused_loopback_port();
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::new(runtime_tun_config_with_routed_freedom_outbound(
        unused_proxy_port,
    ))
    .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(echo_addr);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(b"hello tun routed");
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= "hello tun routed".len()
    })
    .await;

    assert_eq!(received, b"hello tun routed");
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_icmp_echo_scenario() {
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let request = ipv4_icmp_echo_request(
        Ipv4Addr::new(10, 10, 0, 2),
        Ipv4Addr::new(10, 10, 0, 1),
        0x1201,
        7,
        b"mobile ping",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_echo_reply).await;
    assert_ipv4_icmp_echo_reply(
        &reply,
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        0x1201,
        7,
        b"mobile ping",
    );
    core.stop().await.unwrap();
}

async fn run_tun_icmpv6_echo_scenario() {
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let source = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let destination = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let request = ipv6_icmp_echo_request(source, destination, 0x2201, 9, b"mobile ping v6");
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), is_ipv6_icmp_echo_reply).await;
    assert_ipv6_icmp_echo_reply(&reply, destination, source, 0x2201, 9, b"mobile ping v6");
    core.stop().await.unwrap();
}

async fn run_tun_malformed_packet_storm_scenario() {
    const PACKET_COUNT: usize = 4096;

    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    for index in 0..PACKET_COUNT {
        let packet = malformed_tun_packet(index);
        loop {
            match core.tun().push_inbound(packet.clone()).await {
                Ok(()) => break,
                Err(TunError::QueueFull) => sleep(Duration::from_millis(1)).await,
                Err(error) => panic!("failed to enqueue malformed TUN packet: {error}"),
            }
        }
    }

    let request = ipv4_icmp_echo_request(
        Ipv4Addr::new(10, 10, 0, 2),
        Ipv4Addr::new(10, 10, 0, 1),
        0x1401,
        9,
        b"alive after malformed packets",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();
    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_echo_reply).await;
    assert_ipv4_icmp_echo_reply(
        &reply,
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        0x1401,
        9,
        b"alive after malformed packets",
    );

    let stats = core.tun().stats().await;
    assert!(stats.inbound_packets >= (PACKET_COUNT + 1) as u64);
    core.stop().await.unwrap();
}

async fn run_tun_udp_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP TUN test expects IPv4 echo server");
    };
    let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let request = ipv4_udp_packet(
        client_addr,
        49152,
        *echo_addr_v4.ip(),
        echo_addr_v4.port(),
        b"hello tun udp",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello tun udp")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        *echo_addr_v4.ip(),
        echo_addr_v4.port(),
        client_addr,
        49152,
        b"hello tun udp",
    );
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_udp_route_only_quic_sniffing_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP TUN QUIC sniffing test expects IPv4 echo server");
    };
    let config = runtime_tun_config_with_route_only_quic_sniffing(allocate_unused_loopback_port());
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let payload = quic_initial_packet_with_sni("quic.example");
    let request = ipv4_udp_packet(
        client_addr,
        49153,
        *echo_addr_v4.ip(),
        echo_addr_v4.port(),
        &payload,
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|reply_payload| reply_payload == payload.as_slice())
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        *echo_addr_v4.ip(),
        echo_addr_v4.port(),
        client_addr,
        49153,
        &payload,
    );
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

/// Chrome-shaped QUIC from Xray-core's ChromeParrot stack: one ClientHello for
/// `chrome-parrot.example` in two 1250-byte datagrams.
fn chrome_parrot_client_initials() -> [Vec<u8>; 2] {
    let mut datagrams =
        include_str!("../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex")
            .lines()
            .map(|line| {
                (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect::<Vec<u8>>()
            });
    [datagrams.next().unwrap(), datagrams.next().unwrap()]
}

/// Records and echoes the first `count` datagrams it receives, in order.
async fn spawn_recording_udp_echo_server(count: usize) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut received = Vec::with_capacity(count);
        let mut buffer = [0; 2048];
        while received.len() < count {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..len], peer).await.unwrap();
            received.push(buffer[..len].to_vec());
        }
        received
    });
    (addr, handle)
}

async fn run_tun_udp_split_client_hello_quic_sniffing_scenario() {
    let datagrams = chrome_parrot_client_initials();
    let (echo_addr, echo_handle) = spawn_recording_udp_echo_server(datagrams.len()).await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP TUN QUIC sniffing test expects IPv4 echo server");
    };
    // Only the sniffed name routes to the echo server; the default outbound is
    // a dead proxy.
    let mut config =
        runtime_tun_config_with_route_only_quic_sniffing(allocate_unused_loopback_port());
    config.routing.rules[0].domain_matchers = Some(
        compile_domain_matchers(&[DomainMatcher::Full("chrome-parrot.example".to_owned())])
            .unwrap(),
    );
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    for datagram in &datagrams {
        let request = ipv4_udp_packet(
            client_addr,
            49155,
            *echo_addr_v4.ip(),
            echo_addr_v4.port(),
            datagram,
        );
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
    }

    let mut echoed = Vec::new();
    poll_tun_outbound_until(core.tun(), |packet| {
        if let Some(payload) = ipv4_udp_payload(packet) {
            echoed.push(payload.to_vec());
        }
        echoed.len() == datagrams.len()
    })
    .await;
    assert_eq!(echoed, datagrams);
    let received = timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, datagrams);
    core.stop().await.unwrap();
}

async fn run_tun_tcp_in_pool_unmapped_route_only_http_sniffing_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::new(runtime_tun_config_with_fake_ip_route_only_http_sniffing(
        allocate_unused_loopback_port(),
    ))
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::from((
        Ipv4Addr::new(198, 18, 20, 20),
        echo_addr.port(),
    )));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    let request = b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n";
    client.send_payload(request);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= request.len()
    })
    .await;
    assert_eq!(received, request);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_tcp_ip_address_http_sniffing_scenario(route_only: bool) {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut core = Core::new(runtime_tun_config_with_http_sniffing(
        allocate_unused_loopback_port(),
        route_only,
    ))
    .unwrap();
    core.start().await.unwrap();

    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, echo_addr.port())));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    let request = b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n";
    client.send_payload(request);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= request.len()
    })
    .await;
    assert_eq!(received, request);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_in_pool_unmapped_quic_sniffing_to_dns_outbound_scenario() {
    let mut core =
        Core::new(runtime_tun_config_with_fake_ip_quic_sniffing_routed_to_dns_outbound())
            .unwrap()
            .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let in_pool_unmapped = Ipv4Addr::new(198, 18, 20, 20);
    let payload = quic_initial_packet_with_sni("dns-route.example");
    let request = ipv4_udp_packet(client_addr, 49_154, in_pool_unmapped, 443, &payload);
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.len() >= 12 && u16::from_be_bytes([payload[2], payload[3]]) & 0x000f == 1
        })
    })
    .await;
    let response = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(&reply, in_pool_unmapped, 443, client_addr, 49_154, response);
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 1);

    core.stop().await.unwrap();
}

async fn run_tun_fake_dns_udp_domain_routing_scenario() {
    let unused_proxy_port = allocate_unused_loopback_port();
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP TUN fake DNS test expects IPv4 echo server");
    };
    let config = runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(unused_proxy_port);
    let mut core = Core::with_dns_resolver(
        config,
        Arc::new(StaticDnsResolver {
            domain: "www.example.com",
            addr: echo_addr,
        }),
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let dns_query = build_dns_a_query(0x1203, "www.example.com");
    let dns_request = ipv4_udp_packet(
        client_addr,
        53_000,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        &dns_query,
    );
    core.tun()
        .push_inbound(Bytes::from(dns_request))
        .await
        .unwrap();

    let dns_reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .and_then(dns_response_answer_ipv4)
            .is_some()
    })
    .await;
    let fake_ip = ipv4_udp_payload(&dns_reply)
        .and_then(dns_response_answer_ipv4)
        .unwrap();
    assert_in_fake_ip_pool(fake_ip);

    let request = ipv4_udp_packet(
        client_addr,
        49_152,
        fake_ip,
        echo_addr_v4.port(),
        b"hello fake dns",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello fake dns")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        echo_addr_v4.port(),
        client_addr,
        49_152,
        b"hello fake dns",
    );
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_static_only_udp_freedom_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP fake DNS routed resolver test expects IPv4 echo server");
    };
    let (dns_server, dns_handle) = spawn_udp_tcp_dns_a_responder(*echo_addr_v4.ip()).await;
    let mut config = runtime_tun_config_with_mobile_fake_dns_freedom(dns_server);
    let unavailable_proxy = allocate_unused_loopback_port();
    config.outbounds.insert(
        0,
        vless_outbound(
            StreamSecurity::None,
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            unavailable_proxy,
        ),
    );
    config.default_outbound_tag = Some("proxy".to_owned());
    config.routing.rules = vec![
        RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: vec!["dns-route".to_owned()],
            networks: None,
            port_ranges: None,
            domain_matchers: None,
            ip_matchers: None,
            target: RoutingRuleTarget::Outbound("direct".to_owned()),
            local_os: Vec::new(),
        },
        RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: Vec::new(),
            networks: None,
            port_ranges: None,
            domain_matchers: Some(
                compile_domain_matchers(&[DomainMatcher::Full("mobile-udp.example".to_owned())])
                    .unwrap(),
            ),
            ip_matchers: None,
            target: RoutingRuleTarget::Outbound("direct".to_owned()),
            local_os: Vec::new(),
        },
    ];
    config.dns.tag = "dns-global".to_owned();
    config.dns.servers = vec![
        DnsServerConfig::Domain {
            domain: "unbootstrapped.mobile.test".to_owned(),
            port: 53,
        },
        tagged_dns_server(
            DnsServerEndpoint::Domain {
                domain: "MOBILE.RESOLVER.TEST.".to_owned(),
                port: dns_server.port(),
            },
            "dns-route",
        ),
    ];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("mobile.resolver.test".to_owned()),
        DnsHostTarget::Ip(dns_server.ip()),
    )]);
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let fake_ip = request_tun_fake_ip(&core, 53_020, "mobile-udp.example").await;
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            49_160,
            fake_ip,
            echo_addr_v4.port(),
            b"mobile routed dns udp",
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(b"mobile routed dns udp".as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        echo_addr_v4.port(),
        client_addr,
        49_160,
        b"mobile routed dns udp",
    );

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_static_only_ipv6_udp_freedom_scenario() {
    let (echo_addr, echo_handle) = spawn_ipv6_udp_echo_server().await;
    let SocketAddr::V6(echo_addr_v6) = echo_addr else {
        panic!("UDP fake DNS routed resolver test expects IPv6 echo server");
    };
    let (dns_server, dns_handle) = spawn_udp_dns_aaaa_responder(*echo_addr_v6.ip()).await;
    let config = runtime_tun_config_with_mobile_fake_dns_freedom(dns_server);
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let fake_ip = request_tun_fake_ip(&core, 53_024, "mobile-udp-v6.example").await;
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            49_164,
            fake_ip,
            echo_addr_v6.port(),
            b"mobile routed dns udp v6",
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(b"mobile routed dns udp v6".as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        echo_addr_v6.port(),
        client_addr,
        49_164,
        b"mobile routed dns udp v6",
    );

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_static_only_tcp_freedom_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("TCP fake DNS routed resolver test expects IPv4 echo server");
    };
    let (dns_server, dns_handle) = spawn_udp_dns_a_responder(*echo_addr_v4.ip()).await;
    let config = runtime_tun_config_with_mobile_fake_dns_freedom(dns_server);
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let fake_ip = request_tun_fake_ip(&core, 53_021, "mobile-tcp.example").await;
    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::new(IpAddr::V4(fake_ip), echo_addr_v4.port()));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    client.send_payload(b"mobile routed dns tcp");
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= b"mobile routed dns tcp".len()
    })
    .await;
    assert_eq!(received, b"mobile routed dns tcp");

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_domain_upstream_vless_scenario() {
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("domain DNS upstream test expects IPv4 echo server");
    };
    let dns_target = Target::new(
        RoutingTargetAddr::Domain("resolver.remote.test".to_owned()),
        53,
        RoutingNetwork::Udp,
    );
    let (vless_addr, vless_handle) =
        spawn_fake_vless_dynamic_dns_a_server(dns_target, *echo_addr_v4.ip()).await;
    let mut config =
        runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(vless_addr.port());
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "resolver.remote.test".to_owned(),
        port: 53,
    }];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let fake_ip = request_tun_fake_ip(&core, 53_022, "www.example.com").await;
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            49_161,
            fake_ip,
            echo_addr_v4.port(),
            b"domain dns through vless",
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(b"domain dns through vless".as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        echo_addr_v4.port(),
        client_addr,
        49_161,
        b"domain dns through vless",
    );

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_static_only_vless_remote_resolution_scenario() {
    let domain = "remote-resolution.example";
    let destination_port = 8_443;
    let payload = b"fake-only vless remote resolution";
    let expected_target = Target::new(
        RoutingTargetAddr::Domain(domain.to_owned()),
        destination_port,
        RoutingNetwork::Udp,
    );
    let (vless_addr, vless_handle) =
        spawn_fake_vless_xudp_target_server(expected_target, payload).await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let fake_ip = request_tun_fake_ip(&core, 53_023, domain).await;
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            49_162,
            fake_ip,
            destination_port,
            payload,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(payload.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        destination_port,
        client_addr,
        49_162,
        payload,
    );

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn request_tun_fake_ip(core: &Core, client_port: u16, domain: &str) -> Ipv4Addr {
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let query = build_dns_a_query(client_port, domain);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .and_then(dns_response_answer_ipv4)
            .is_some()
    })
    .await;
    ipv4_udp_payload(&reply)
        .and_then(dns_response_answer_ipv4)
        .unwrap()
}

async fn run_tun_fake_dns_https_nodata_scenario() {
    let unused_proxy_port = allocate_unused_loopback_port();
    let config = runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(unused_proxy_port);
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let dns_anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_002;
    let dns_query = build_dns_query(0x1205, "www.example.com", 65, 1);
    let dns_request = ipv4_udp_packet(client_addr, client_port, dns_anchor, 53, &dns_query);
    core.tun()
        .push_inbound(Bytes::from(dns_request))
        .await
        .unwrap();

    let mut expected_response = dns_query;
    expected_response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    let dns_reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected_response.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &dns_reply,
        dns_anchor,
        53,
        client_addr,
        client_port,
        &expected_response,
    );

    core.stop().await.unwrap();
}

async fn run_tun_fake_dns_full_pool_fail_closed_scenario() {
    let unused_proxy_port = allocate_unused_loopback_port();
    let mut config =
        runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(unused_proxy_port);
    let fake_ip = config.dns.fake_ip.as_mut().unwrap();
    fake_ip.ipv4_pool = IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)), 32).unwrap();
    fake_ip.pool_size = 1;
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let dns_anchor = Ipv4Addr::new(198, 18, 0, 1);
    let first_query = build_dns_a_query(0x1206, "first.example.com");
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            53_003,
            dns_anchor,
            53,
            &first_query,
        )))
        .await
        .unwrap();
    let first_reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .and_then(dns_response_answer_ipv4)
            .is_some()
    })
    .await;
    let first_fake_ip = ipv4_udp_payload(&first_reply)
        .and_then(dns_response_answer_ipv4)
        .unwrap();

    let second_client_port = 53_004;
    let second_query = build_dns_a_query(0x1207, "second.example.com");
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            second_client_port,
            dns_anchor,
            53,
            &second_query,
        )))
        .await
        .unwrap();
    let dns_reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.get(0..2) == Some(&0x1207_u16.to_be_bytes())
                && payload.len() >= 12
                && u16::from_be_bytes([payload[2], payload[3]]) & 0x000f == 2
                && dns_response_answer_ipv4(payload).is_none()
        })
    })
    .await;
    let response = ipv4_udp_payload(&dns_reply).unwrap();
    assert_ipv4_udp_packet(
        &dns_reply,
        dns_anchor,
        53,
        client_addr,
        second_client_port,
        response,
    );
    assert_eq!(first_fake_ip, Ipv4Addr::new(198, 19, 0, 1));

    core.stop().await.unwrap();
}

async fn run_tun_dns_outbound_udp_return_scenario() {
    let upstream = spawn_observed_udp_dns_a_server(Ipv4Addr::new(192, 0, 2, 40)).await;
    let upstream_probe = upstream.probe();
    let settings = DnsOutboundSettings {
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Return,
            r_code: 3,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let mut config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Udp]);
    config.dns.servers = vec![DnsServerConfig::Ip(upstream.addr())];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let query = build_dns_a_query(0x2230, "return-rule.example");
    let expected = dns_response_for_query_with_flags(&query, 0x8583);
    send_tun_dns_udp_query(&core, 53_030, &query, &expected).await;

    sleep(Duration::from_millis(50)).await;
    assert!(upstream_probe.snapshot().is_empty());
    core.stop().await.unwrap();
    upstream.stop().await;
}

async fn run_tun_dns_outbound_nonstandard_port_scenario() {
    let settings = DnsOutboundSettings {
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Return,
            r_code: 5,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let mut config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Udp]);
    config.routing.rules[0].port_ranges = Some(vec![RoutingPortRange::single(5_353)]);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let target_addr = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_034;
    let query = build_dns_a_query(0x2234, "nonstandard-port.example");
    let expected = dns_response_for_query_with_flags(&query, 0x8585);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            target_addr,
            5_353,
            &query,
        )))
        .await
        .unwrap();
    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        target_addr,
        5_353,
        client_addr,
        client_port,
        &expected,
    );
    core.stop().await.unwrap();
}

async fn run_tun_dns_outbound_udp_direct_tcp_rewrite_scenario() {
    let query = build_dns_a_query(0x2231, "direct-rewrite.example");
    let expected = dns_success_response_for_query(&query);
    let expected_stream = dns_tcp_stream_for_messages(std::slice::from_ref(&query));
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(expected_stream).await;
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(upstream.ip())),
        rewrite_port: upstream.port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Udp]);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    send_tun_dns_udp_query(&core, 53_031, &query, &expected).await;

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_outbound_udp_direct_update_scenario() {
    let mut query = build_dns_query(0x2235, "update-wire.example", 6, 1);
    query[2..4].copy_from_slice(&(5_u16 << 11).to_be_bytes());
    let expected = dns_response_for_query_with_flags(&query, 0xa800);
    let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![ScriptedDnsTcpAction::Reply {
            query_index: 0,
            flags: 0xa800,
        }],
    }])
    .await;
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(server.addr().ip())),
        rewrite_port: server.addr().port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Udp]);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    send_tun_dns_udp_query(&core, 53_035, &query, &expected).await;

    core.stop().await.unwrap();
    server.finish().await;
}

async fn run_tun_dns_outbound_tcp_drop_then_return_scenario() {
    let settings = DnsOutboundSettings {
        rules: vec![
            DnsOutboundRule {
                action: DnsOutboundRuleAction::Drop,
                r_code: 0,
                qtype_ranges: vec![DnsQTypeRange::single(1)],
                domain_matchers: None,
            },
            DnsOutboundRule {
                action: DnsOutboundRuleAction::Return,
                r_code: 3,
                qtype_ranges: vec![DnsQTypeRange::single(65)],
                domain_matchers: None,
            },
        ],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Tcp]);
    let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

    let dropped = build_dns_a_query(0x2330, "drop-frame.example");
    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&dropped)));
    let mut unexpected = Vec::new();
    let observation_deadline = TokioInstant::now() + Duration::from_millis(50);
    while TokioInstant::now() < observation_deadline {
        pump_tun_once(&mut client, core.tun()).await;
        unexpected.extend_from_slice(&client.recv_available());
    }
    assert!(unexpected.is_empty());
    assert!(client.is_open());

    let returned = build_dns_https_query(0x2331, "return-frame.example");
    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(
        &returned,
    )));
    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(
        responses,
        vec![dns_response_for_query_with_flags(&returned, 0x8583)]
    );
    assert!(client.is_open());

    core.stop().await.unwrap();
}

async fn run_tun_dns_outbound_tcp_direct_transfer_scenarios() {
    for (query_type, query_id, domain) in [
        (252, 0x2332, "outbound-axfr.example"),
        (251, 0x2333, "outbound-ixfr.example"),
        (252, 0x2338, "."),
    ] {
        let query = build_dns_query(query_id, domain, query_type, 1);
        let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
            expected_queries: vec![query.clone()],
            actions: vec![
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Hang,
            ],
        }])
        .await;
        let probe = server.probe();
        let settings = DnsOutboundSettings {
            rewrite_network: Some(Network::Tcp),
            rewrite_address: Some(TargetAddr::Ip(server.addr().ip())),
            rewrite_port: server.addr().port(),
            rules: vec![DnsOutboundRule {
                action: DnsOutboundRuleAction::Direct,
                r_code: 0,
                qtype_ranges: vec![DnsQTypeRange::single(query_type)],
                domain_matchers: None,
            }],
            ..DnsOutboundSettings::default()
        };
        let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Tcp]);
        let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

        client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)));
        let responses =
            receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(1)).await;
        let response = dns_success_response_for_query(&query);

        assert_eq!(responses, vec![response.clone(), response]);
        assert!(client.is_open());
        core.stop().await.unwrap();
        assert_eq!(probe.snapshot().received_queries, vec![query]);
        server.stop().await;
    }
}

async fn run_tun_dns_outbound_tcp_direct_reuse_scenario() {
    let first = build_dns_a_query(0x2334, "first-reused.example");
    let second = build_dns_https_query(0x2335, "second-reused.example");
    let (server_addr, server_handle) = spawn_persistent_tcp_dns_responder(2).await;
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(server_addr.ip())),
        rewrite_port: server_addr.port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Tcp]);
    let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&first)));
    let first_response =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(first_response, vec![dns_success_response_for_query(&first)]);

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&second)));
    let second_response =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(
        second_response,
        vec![dns_success_response_for_query(&second)]
    );

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), server_handle)
        .await
        .expect("one persistent DNS TCP connection should serve both queries")
        .unwrap();
}

async fn run_tun_dns_outbound_tcp_late_transfer_scenario() {
    let soa = build_dns_query(0x2336, "late-transfer.example", 6, 1);
    let axfr = build_dns_query(0x2337, "late-transfer.example", 252, 1);
    let server = spawn_scripted_dns_tcp_server(vec![
        ScriptedDnsTcpConnection {
            expected_queries: vec![soa.clone()],
            actions: vec![ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            }],
        },
        ScriptedDnsTcpConnection {
            expected_queries: vec![axfr.clone()],
            actions: vec![
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Hang,
            ],
        },
    ])
    .await;
    let probe = server.probe();
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(server.addr().ip())),
        rewrite_port: server.addr().port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_tun_config_with_dns_outbound(settings, vec![Network::Tcp]);
    let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&soa)));
    let soa_response =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(soa_response, vec![dns_success_response_for_query(&soa)]);

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&axfr)));
    let transfer_responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(1)).await;
    let transfer_response = dns_success_response_for_query(&axfr);
    assert_eq!(
        transfer_responses,
        vec![transfer_response.clone(), transfer_response]
    );

    core.stop().await.unwrap();
    let snapshot = probe.snapshot();
    assert_eq!(snapshot.accepted_connections, 2);
    assert_eq!(snapshot.received_queries, vec![soa, axfr]);
    server.stop().await;
}

async fn run_tun_dns_outbound_default_policy_scenario() {
    let answer = Ipv4Addr::new(203, 0, 113, 40);
    let upstream = spawn_observed_udp_dns_a_server(answer).await;
    let upstream_probe = upstream.probe();
    let mut config =
        runtime_tun_config_with_dns_outbound(DnsOutboundSettings::default(), vec![Network::Udp]);
    config.dns.query_strategy = DnsQueryStrategy::UseIpv4;
    config.dns.servers = vec![DnsServerConfig::Ip(upstream.addr())];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_032;
    let a_query = build_dns_a_query(0x2232, "default-hijack.example");
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &a_query,
        )))
        .await
        .unwrap();
    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.get(0..2) == Some(&0x2232_u16.to_be_bytes())
                && dns_response_answer_ipv4(payload) == Some(answer)
        })
    })
    .await;
    let response = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, response);

    let non_ip_query = build_dns_https_query(0x2233, "default-return.example");
    let noerror = dns_response_for_query_with_flags(&non_ip_query, 0x8580);
    send_tun_dns_udp_query(&core, 53_033, &non_ip_query, &noerror).await;

    let upstream_queries = upstream_probe.snapshot();
    assert_eq!(upstream_queries.len(), 1);
    assert_eq!(dns_query_record_type(&upstream_queries[0]), Some(1));
    assert_eq!(&upstream_queries[0][2..], &a_query[2..]);
    core.stop().await.unwrap();
    upstream.stop().await;
}

async fn run_socks_udp_dns_outbound_direct_tcp_scenario() {
    let query = build_dns_a_query(0x2250, "socks-udp-direct.example");
    let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Close,
        ],
    }])
    .await;
    let probe = server.probe();
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(server.addr().ip())),
        rewrite_port: server.addr().port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        settings,
        vec![Network::Udp],
    );
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        53,
        RoutingNetwork::Udp,
    );

    let response = socks_udp_roundtrip_target(socks_addr, target, &query).await;

    let expected_response = dns_success_response_for_query(&query);
    assert_eq!(response, Bytes::copy_from_slice(&expected_response));
    probe.wait_for_received_queries(1).await;
    assert_eq!(probe.snapshot().received_queries, vec![query.clone()]);
    wait_for_empty_connection_snapshot(&core).await;
    let accounting = core.outbound_accounting_snapshot();
    let dns = accounting
        .outbounds
        .iter()
        .find(|outbound| outbound.outbound_tag.as_deref() == Some("dns-out"))
        .unwrap();
    assert_eq!(dns.opened_connections, 1);
    assert_eq!(dns.completed_connections, 1);
    assert_eq!(dns.host_closed_connections, 0);
    assert_eq!(dns.uplink_bytes, query.len() as u64);
    assert_eq!(dns.downlink_bytes, expected_response.len() as u64);
    core.stop().await.unwrap();
    server.finish().await;
}

async fn run_socks_tcp_dns_outbound_policy_stream_scenario() {
    let dropped = build_dns_a_query(0x2251, "drop.listener.example");
    let rejected = build_dns_a_query(0x2252, "reject.listener.example");
    let direct = build_dns_a_query(0x2253, "direct.listener.example");
    let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![direct.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Close,
        ],
    }])
    .await;
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Tcp),
        rewrite_address: Some(TargetAddr::Ip(server.addr().ip())),
        rewrite_port: server.addr().port(),
        rules: vec![
            DnsOutboundRule {
                action: DnsOutboundRuleAction::Drop,
                r_code: 0,
                qtype_ranges: Vec::new(),
                domain_matchers: Some(
                    compile_dns_domain_matchers(&[DomainMatcher::Full(
                        "drop.listener.example".to_owned(),
                    )])
                    .unwrap(),
                ),
            },
            DnsOutboundRule {
                action: DnsOutboundRuleAction::Return,
                r_code: 5,
                qtype_ranges: Vec::new(),
                domain_matchers: Some(
                    compile_dns_domain_matchers(&[DomainMatcher::Full(
                        "reject.listener.example".to_owned(),
                    )])
                    .unwrap(),
                ),
            },
            DnsOutboundRule {
                action: DnsOutboundRuleAction::Direct,
                r_code: 0,
                qtype_ranges: Vec::new(),
                domain_matchers: None,
            },
        ],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        settings,
        vec![Network::Tcp],
    );
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    socks5_connect(
        &mut client,
        SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
    )
    .await;
    client
        .write_all(&dns_tcp_stream_for_messages(&[
            dropped,
            rejected.clone(),
            direct.clone(),
        ]))
        .await
        .unwrap();

    let rejected_len = usize::from(client.read_u16().await.unwrap());
    let mut rejected_response = vec![0_u8; rejected_len];
    client.read_exact(&mut rejected_response).await.unwrap();
    let direct_len = usize::from(client.read_u16().await.unwrap());
    let mut direct_response = vec![0_u8; direct_len];
    client.read_exact(&mut direct_response).await.unwrap();

    assert_eq!(&rejected_response[..2], &rejected[..2]);
    assert_eq!(
        u16::from_be_bytes([rejected_response[2], rejected_response[3]]) & 0x000f,
        5
    );
    assert_eq!(direct_response, dns_success_response_for_query(&direct));
    drop(client);
    core.stop().await.unwrap();
    server.finish().await;
}

async fn run_http_dns_outbound_direct_udp_scenario() {
    let query = build_dns_a_query(0x2254, "http-direct.example");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = socket.local_addr().unwrap();
    let expected = query.clone();
    let server = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], &expected);
        let response = dns_success_response_for_query(&expected);
        socket.send_to(&response, peer).await.unwrap();
    });
    let settings = DnsOutboundSettings {
        rewrite_network: Some(Network::Udp),
        rewrite_address: Some(TargetAddr::Ip(upstream.ip())),
        rewrite_port: upstream.port(),
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Http(Default::default()),
        "http-in",
        settings,
        vec![Network::Tcp],
    );
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let mut client = TcpStream::connect(core.inbound_addr(Some("http-in")).unwrap())
        .await
        .unwrap();
    http_connect(
        &mut client,
        SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
    )
    .await;
    client
        .write_all(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)))
        .await
        .unwrap();
    let response_len = usize::from(client.read_u16().await.unwrap());
    let mut response = vec![0_u8; response_len];
    client.read_exact(&mut response).await.unwrap();

    assert_eq!(response, dns_success_response_for_query(&query));
    drop(client);
    core.stop().await.unwrap();
    server.await.unwrap();
}

async fn run_external_dns_tag_cannot_bypass_drop_scenario() {
    let settings = DnsOutboundSettings {
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Drop,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let mut config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Socks(Default::default()),
        "managed-dns-tag",
        settings,
        vec![Network::Udp],
    );
    config.dns.tag = "managed-dns-tag".to_owned();
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let mut control = TcpStream::connect(core.inbound_addr(Some("managed-dns-tag")).unwrap())
        .await
        .unwrap();
    let relay = socks5_udp_associate(&mut control).await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))),
        53,
        RoutingNetwork::Udp,
    );
    let query = build_dns_a_query(0x2255, "own-link-spoof.example");
    let request = encode_socks5_udp_datagram(&target, &query).unwrap();
    client.send_to(&request, relay).await.unwrap();
    let mut response = [0_u8; 1024];

    assert!(
        timeout(Duration::from_millis(150), client.recv_from(&mut response))
            .await
            .is_err()
    );
    drop(client);
    drop(control);
    core.stop().await.unwrap();
}

async fn run_core_wide_fake_dns_socks_to_http_scenario() {
    let domain = "shared-fake-dns.example";
    let query = build_dns_a_query(0x2257, domain);
    let (tcp_echo_addr, tcp_echo_handle) = spawn_echo_server().await;
    let (udp_echo_addr, udp_echo_handle) = spawn_udp_echo_server().await;
    let fake_ip_pool = IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap();
    let mut config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        DnsOutboundSettings::default(),
        vec![Network::Tcp],
    );
    config.inbounds.push(InboundConfig {
        tag: Some("http-in".to_owned()),
        protocol: InboundProtocol::Http(Default::default()),
        listen: "127.0.0.1".to_owned(),
        port: 0,
        allow_unauthenticated_lan: false,
        sniffing: None,
        user_level: None,
    });
    config.routing.rules.push(RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["http-in".to_owned()],
        networks: Some(vec![Network::Tcp]),
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(fake_ip_pool)),
        target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
        local_os: Vec::new(),
    });
    config.routing.rules.push(RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["socks-in".to_owned()],
        networks: Some(vec![Network::Udp]),
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(fake_ip_pool)),
        target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
        local_os: Vec::new(),
    });
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: fake_ip_pool,
        pool_size: 32_768,
        ttl: 60,
    });
    config.dns.hosts.insert(
        DomainMatcher::Full(domain.to_owned()),
        DnsHostTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let mut dns_client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    socks5_connect(
        &mut dns_client,
        SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
    )
    .await;
    dns_client
        .write_all(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)))
        .await
        .unwrap();
    let response_len = usize::from(dns_client.read_u16().await.unwrap());
    let mut response = vec![0_u8; response_len];
    dns_client.read_exact(&mut response).await.unwrap();
    let fake_ip = dns_response_answer_ipv4(&response).expect("FakeDNS must return an IPv4 address");
    drop(dns_client);

    let mut http_client = TcpStream::connect(core.inbound_addr(Some("http-in")).unwrap())
        .await
        .unwrap();
    http_connect(
        &mut http_client,
        SocketAddr::from((fake_ip, tcp_echo_addr.port())),
    )
    .await;
    http_client.write_all(b"shared fake dns").await.unwrap();
    let mut echoed = [0_u8; 15];
    http_client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"shared fake dns");

    let mut udp_control = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    let relay = socks5_udp_associate(&mut udp_control).await;
    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let raw_udp_target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(fake_ip)),
        udp_echo_addr.port(),
        RoutingNetwork::Udp,
    );
    let request = encode_socks5_udp_datagram(&raw_udp_target, b"shared fake dns udp").unwrap();
    udp_client.send_to(&request, relay).await.unwrap();
    let mut response = [0_u8; 256];
    let (response_len, _) = udp_client.recv_from(&mut response).await.unwrap();
    let response = parse_socks5_udp_datagram(&response[..response_len]).unwrap();
    assert_eq!(response.target, raw_udp_target);
    assert_eq!(&response.payload[..], b"shared fake dns udp");

    drop(udp_client);
    drop(udp_control);
    drop(http_client);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), tcp_echo_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), udp_echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_outbound_fake_ip_domain_scenario(strategy: RoutingDomainStrategy) {
    let domain = "dns-behind-fake-ip.example";
    let query = build_dns_a_query(0x2256, "through-fake-ip.example");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = socket.local_addr().unwrap();
    let expected = query.clone();
    let server = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], &expected);
        socket
            .send_to(&dns_success_response_for_query(&expected), peer)
            .await
            .unwrap();
    });
    let settings = DnsOutboundSettings {
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.outbounds.insert(0, dns_outbound(settings));
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["tun-in".to_owned()],
        networks: Some(vec![Network::Udp]),
        port_ranges: Some(vec![RoutingPortRange::single(upstream.port())]),
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(
            IpCidr::new(upstream.ip(), if upstream.is_ipv4() { 32 } else { 128 }).unwrap(),
        )),
        target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
        local_os: Vec::new(),
    }];
    config.routing.domain_strategy = RoutingDomainStrategy::IpIfNonMatch;
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_dns_resolver(
        config,
        Arc::new(StaticDnsResolver {
            domain,
            addr: upstream,
        }),
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let fake_ip = request_tun_fake_ip(&core, 53_056, domain).await;
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            53_057,
            fake_ip,
            upstream.port(),
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.get(..2) == Some(&0x2256_u16.to_be_bytes())
                && u16::from_be_bytes([payload[2], payload[3]]) & 0x8000 != 0
        })
    })
    .await;
    let response = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        upstream.port(),
        Ipv4Addr::new(10, 10, 0, 2),
        53_057,
        response,
    );
    core.stop().await.unwrap();
    server.await.unwrap();
}

async fn run_tun_dns_outbound_tcp_fake_ip_domain_scenario(strategy: RoutingDomainStrategy) {
    let domain = "tcp-dns-behind-fake-ip.example";
    let queries =
        dns_tcp_stream_for_messages(&[build_dns_a_query(0x2258, "tcp-through-fake-ip.example")]);
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, server) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let settings = DnsOutboundSettings {
        rules: vec![DnsOutboundRule {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }],
        ..DnsOutboundSettings::default()
    };
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.outbounds.insert(0, dns_outbound(settings));
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["tun-in".to_owned()],
        networks: Some(vec![Network::Tcp]),
        port_ranges: Some(vec![RoutingPortRange::single(upstream.port())]),
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(
            IpCidr::new(upstream.ip(), if upstream.is_ipv4() { 32 } else { 128 }).unwrap(),
        )),
        target: RoutingRuleTarget::Outbound("dns-out".to_owned()),
        local_os: Vec::new(),
    }];
    config.routing.domain_strategy = RoutingDomainStrategy::IpIfNonMatch;
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_dns_resolver(
        config,
        Arc::new(StaticDnsResolver {
            domain,
            addr: upstream,
        }),
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let fake_ip = request_tun_fake_ip(&core, 53_058, domain).await;
    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::from((fake_ip, upstream.port())));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;

    assert_eq!(received, expected_responses);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_hijack_udp_static_host_scenario() {
    let upstream = spawn_observed_udp_dns_a_server(Ipv4Addr::new(192, 0, 2, 10)).await;
    let upstream_probe = upstream.probe();
    let answer = Ipv4Addr::new(203, 0, 113, 10);
    let domain = "static-hijack.example";
    let mut config = runtime_tun_config_with_dns_proxy_servers(vec![upstream.addr()]);
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full(domain.to_owned()),
        DnsHostTarget::Ip(IpAddr::V4(answer)),
    )]);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_040;
    let query = build_dns_a_query(0x2240, domain);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.get(0..2) == Some(&0x2240_u16.to_be_bytes())
                && dns_response_answer_ipv4(payload) == Some(answer)
        })
    })
    .await;
    let response = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, response);
    assert_eq!(dns_response_first_answer_ttl(response), Some(10));

    sleep(Duration::from_millis(50)).await;
    assert!(upstream_probe.snapshot().is_empty());
    core.stop().await.unwrap();
    upstream.stop().await;
}

async fn run_tun_dns_hijack_udp_matched_policy_scenario() {
    let default = spawn_observed_udp_dns_a_server(Ipv4Addr::new(192, 0, 2, 20)).await;
    let matched_answer = Ipv4Addr::new(203, 0, 113, 20);
    let matched = spawn_observed_udp_dns_a_server(matched_answer).await;
    let default_probe = default.probe();
    let matched_probe = matched.probe();
    let domain = "managed-hijack.example";
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.query_strategy = DnsQueryStrategy::UseIp;
    config.dns.disable_fallback_if_match = true;
    config.dns.servers = vec![
        DnsServerConfig::Ip(default.addr()),
        DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
            endpoint: DnsServerEndpoint::Ip(matched.addr()),
            transport: xray_config::DnsServerTransport::Classic,
            https_path: None,
            domains: compile_dns_domain_matchers(&[DomainMatcher::Full(domain.to_owned())])
                .unwrap(),
            expected_ips: Default::default(),
            unexpected_ips: Default::default(),
            tag: "dns-match".to_owned(),
            timeout_ms: 0,
            skip_fallback: false,
            query_strategy: DnsQueryStrategy::UseIp,
            check_system_routes: false,
            final_query: false,
            client_ip: None,
            policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
        })),
    ];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    for (transaction_id, client_port) in [(0x2241, 53_041), (0x2242, 53_042)] {
        let query = build_dns_a_query(transaction_id, domain);
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                client_port,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
        let reply = poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| {
                payload.get(0..2) == Some(&transaction_id.to_be_bytes())
                    && dns_response_answer_ipv4(payload) == Some(matched_answer)
            })
        })
        .await;
        let response = ipv4_udp_payload(&reply).unwrap();
        assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, response);
    }

    sleep(Duration::from_millis(50)).await;
    let matched_queries = matched_probe.snapshot();
    assert_eq!(matched_queries.len(), 1);
    assert_eq!(dns_query_record_type(&matched_queries[0]), Some(1));
    assert!(default_probe.snapshot().is_empty());

    core.stop().await.unwrap();
    default.stop().await;
    matched.stop().await;
}

/// With `enableParallelQuery`, servers sharing a policy key race and the
/// quicker answer wins, while a server whose key differs settles first as an
/// earlier group, however slow.
async fn run_tun_dns_hijack_parallel_query_scenario() {
    let slow_answer = Ipv4Addr::new(192, 0, 2, 30);
    let fast_answer = Ipv4Addr::new(192, 0, 2, 31);
    for (slow_key, expected) in [
        (xray_config::DEFAULT_DNS_POLICY_KEY, fast_answer),
        (
            "client=none|skip=0|qs=|tag=first|domains=[]|expected=[]|expect=[]|unexpected=[]|",
            slow_answer,
        ),
    ] {
        let slow =
            spawn_observed_udp_dns_a_server_with_delay(slow_answer, Duration::from_millis(400))
                .await;
        let fast = spawn_observed_udp_dns_a_server(fast_answer).await;
        let mut config = runtime_tun_config_with_freedom_outbound();
        config.dns.enable_parallel_query = true;
        config.dns.servers = vec![
            DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
                endpoint: DnsServerEndpoint::Ip(slow.addr()),
                transport: xray_config::DnsServerTransport::Classic,
                https_path: None,
                domains: Default::default(),
                expected_ips: Default::default(),
                unexpected_ips: Default::default(),
                tag: String::new(),
                timeout_ms: 0,
                skip_fallback: false,
                query_strategy: DnsQueryStrategy::UseIp,
                check_system_routes: false,
                final_query: false,
                client_ip: None,
                policy_key: slow_key.to_owned(),
            })),
            DnsServerConfig::Ip(fast.addr()),
        ];
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();

        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        let anchor = Ipv4Addr::new(198, 18, 0, 1);
        let transaction_id = 0x2261;
        let query = build_dns_a_query(transaction_id, "parallel.example");
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                53_061,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
        poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| {
                payload.get(0..2) == Some(&transaction_id.to_be_bytes())
                    && dns_response_answer_ipv4(payload) == Some(expected)
            })
        })
        .await;
        // Both were asked, at once.
        assert_eq!(slow.probe().snapshot().len(), 1);
        assert_eq!(fast.probe().snapshot().len(), 1);

        core.stop().await.unwrap();
        slow.stop().await;
        fast.stop().await;
    }
}

/// `dns.clientIp` goes to every server without its own, and a server's own
/// replaces it, as the EDNS client subnet of each query.
async fn run_tun_dns_hijack_client_subnet_scenario() {
    let default = spawn_observed_udp_dns_a_server(Ipv4Addr::new(192, 0, 2, 20)).await;
    let own = spawn_observed_udp_dns_a_server(Ipv4Addr::new(192, 0, 2, 21)).await;
    let (default_probe, own_probe) = (default.probe(), own.probe());
    let matched = "own-subnet.example";
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    config.dns.servers = vec![
        DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
            endpoint: DnsServerEndpoint::Ip(own.addr()),
            transport: xray_config::DnsServerTransport::Classic,
            https_path: None,
            domains: compile_dns_domain_matchers(&[DomainMatcher::Full(matched.to_owned())])
                .unwrap(),
            expected_ips: Default::default(),
            unexpected_ips: Default::default(),
            tag: String::new(),
            timeout_ms: 0,
            skip_fallback: true,
            query_strategy: DnsQueryStrategy::UseIp,
            check_system_routes: false,
            final_query: false,
            client_ip: Some("2001:db8::1".parse().unwrap()),
            policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
        })),
        DnsServerConfig::Ip(default.addr()),
    ];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    for (transaction_id, client_port, domain, answer) in [
        (0x2251, 53_051, matched, Ipv4Addr::new(192, 0, 2, 21)),
        (
            0x2252,
            53_052,
            "other-subnet.example",
            Ipv4Addr::new(192, 0, 2, 20),
        ),
    ] {
        let query = build_dns_a_query(transaction_id, domain);
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                client_port,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
        poll_tun_outbound_until(core.tun(), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| {
                payload.get(0..2) == Some(&transaction_id.to_be_bytes())
                    && dns_response_answer_ipv4(payload) == Some(answer)
            })
        })
        .await;
    }

    // Root name, OPT, a 1350-byte payload size, Xray-core's TTL with the DO
    // bit, and the client subnet cut to /96 or /24.
    let own_record = [
        &[
            0, 0, 41, 5, 70, 0xE0, 0, 0x80, 0, 0, 20, 0, 8, 0, 16, 0, 2, 96, 0,
        ][..],
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    let global_record = [
        0, 0, 41, 5, 70, 0xE0, 0, 0x80, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113,
    ];
    for (probe, record) in [
        (own_probe, own_record.as_slice()),
        (default_probe, &global_record[..]),
    ] {
        let queries = probe.snapshot();
        assert_eq!(queries.len(), 1);
        let query = &queries[0];
        let question = dns_query_question(query);
        assert_eq!(
            &query[10..12],
            &1_u16.to_be_bytes(),
            "one additional record"
        );
        assert_eq!(&query[question.len()..], record);
    }

    core.stop().await.unwrap();
    default.stop().await;
    own.stop().await;
}

async fn run_tun_dns_proxy_udp_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![upstream])).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_010;
    let query = build_dns_query(0x2201, "proxy.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

/// Both sides of the TUN DNS proxy must use the same HTTP/2 upstream. The
/// default outbound refuses connections. Only the routed server's tag can
/// reach freedom, while the local server must bypass the default entirely.
#[tokio::test]
async fn tun_dns_proxy_h2c_forwards_udp_and_tcp_on_one_connection() {
    for (scheme, tag) in [("h2c", "via-route"), ("h2c+local", "local")] {
        timeout(Duration::from_secs(8), run_tun_h2c_scenario(scheme, tag))
            .await
            .unwrap_or_else(|_| panic!("TUN DNS over {scheme} timed out"));
    }
}

async fn run_tun_h2c_scenario(scheme: &str, tag: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = serde_json::json!({
        "inbounds": [{"protocol": "tun", "tag": "tun-in"}],
        "outbounds": [
            {"tag": "blocked", "protocol": "blackhole"},
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["via-route"], "outboundTag": "direct"}]},
        "dns": {"servers": [{"address": format!("{scheme}://{addr}/dns-query?source=tun"), "tag": tag}]}
    });
    let config = parse_xray_json(&config.to_string()).unwrap().config;
    let mut core = Core::new(config).unwrap();
    let upstream = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut h2 = h2::server::handshake(stream).await.unwrap();
        let mut requests = 0;
        while let Some(Ok((request, mut respond))) = h2.accept().await {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(
                request.uri().path_and_query().unwrap().as_str(),
                "/dns-query?source=tun"
            );
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                addr.to_string()
            );
            let mut body = request.into_body();
            let mut query = Vec::new();
            loop {
                tokio::select! {
                    next = body.data() => match next {
                        None => break,
                        Some(bytes) => query.extend_from_slice(&bytes.unwrap()),
                    },
                    _ = h2.accept() => panic!("DNS request ended before its body"),
                }
            }
            requests += 1;
            assert_eq!(query, build_dns_query(requests, "clear.example", 65, 1));
            query[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            let response = http::Response::builder()
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            respond
                .send_response(response, false)
                .unwrap()
                .send_data(Bytes::from(query), true)
                .unwrap();
        }
        requests
    });
    core.start().await.unwrap();
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let host = Ipv4Addr::new(10, 10, 0, 2);
    let mut query = build_dns_query(1, "clear.example", 65, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            host, 53011, anchor, 53, &query,
        )))
        .await
        .unwrap();
    query[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(query.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, host, 53011, &query);
    let mut client = TunTcpClient::new();
    client.connect(SocketAddr::from((anchor, 53)));
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    let query = build_dns_query(2, "clear.example", 65, 1);
    let mut frame = (query.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&query);
    client.send_payload(&frame);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= frame.len()
    })
    .await;
    frame[4..6].copy_from_slice(&0x8180_u16.to_be_bytes());
    assert_eq!(received, frame);
    core.stop().await.unwrap();
    drop(core);
    assert_eq!(upstream.await.unwrap(), 2);
}

async fn run_tun_dns_proxy_udp_to_local_tcp_scenario() {
    let (upstream, upstream_handle) = spawn_tcp_dns_responder().await;
    let broken_proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let mut config = runtime_tun_config_with_vless_server(broken_proxy);
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "must-not-route",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_019;
    let query = build_dns_query(0x2219, "tcp-local.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_tcp_sequential_reuse_scenario() {
    const QUERY_COUNT: usize = 12;
    let (upstream, upstream_handle) = spawn_persistent_tcp_dns_responder(QUERY_COUNT).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "dns-local",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let mut expected_written = 0_u64;
    let mut expected_read = 0_u64;
    for index in 0..QUERY_COUNT {
        let query = build_dns_query(
            0x2300 + u16::try_from(index).unwrap(),
            &format!("reuse-{index}.example"),
            65,
            1,
        );
        let expected = dns_success_response_for_query(&query);
        expected_written += query.len() as u64;
        expected_read += expected.len() as u64;
        let response = send_tun_dns_udp_query(
            &core,
            53_100 + u16::try_from(index).unwrap(),
            &query,
            &expected,
        )
        .await;
        assert_eq!(response, expected);
    }

    let stats = core.tun().stats().await;
    assert_eq!(stats.udp_remote_open_events, 1);
    assert_eq!(stats.udp_remote_written_bytes, expected_written);
    assert_eq!(stats.udp_remote_read_bytes, expected_read);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_tcp_stale_reconnect_scenario() {
    let (upstream, upstream_handle) = spawn_stale_tcp_dns_responder().await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "dns-local",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    for (index, domain) in ["stale-first.example", "stale-second.example"]
        .into_iter()
        .enumerate()
    {
        let query = build_dns_query(0x2400 + u16::try_from(index).unwrap(), domain, 65, 1);
        let expected = dns_success_response_for_query(&query);
        let response = send_tun_dns_udp_query(
            &core,
            53_200 + u16::try_from(index).unwrap(),
            &query,
            &expected,
        )
        .await;
        assert_eq!(response, expected);
    }

    let stats = core.tun().stats().await;
    assert_eq!(stats.udp_remote_open_events, 2);
    assert!(stats.udp_remote_write_errors + stats.udp_remote_read_errors >= 1);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_tcp_reused_timeout_scenario() {
    let (upstream, upstream_handle) = spawn_reused_timeout_tcp_dns_responder().await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "dns-local",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let first_query = build_dns_query(0x2450, "timeout-first.example", 65, 1);
    let first_expected = dns_success_response_for_query(&first_query);
    assert_eq!(
        send_tun_dns_udp_query(&core, 53_250, &first_query, &first_expected).await,
        first_expected
    );

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let second_query = build_dns_query(0x2451, "timeout-second.example", 65, 1);
    let second_expected = dns_success_response_for_query(&second_query);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            53_251,
            anchor,
            53,
            &second_query,
        )))
        .await
        .unwrap();
    let reply =
        poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_secs(3), |packet| {
            ipv4_udp_payload(packet) == Some(second_expected.as_slice())
        })
        .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, 53_251, &second_expected);

    let stats = core.tun().stats().await;
    assert_eq!(stats.udp_remote_open_events, 2);
    assert!(stats.udp_remote_read_errors >= 1);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_mobile_delayed_concurrency_scenario() {
    const QUERY_COUNT: usize = 32;
    let (upstream, upstream_handle, accepted_connections) =
        spawn_delayed_pooled_tcp_dns_responder(QUERY_COUNT, Duration::from_millis(150)).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "dns-local",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions::with_profile(TunRuntimeProfile::Mobile),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let mut expected_responses = BTreeMap::new();
    for index in 0..QUERY_COUNT {
        let transaction_id = 0x2500 + u16::try_from(index).unwrap();
        let query = build_dns_query(
            transaction_id,
            &format!("mobile-queued-{index}.example"),
            65,
            1,
        );
        expected_responses.insert(transaction_id, dns_success_response_for_query(&query));
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                54_000 + u16::try_from(index).unwrap(),
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
    }

    poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_secs(5), |packet| {
        let Some(payload) = ipv4_udp_payload(packet) else {
            return false;
        };
        let Some(id) = payload
            .get(..2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        else {
            return false;
        };
        let matches = expected_responses
            .get(&id)
            .is_some_and(|expected| expected.as_slice() == payload);
        if matches {
            expected_responses.remove(&id);
        }
        expected_responses.is_empty()
    })
    .await;

    let stats = core.tun().stats().await;
    assert!(stats.udp_remote_open_events <= 2);
    assert!(accepted_connections.load(Ordering::Relaxed) <= 2);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(2), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_mobile_tcp_fallback_burst_scenario() {
    const QUERY_COUNT: usize = 32;
    let (stalled, stalled_handle, stalled_connections, stalled_shutdown) =
        spawn_blackhole_tcp_dns_responder().await;
    let (healthy, healthy_handle, healthy_connections) =
        spawn_delayed_pooled_tcp_dns_responder(QUERY_COUNT, Duration::from_millis(20)).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![
        tagged_dns_server_with_transport(
            DnsServerEndpoint::Ip(stalled),
            "dns-stalled",
            xray_config::DnsServerTransport::TcpLocal,
        ),
        tagged_dns_server_with_transport(
            DnsServerEndpoint::Ip(healthy),
            "dns-healthy",
            xray_config::DnsServerTransport::TcpLocal,
        ),
    ];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions::with_profile(TunRuntimeProfile::Mobile),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let mut expected_responses = BTreeMap::new();
    for index in 0..QUERY_COUNT {
        let transaction_id = 0x2600 + u16::try_from(index).unwrap();
        let query = build_dns_query(
            transaction_id,
            &format!("mobile-fallback-{index}.example"),
            65,
            1,
        );
        expected_responses.insert(transaction_id, dns_success_response_for_query(&query));
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_addr,
                55_000 + u16::try_from(index).unwrap(),
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
    }

    poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_secs(5), |packet| {
        let Some(payload) = ipv4_udp_payload(packet) else {
            return false;
        };
        let Some(id) = payload
            .get(..2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        else {
            return false;
        };
        let Some(expected) = expected_responses.get(&id) else {
            return false;
        };
        assert_eq!(
            payload,
            expected.as_slice(),
            "unexpected DNS fallback response"
        );
        expected_responses.remove(&id);
        expected_responses.is_empty()
    })
    .await;

    assert!(stalled_connections.load(Ordering::Relaxed) >= 1);
    assert!(healthy_connections.load(Ordering::Relaxed) >= 1);
    assert!(healthy_connections.load(Ordering::Relaxed) <= 2);
    core.stop().await.unwrap();
    stalled_shutdown.notify_one();
    timeout(Duration::from_secs(2), stalled_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), healthy_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn send_tun_dns_udp_query(
    core: &Core,
    client_port: u16,
    query: &[u8],
    expected: &[u8],
) -> Vec<u8> {
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            query,
        )))
        .await
        .unwrap();
    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected)
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, expected);
    ipv4_udp_payload(&reply).unwrap().to_vec()
}

#[tokio::test]
async fn tun_dns_policy_replacement_only_changes_new_udp_flows() {
    let config = r#"{
        "inbounds":[{"protocol":"tun","tag":"tun-in"}],
        "outbounds":[
            {"protocol":"blackhole","tag":"block"},
            {"protocol":"dns","tag":"dns-out","settings":{"rules":[{"action":"return","rCode":3}]}}
        ],
        "routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}
    }"#;
    let mut core = Core::new(parse_xray_json(config).unwrap().config).unwrap();
    core.start().await.unwrap();

    let client = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    // Removing the DNS rule also clears the router's DNS prefilter. The
    // existing socket must still reach dns-out (NXDOMAIN). A new socket
    // reaches the unconfigured local DNS anchor (SERVFAIL).
    for (id, port, rcode) in [(1, 49_371, 3), (2, 49_371, 3), (3, 49_372, 2)] {
        if id == 2 {
            core.replace_routing_policy(Default::default()).unwrap();
        }
        let query = build_dns_a_query(id, "policy.example");
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client, port, anchor, 53, &query,
            )))
            .await
            .unwrap();
        let reply = poll_tun_outbound_until(core.tun(), |p| ipv4_udp_payload(p).is_some()).await;
        let payload = ipv4_udp_payload(&reply).unwrap();
        assert_ipv4_udp_packet(&reply, anchor, 53, client, port, payload);
        assert_eq!(payload[..2], id.to_be_bytes());
        assert_eq!(payload[3] & 15, rcode, "query {id}");
    }
    core.stop().await.unwrap();
}

async fn run_tun_dns_proxy_udp_to_routed_tcp_scenario() {
    let upstream = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 5_353));
    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_020;
    let query = build_dns_query(0x2220, "tcp-routed.example", 65, 1);
    let expected_target = Target::new(
        RoutingTargetAddr::Ip(upstream.ip()),
        upstream.port(),
        RoutingNetwork::Tcp,
    );
    let (vless_server, vless_handle) =
        spawn_fake_vless_dns_tcp_query_server(expected_target, query.clone()).await;
    let mut config = runtime_tun_config_with_vless_server(vless_server);
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "dns-routed",
        xray_config::DnsServerTransport::TcpRouted,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_to_tcp_status_failover_scenario(
    first_response_flags: u16,
    transaction_id: u16,
) {
    let (first, first_handle) = spawn_tcp_dns_responder_with_flags(first_response_flags).await;
    let (second, second_handle) = spawn_tcp_dns_responder().await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![
        tagged_dns_server_with_transport(
            DnsServerEndpoint::Ip(first),
            "dns-first",
            xray_config::DnsServerTransport::TcpLocal,
        ),
        tagged_dns_server_with_transport(
            DnsServerEndpoint::Ip(second),
            "dns-fallback",
            xray_config::DnsServerTransport::TcpLocal,
        ),
    ];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_021;
    let query = build_dns_query(transaction_id, "tcp-status-failover.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);
    assert!(core.tun().stats().await.udp_remote_read_errors >= 1);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), first_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), second_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_failover_scenario() {
    let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![
        blackhole_addr,
        upstream,
    ]))
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_011;
    let query = build_dns_query(0x2202, "failover.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply =
        poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_millis(1_500), |packet| {
            ipv4_udp_payload(packet) == Some(expected.as_slice())
        })
        .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);
    assert!(core.tun().stats().await.udp_remote_read_errors >= 1);

    core.stop().await.unwrap();
    drop(blackhole);
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_routed_failover_scenario() {
    let first = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 53));
    let (second, upstream_handle) = spawn_udp_dns_responder(0).await;
    let config = runtime_tun_dns_proxy_config_routing_second_upstream_to_freedom(first, second);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_015;
    let query = build_dns_query(0x2206, "routed-failover.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);
    assert!(core.tun().stats().await.udp_open_errors >= 1);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_servfail_scenario() {
    let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![
        blackhole_addr,
    ]))
    .unwrap();
    let log_dir = create_runtime_log_temp_dir("xray-rust-dns-servfail");
    core.set_runtime_logger(
        RuntimeLogger::new(RuntimeLogConfig::directory(&log_dir.path)).unwrap(),
    );
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_012;
    let query = build_dns_query(0x2203, "unavailable.example", 65, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply =
        poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_millis(1_500), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| {
                payload.len() >= 4
                    && payload[0..2] == query[0..2]
                    && u16::from_be_bytes([payload[2], payload[3]]) & 0x000f == 2
            })
        })
        .await;
    let payload = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, payload);
    let stats = core.tun().stats().await;
    assert_eq!(stats.udp_open_errors, 0);
    assert!(stats.udp_remote_read_errors >= 1);

    core.stop().await.unwrap();
    drop(blackhole);
    drop(core);
    let log = std::fs::read_to_string(log_dir.path.join("xray-error.log")).unwrap();
    assert!(
        log.contains("Debug udpDnsProxyError target=<redacted-ip>:53 error=timeout\n"),
        "{log}"
    );
}

async fn run_tun_dns_proxy_udp_truncated_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(2_000).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![upstream])).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_013;
    let query = build_dns_query(0x2204, "large.example", 65, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.len() >= 12
                && payload[0..2] == query[0..2]
                && u16::from_be_bytes([payload[2], payload[3]]) & 0x0200 != 0
        })
    })
    .await;
    let payload = ipv4_udp_payload(&reply).unwrap();
    assert!(payload.len() <= 1_472);
    assert_eq!(u16::from_be_bytes([payload[6], payload[7]]), 0);
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, payload);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_oversized_wrong_id_scenario() {
    let (upstream, upstream_handle) =
        spawn_udp_dns_responder_with_transaction_id(2_000, Some(0x9999)).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![upstream])).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_016;
    let query = build_dns_query(0x2207, "wrong-id.example", 65, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply =
        poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_millis(1_500), |packet| {
            ipv4_udp_payload(packet).is_some_and(|payload| {
                payload.len() >= 12
                    && payload[0..2] == query[0..2]
                    && u16::from_be_bytes([payload[2], payload[3]]) & 0x000f == 2
            })
        })
        .await;
    let payload = ipv4_udp_payload(&reply).unwrap();
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    assert_eq!(flags & 0x000f, 2);
    assert_eq!(flags & 0x0200, 0);
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, payload);
    assert!(core.tun().stats().await.udp_remote_read_errors >= 1);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_wrong_question_then_valid_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_wrong_question_then_valid_responder().await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![upstream])).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_027;
    let query = build_dns_query(0x2208, "expected.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_vless_scenario() {
    let upstream = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 53));
    let query = build_dns_query(0x2205, "vless-proxy.example", 65, 1);
    let (vless_addr, vless_handle) = spawn_fake_vless_dns_server(upstream, query.clone()).await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![DnsServerConfig::Ip(upstream)];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_014;
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_vless_domain_scenario() {
    let upstream_domain = "resolver.example";
    let upstream_port = 5_353;
    let query = build_dns_query(0x2210, "domain-vless.example", 65, 1);
    let expected_target = Target::new(
        RoutingTargetAddr::Domain(upstream_domain.to_owned()),
        upstream_port,
        RoutingNetwork::Udp,
    );
    let (vless_addr, vless_handle) =
        spawn_fake_vless_xudp_dns_target_server(expected_target, query.clone()).await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: upstream_domain.to_owned(),
        port: upstream_port,
    }];
    let mut core = Core::with_dns_resolver(config, Arc::new(EmptyDnsResolver)).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_019;
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_static_bootstrap_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "resolver.bootstrap.test".to_owned(),
        port: upstream.port(),
    }];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("resolver.bootstrap.test".to_owned()),
        DnsHostTarget::Ip(upstream.ip()),
    )]);
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_020;
    let query = build_dns_query(0x2211, "static-bootstrap.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_bootstrap_alias_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "resolver.bootstrap.test".to_owned(),
        port: upstream.port(),
    }];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("resolver.bootstrap.test".to_owned()),
        DnsHostTarget::Domain("resolver.bootstrap.target".to_owned()),
    )]);
    let mut core = Core::with_dns_resolver(
        config,
        Arc::new(StaticDnsResolver {
            domain: "resolver.bootstrap.target",
            addr: upstream,
        }),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_025;
    let query = build_dns_query(0x2214, "bootstrap-alias.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_static_ip_skip_routing_scenario(strategy: RoutingDomainStrategy) {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let broken_vless = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.outbounds.push(vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(broken_vless.ip()),
        broken_vless.port(),
    ));
    config.routing.domain_strategy = RoutingDomainStrategy::IpIfNonMatch;
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["dns-route".to_owned()],
        networks: None,
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(
            IpCidr::new(upstream.ip(), if upstream.is_ipv4() { 32 } else { 128 }).unwrap(),
        )),
        target: RoutingRuleTarget::Outbound("proxy".to_owned()),
        local_os: Vec::new(),
    }];
    config.dns.tag = "dns-route".to_owned();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "resolver.static-route.test".to_owned(),
        port: upstream.port(),
    }];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("resolver.static-route.test".to_owned()),
        DnsHostTarget::Ip(upstream.ip()),
    )]);
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_026;
    let query = build_dns_query(0x2215, "static-route.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_dynamic_ip_skip_routing_scenario(strategy: RoutingDomainStrategy) {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let broken_vless = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.outbounds.push(vless_outbound(
        StreamSecurity::None,
        TargetAddr::Ip(broken_vless.ip()),
        broken_vless.port(),
    ));
    config.routing.domain_strategy = RoutingDomainStrategy::IpIfNonMatch;
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["dns-route".to_owned()],
        networks: None,
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: Some(ip_matcher_set(
            IpCidr::new(upstream.ip(), if upstream.is_ipv4() { 32 } else { 128 }).unwrap(),
        )),
        target: RoutingRuleTarget::Outbound("proxy".to_owned()),
        local_os: Vec::new(),
    }];
    config.dns.tag = "dns-route".to_owned();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "resolver.dynamic-route.test".to_owned(),
        port: upstream.port(),
    }];
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_dns_resolver(
        config,
        Arc::new(StaticDnsResolver {
            domain: "resolver.dynamic-route.test",
            addr: upstream,
        }),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_028;
    let query = build_dns_query(0x2216, "dynamic-route.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_static_only_failover_scenario() {
    let (upstream, upstream_handle) = spawn_udp_dns_responder(0).await;
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![
        DnsServerConfig::Domain {
            domain: "unbootstrapped.invalid".to_owned(),
            port: 53,
        },
        DnsServerConfig::Ip(upstream),
    ];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_021;
    let query = build_dns_query(0x2212, "static-failover.example", 65, 1);
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);
    assert!(core.tun().stats().await.udp_open_errors >= 1);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_static_only_failure_scenario() {
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "unbootstrapped.invalid".to_owned(),
        port: 53,
    }];
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_022;
    let query = build_dns_query(0x2213, "static-failure.example", 65, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| {
            payload.len() >= 4
                && payload[0..2] == query[0..2]
                && u16::from_be_bytes([payload[2], payload[3]]) & 0x000f == 2
        })
    })
    .await;
    let payload = ipv4_udp_payload(&reply).unwrap();
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, payload);

    core.stop().await.unwrap();
}

async fn run_tun_dns_proxy_udp_delayed_vless_scenario() {
    let upstream = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 54), 53));
    let query = build_dns_query(0x2208, "cold-vless.example", 65, 1);
    let (vless_addr, vless_handle) =
        spawn_fake_vless_dns_server_with_delay(upstream, query.clone(), Duration::from_millis(900))
            .await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![DnsServerConfig::Ip(upstream)];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_017;
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply =
        poll_tun_outbound_until_with_timeout(core.tun(), Duration::from_millis(1_800), |packet| {
            ipv4_udp_payload(packet) == Some(expected.as_slice())
        })
        .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_udp_vision_xudp_scenario() {
    let (client_config, server_config) = tls_test_configs();
    let upstream = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 55), 53));
    let query = build_dns_query(0x2209, "vision-xudp.example", 65, 1);
    let (vless_addr, vless_handle) =
        spawn_fake_tls_vision_xudp_dns_server(server_config, upstream, query.clone()).await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let mut config = runtime_tun_config_with_tls_vision_vless_domain_server(
        "vless.test",
        vless_addr.port(),
        "vless.test",
    );
    config.dns.servers = vec![DnsServerConfig::Ip(upstream)];
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));
    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(resolver), Arc::new(dialer)).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    let client_port = 53_018;
    let mut expected = query.clone();
    expected[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            client_addr,
            client_port,
            anchor,
            53,
            &query,
        )))
        .await
        .unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet) == Some(expected.as_slice())
    })
    .await;
    assert_ipv4_udp_packet(&reply, anchor, 53, client_addr, client_port, &expected);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

fn pipelined_dns_tcp_queries() -> Vec<u8> {
    let mut stream = Vec::new();
    for (id, domain) in [
        (0x2301, "first.tcp.example"),
        (0x2302, "second.tcp.example"),
    ] {
        let query = build_dns_a_query(id, domain);
        stream.extend_from_slice(&(query.len() as u16).to_be_bytes());
        stream.extend_from_slice(&query);
    }
    stream
}

fn pipelined_raw_dns_tcp_queries() -> Vec<u8> {
    let mut stream = Vec::new();
    for (id, domain) in [
        (0x2301, "first.tcp.example"),
        (0x2302, "second.tcp.example"),
    ] {
        let query = build_dns_https_query(id, domain);
        stream.extend_from_slice(&(query.len() as u16).to_be_bytes());
        stream.extend_from_slice(&query);
    }
    stream
}

fn dns_response_for_query_with_flags(query: &[u8], flags: u16) -> Vec<u8> {
    assert!(query.len() >= 12, "DNS query must contain a header");
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response
}

fn dns_success_response_for_query(query: &[u8]) -> Vec<u8> {
    dns_response_for_query_with_flags(query, 0x8180)
}

fn dns_tcp_stream_for_messages(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut stream = Vec::new();
    for message in messages {
        stream.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
        stream.extend_from_slice(message);
    }
    stream
}

fn dns_tcp_success_response_stream(query_stream: &[u8]) -> Vec<u8> {
    let queries = complete_dns_tcp_messages(query_stream).expect("complete DNS-over-TCP queries");
    let responses = queries
        .iter()
        .map(|query| dns_success_response_for_query(query))
        .collect::<Vec<_>>();
    dns_tcp_stream_for_messages(&responses)
}

async fn run_tun_dns_hijack_tcp_mixed_pipeline_scenario() {
    let answer = Ipv4Addr::new(203, 0, 113, 30);
    let hijack_upstream = spawn_observed_udp_dns_a_server(answer).await;
    let hijack_probe = hijack_upstream.probe();
    let domain = "mixed-hijack.example";
    let a_query = build_dns_a_query(0x2340, domain);
    let https_query = build_dns_https_query(0x2341, "raw-https.example");
    let raw_server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![https_query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Delay(Duration::from_millis(400)),
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let raw_probe = raw_server.probe();

    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.disable_fallback_if_match = true;
    config.dns.servers = vec![
        DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
            endpoint: DnsServerEndpoint::Ip(hijack_upstream.addr()),
            transport: xray_config::DnsServerTransport::Classic,
            https_path: None,
            domains: compile_dns_domain_matchers(&[DomainMatcher::Full(domain.to_owned())])
                .unwrap(),
            expected_ips: Default::default(),
            unexpected_ips: Default::default(),
            tag: "dns-hijack".to_owned(),
            timeout_ms: 0,
            skip_fallback: false,
            query_strategy: DnsQueryStrategy::UseIp,
            check_system_routes: false,
            final_query: false,
            client_ip: None,
            policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
        })),
        DnsServerConfig::Ip(raw_server.addr()),
    ];
    let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

    client.send_payload(&dns_tcp_stream_for_messages(&[
        a_query.clone(),
        https_query.clone(),
    ]));
    let first =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_millis(250)).await;
    assert_eq!(&first[0][0..2], &0x2340_u16.to_be_bytes());
    assert_eq!(dns_response_answer_ipv4(&first[0]), Some(answer));

    let second = receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(second, vec![dns_success_response_for_query(&https_query)]);
    assert!(client.is_open());
    assert_eq!(raw_probe.snapshot().received_queries, vec![https_query]);
    let hijack_queries = hijack_probe.snapshot();
    assert_eq!(hijack_queries.len(), 1);
    assert_eq!(dns_query_record_type(&hijack_queries[0]), Some(1));

    core.stop().await.unwrap();
    raw_server.stop().await;
    hijack_upstream.stop().await;
}

async fn run_tun_dns_proxy_tcp_scenario() {
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![upstream])).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_local_scenario() {
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let broken_proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let mut config = runtime_tun_config_with_vless_server(broken_proxy);
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Ip(upstream),
        "must-not-route",
        xray_config::DnsServerTransport::TcpLocal,
    )];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_failover_scenario() {
    let unavailable = SocketAddr::from((Ipv4Addr::LOCALHOST, allocate_unused_loopback_port()));
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let mut core = Core::new(runtime_tun_config_with_dns_proxy_servers(vec![
        unavailable,
        upstream,
    ]))
    .unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_routed_failover_scenario() {
    let first = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 53));
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (second, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let config = runtime_tun_dns_proxy_config_routing_second_upstream_to_freedom(first, second);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_routed_domain_candidate_fallback_scenario() {
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let refused = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), upstream.port()));
    let upstream_domain = "routed-bootstrap.resolver.test";
    let mut config = runtime_tun_config_with_freedom_outbound();
    config.dns.servers = vec![tagged_dns_server_with_transport(
        DnsServerEndpoint::Domain {
            domain: upstream_domain.to_owned(),
            port: upstream.port(),
        },
        "dns-route",
        xray_config::DnsServerTransport::TcpRouted,
    )];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full(upstream_domain.to_owned()),
        DnsHostTarget::Ips(vec![refused.ip(), upstream.ip()]),
    )]);
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn start_tun_dns_tcp_session(upstreams: Vec<SocketAddr>) -> (Core, TunTcpClient) {
    start_tun_dns_tcp_session_with_config(runtime_tun_config_with_dns_proxy_servers(upstreams))
        .await
}

async fn start_tun_dns_tcp_session_with_config(config: CoreConfig) -> (Core, TunTcpClient) {
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
    (core, client)
}

async fn receive_dns_tcp_frames(
    client: &mut TunTcpClient,
    tun: &TunEndpoint,
    expected_count: usize,
    wait: Duration,
) -> Vec<Vec<u8>> {
    let mut received = Vec::new();
    pump_tun_until_with_timeout(client, tun, wait, |client| {
        received.extend_from_slice(&client.recv_available());
        complete_dns_tcp_messages(&received)
            .is_some_and(|messages| messages.len() >= expected_count)
    })
    .await;
    let messages = complete_dns_tcp_messages(&received).expect("complete DNS-over-TCP responses");
    assert_eq!(messages.len(), expected_count);
    messages
}

async fn assert_dns_tcp_quiescent(
    client: &mut TunTcpClient,
    tun: &TunEndpoint,
    fallback_probe: &ScriptedDnsTcpProbe,
    observation: Duration,
) {
    let deadline = TokioInstant::now() + observation;
    let mut extra_payload = Vec::new();
    loop {
        client.poll();
        while let Some(packet) = client.device.pop_outbound() {
            tun.push_inbound(packet).await.unwrap();
        }
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            client.device.push_inbound(packet);
        }
        client.poll();
        extra_payload.extend_from_slice(&client.recv_available());
        assert_eq!(
            fallback_probe.snapshot(),
            ScriptedDnsTcpTranscript::default()
        );
        if TokioInstant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(extra_payload.is_empty());
}

async fn run_tun_dns_proxy_tcp_reverse_response_scenario() {
    let first_query = build_dns_https_query(0x2310, "reverse-first.example");
    let second_query = build_dns_https_query(0x2310, "reverse-second.example");
    let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![first_query.clone(), second_query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 1,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let probe = server.probe();
    let (mut core, mut client) = start_tun_dns_tcp_session(vec![server.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(&[
        first_query.clone(),
        second_query.clone(),
    ]));
    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(1)).await;

    assert_eq!(
        responses,
        vec![
            dns_success_response_for_query(&second_query),
            dns_success_response_for_query(&first_query),
        ]
    );
    assert!(client.is_open());
    core.stop().await.unwrap();
    assert_eq!(
        probe.snapshot().received_queries,
        vec![first_query, second_query]
    );
    server.stop().await;
}

async fn run_tun_dns_proxy_tcp_collateral_timeout_scenario() {
    let old_query = build_dns_https_query(0x2311, "timeout-old.example");
    let fresh_query = build_dns_https_query(0x2312, "timeout-fresh.example");
    let primary = spawn_scripted_dns_tcp_server(vec![
        ScriptedDnsTcpConnection {
            expected_queries: vec![old_query.clone(), fresh_query.clone()],
            actions: vec![ScriptedDnsTcpAction::ExpectEof],
        },
        ScriptedDnsTcpConnection {
            expected_queries: vec![fresh_query.clone()],
            actions: vec![
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Hang,
            ],
        },
    ])
    .await;
    let fallback = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![old_query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let primary_probe = primary.probe();
    let fallback_probe = fallback.probe();
    let (mut core, mut client) =
        start_tun_dns_tcp_session(vec![primary.addr(), fallback.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(
        &old_query,
    )));
    pump_tun_until_with_timeout(&mut client, core.tun(), Duration::from_secs(1), |_| {
        primary_probe.received_query_count() == 1
    })
    .await;

    sleep(Duration::from_millis(1_500)).await;
    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(
        &fresh_query,
    )));
    pump_tun_until_with_timeout(&mut client, core.tun(), Duration::from_millis(400), |_| {
        primary_probe.received_query_count() == 2
    })
    .await;

    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(2)).await;

    assert_eq!(
        responses,
        vec![
            dns_success_response_for_query(&old_query),
            dns_success_response_for_query(&fresh_query),
        ]
    );
    assert!(client.is_open());
    let primary_transcript = primary_probe.snapshot();
    assert_eq!(primary_transcript.accepted_connections, 2);
    assert_eq!(
        primary_transcript.received_by_connection,
        vec![
            vec![old_query.clone(), fresh_query.clone()],
            vec![fresh_query.clone()],
        ]
    );
    assert_eq!(primary_transcript.observed_eof_connections, vec![0]);
    let fallback_transcript = fallback_probe.snapshot();
    assert_eq!(fallback_transcript.accepted_connections, 1);
    assert_eq!(
        fallback_transcript.received_by_connection,
        vec![vec![old_query]]
    );

    core.stop().await.unwrap();
    primary.stop().await;
    fallback.stop().await;
}

async fn run_tun_dns_proxy_tcp_partial_response_failover_scenario() {
    let first_query = build_dns_https_query(0x2312, "partial-first.example");
    let second_query = build_dns_https_query(0x2312, "partial-second.example");
    let first = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![first_query.clone(), second_query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 1,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Close,
        ],
    }])
    .await;
    let fallback = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![first_query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let first_probe = first.probe();
    let fallback_probe = fallback.probe();
    let (vless_addr, vless_handle, vless_targets) = spawn_observed_fake_vless_server(2).await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![
        tagged_dns_server(DnsServerEndpoint::Ip(first.addr()), "dns-vless"),
        tagged_dns_server(DnsServerEndpoint::Ip(fallback.addr()), "dns-vless"),
    ];
    config.routing.rules = vec![RoutingRule {
        attributes: None,
        protocols: None,
        origin: Default::default(),
        inbound_tags: vec!["dns-vless".to_owned()],
        networks: None,
        port_ranges: None,
        domain_matchers: None,
        ip_matchers: None,
        target: RoutingRuleTarget::Outbound("proxy".to_owned()),
        local_os: Vec::new(),
    }];
    let (mut core, mut client) = start_tun_dns_tcp_session_with_config(config).await;

    client.send_payload(&dns_tcp_stream_for_messages(&[
        first_query.clone(),
        second_query.clone(),
    ]));
    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(2)).await;

    assert_eq!(
        responses,
        vec![
            dns_success_response_for_query(&second_query),
            dns_success_response_for_query(&first_query),
        ]
    );
    assert!(client.is_open());
    core.stop().await.unwrap();
    assert_eq!(
        first_probe.snapshot().received_queries,
        vec![first_query.clone(), second_query]
    );
    assert_eq!(
        fallback_probe.snapshot().received_queries,
        vec![first_query]
    );
    assert_eq!(
        *vless_targets.lock().unwrap(),
        vec![first.addr(), fallback.addr()]
    );
    first.stop().await;
    fallback.stop().await;
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_retryable_status_scenarios() {
    for (transaction_id, flags) in [(0x2314, 0x8380), (0x2315, 0x8182)] {
        run_tun_dns_proxy_tcp_status_scenario(transaction_id, flags, true).await;
    }
}

async fn run_tun_dns_proxy_tcp_terminal_status_scenarios() {
    for (transaction_id, flags) in [(0x2316, 0x8183), (0x2317, 0x8180)] {
        run_tun_dns_proxy_tcp_status_scenario(transaction_id, flags, false).await;
    }
}

async fn run_tun_dns_proxy_tcp_status_scenario(
    transaction_id: u16,
    first_flags: u16,
    retry_expected: bool,
) {
    let query = build_dns_https_query(transaction_id, "status.example");
    let first = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: first_flags,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let fallback = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let first_probe = first.probe();
    let fallback_probe = fallback.probe();
    let (mut core, mut client) =
        start_tun_dns_tcp_session(vec![first.addr(), fallback.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)));
    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(2)).await;
    let expected_flags = if retry_expected { 0x8180 } else { first_flags };

    assert_eq!(
        responses,
        vec![dns_response_for_query_with_flags(&query, expected_flags)]
    );
    assert!(client.is_open());
    if !retry_expected {
        assert_dns_tcp_quiescent(
            &mut client,
            core.tun(),
            &fallback_probe,
            Duration::from_millis(150),
        )
        .await;
    }
    core.stop().await.unwrap();
    assert_eq!(first_probe.snapshot().received_queries, vec![query.clone()]);
    let fallback_transcript = fallback_probe.snapshot();
    if retry_expected {
        assert_eq!(fallback_transcript.received_queries, vec![query]);
    } else {
        assert_eq!(fallback_transcript, ScriptedDnsTcpTranscript::default());
    }
    first.stop().await;
    fallback.stop().await;
}

async fn run_tun_dns_proxy_tcp_invalid_response_scenarios() {
    let wrong_query = build_dns_https_query(0x2318, "wrong-question.example");
    run_tun_dns_proxy_tcp_invalid_response_scenario(
        wrong_query,
        vec![
            ScriptedDnsTcpAction::WrongQuestion {
                query_index: 0,
                domain: "unrelated-answer.example".to_owned(),
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    )
    .await;

    let timeout_query = build_dns_https_query(0x2319, "read-timeout.example");
    run_tun_dns_proxy_tcp_invalid_response_scenario(
        timeout_query,
        vec![ScriptedDnsTcpAction::Hang],
    )
    .await;

    let malformed_query = build_dns_https_query(0x231a, "malformed-response.example");
    run_tun_dns_proxy_tcp_invalid_response_scenario(
        malformed_query,
        vec![
            ScriptedDnsTcpAction::MalformedMatching { query_index: 0 },
            ScriptedDnsTcpAction::Hang,
        ],
    )
    .await;
}

async fn run_tun_dns_proxy_tcp_invalid_response_scenario(
    query: Vec<u8>,
    first_actions: Vec<ScriptedDnsTcpAction>,
) {
    let first = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: first_actions,
    }])
    .await;
    let fallback = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![
            ScriptedDnsTcpAction::Reply {
                query_index: 0,
                flags: 0x8180,
            },
            ScriptedDnsTcpAction::Hang,
        ],
    }])
    .await;
    let first_probe = first.probe();
    let fallback_probe = fallback.probe();
    let (mut core, mut client) =
        start_tun_dns_tcp_session(vec![first.addr(), fallback.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)));
    let responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(4)).await;

    assert_eq!(responses, vec![dns_success_response_for_query(&query)]);
    assert!(client.is_open());
    core.stop().await.unwrap();
    assert_eq!(first_probe.snapshot().received_queries, vec![query.clone()]);
    assert_eq!(fallback_probe.snapshot().received_queries, vec![query]);
    first.stop().await;
    fallback.stop().await;
}

async fn run_tun_dns_proxy_tcp_exhausted_then_recovered_scenario() {
    let first_failed_query = build_dns_https_query(0x2320, "exhausted-first.example");
    let second_failed_query = build_dns_https_query(0x2321, "exhausted-second.example");
    let recovered_query = build_dns_https_query(0x2322, "recovered.example");
    let first = spawn_scripted_dns_tcp_server(vec![
        ScriptedDnsTcpConnection {
            expected_queries: vec![first_failed_query.clone(), second_failed_query.clone()],
            actions: vec![ScriptedDnsTcpAction::Close],
        },
        ScriptedDnsTcpConnection {
            expected_queries: vec![recovered_query.clone()],
            actions: vec![
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: 0x8180,
                },
                ScriptedDnsTcpAction::Hang,
            ],
        },
    ])
    .await;
    let second = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![first_failed_query.clone(), second_failed_query.clone()],
        actions: vec![ScriptedDnsTcpAction::Close],
    }])
    .await;
    let first_probe = first.probe();
    let second_probe = second.probe();
    let (mut core, mut client) = start_tun_dns_tcp_session(vec![first.addr(), second.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(&[
        first_failed_query.clone(),
        second_failed_query.clone(),
    ]));
    let failed_responses =
        receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(2)).await;
    assert_eq!(
        failed_responses,
        vec![
            dns_response_for_query_with_flags(&first_failed_query, 0x8182),
            dns_response_for_query_with_flags(&second_failed_query, 0x8182),
        ]
    );
    assert!(client.is_open());

    client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(
        &recovered_query,
    )));
    let recovered_response =
        receive_dns_tcp_frames(&mut client, core.tun(), 1, Duration::from_secs(1)).await;
    assert_eq!(
        recovered_response,
        vec![dns_success_response_for_query(&recovered_query)]
    );
    assert!(client.is_open());

    core.stop().await.unwrap();
    let first_transcript = first_probe.snapshot();
    assert_eq!(first_transcript.accepted_connections, 2);
    assert_eq!(
        first_transcript.received_queries,
        vec![
            first_failed_query.clone(),
            second_failed_query.clone(),
            recovered_query,
        ]
    );
    let second_transcript = second_probe.snapshot();
    assert_eq!(second_transcript.accepted_connections, 1);
    assert_eq!(
        second_transcript.received_queries,
        vec![first_failed_query, second_failed_query]
    );
    first.stop().await;
    second.stop().await;
}

async fn run_tun_dns_proxy_tcp_hanging_shutdown_scenario() {
    let query = build_dns_https_query(0x2323, "shutdown-hang.example");
    let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
        expected_queries: vec![query.clone()],
        actions: vec![ScriptedDnsTcpAction::ExpectEof],
    }])
    .await;
    let probe = server.probe();
    let (mut core, mut client) = start_tun_dns_tcp_session(vec![server.addr()]).await;

    client.send_payload(&dns_tcp_stream_for_messages(&[query]));
    pump_tun_until_with_timeout(&mut client, core.tun(), Duration::from_secs(1), |_| {
        probe.received_query_count() == 1
    })
    .await;
    probe.wait_for_received_queries(1).await;

    let started = TokioInstant::now();
    timeout(Duration::from_secs(1), core.stop())
        .await
        .expect("core stop must cancel a hanging DNS TCP attempt")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    probe.wait_for_observed_eof(1).await;
    assert_eq!(probe.snapshot().observed_eof_connections, vec![0]);
    server.finish().await;
}

async fn run_tun_dns_proxy_tcp_transparent_scenarios() {
    let axfr = build_dns_query(0x2324, "axfr-transfer.example", 252, 1);
    let ixfr = build_dns_query(0x2325, "ixfr-transfer.example", 251, 1);
    let mut non_query_opcode = build_dns_a_query(0x2326, "opcode-transfer.example");
    non_query_opcode[2..4].copy_from_slice(&0x0900_u16.to_be_bytes());

    for (query, response_flags) in [(axfr, 0x8180), (ixfr, 0x8180), (non_query_opcode, 0x8980)] {
        let server = spawn_scripted_dns_tcp_server(vec![ScriptedDnsTcpConnection {
            expected_queries: vec![query.clone()],
            actions: vec![
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: response_flags,
                },
                ScriptedDnsTcpAction::Reply {
                    query_index: 0,
                    flags: response_flags,
                },
                ScriptedDnsTcpAction::Hang,
            ],
        }])
        .await;
        let probe = server.probe();
        let (mut core, mut client) = start_tun_dns_tcp_session(vec![server.addr()]).await;

        client.send_payload(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)));
        let responses =
            receive_dns_tcp_frames(&mut client, core.tun(), 2, Duration::from_secs(1)).await;
        let response = dns_response_for_query_with_flags(&query, response_flags);

        assert_eq!(responses, vec![response.clone(), response]);
        assert!(client.is_open());
        core.stop().await.unwrap();
        assert_eq!(probe.snapshot().received_queries, vec![query]);
        server.stop().await;
    }
}

async fn run_tun_dns_proxy_tcp_vless_scenario() {
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let (upstream, upstream_handle) = spawn_tcp_dns_stream_responder(queries.clone()).await;
    let (vless_addr, vless_handle) = spawn_fake_vless_server().await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![DnsServerConfig::Ip(upstream)];
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_dns_proxy_tcp_vless_domain_scenario() {
    let upstream_domain = "resolver-tcp.example";
    let upstream_port = 5_353;
    let queries = pipelined_raw_dns_tcp_queries();
    let expected_responses = dns_tcp_success_response_stream(&queries);
    let expected_target = Target::new(
        RoutingTargetAddr::Domain(upstream_domain.to_owned()),
        upstream_port,
        RoutingNetwork::Tcp,
    );
    let (vless_addr, vless_handle) =
        spawn_fake_vless_dns_tcp_target_server(expected_target, queries.clone()).await;
    let mut config = runtime_tun_config_with_vless_server(vless_addr);
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: upstream_domain.to_owned(),
        port: upstream_port,
    }];
    let mut core = Core::with_dns_resolver(config, Arc::new(EmptyDnsResolver)).unwrap();
    core.start().await.unwrap();

    let anchor = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53));
    let mut client = TunTcpClient::new();
    client.connect(anchor);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        received.len() >= expected_responses.len()
    })
    .await;
    assert_eq!(received, expected_responses);

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_fake_dns_tcp_scenario(dns_destination: Ipv4Addr) {
    let (upstream, accepted, upstream_handle) = spawn_tcp_accept_probe().await;
    let mut config = runtime_tun_config_with_dns_proxy_servers(vec![upstream]);
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let dns_endpoint = SocketAddr::from((dns_destination, 53));
    let mut client = TunTcpClient::new();
    client.connect(dns_endpoint);
    pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;

    let queries = pipelined_dns_tcp_queries();
    client.send_payload(&queries);
    let mut received = Vec::new();
    pump_tun_until(&mut client, core.tun(), |client| {
        received.extend_from_slice(&client.recv_available());
        complete_dns_tcp_messages(&received).is_some_and(|messages| messages.len() == 2)
    })
    .await;
    let responses = complete_dns_tcp_messages(&received).unwrap();
    assert_eq!(&responses[0][0..2], &0x2301_u16.to_be_bytes());
    let first = dns_response_answer_ipv4(&responses[0]).expect("first fake IP");
    assert_in_fake_ip_pool(first);
    assert_eq!(&responses[1][0..2], &0x2302_u16.to_be_bytes());
    let second = dns_response_answer_ipv4(&responses[1]).expect("second fake IP");
    assert_in_fake_ip_pool(second);
    assert_ne!(first, second, "each name gets its own fake IP");
    assert!(client.is_open());

    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), upstream_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

fn complete_dns_tcp_messages(stream: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset < stream.len() {
        let prefix_end = offset.checked_add(2)?;
        let prefix = stream.get(offset..prefix_end)?;
        let message_len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        let message_end = prefix_end.checked_add(message_len)?;
        messages.push(stream.get(prefix_end..message_end)?.to_vec());
        offset = message_end;
    }
    Some(messages)
}

async fn run_tun_fake_dns_udp_resolved_ip_routed_freedom_scenario(strategy: RoutingDomainStrategy) {
    let unused_proxy_port = allocate_unused_loopback_port();
    let (echo_addr, echo_handle) = spawn_udp_echo_server().await;
    let SocketAddr::V4(echo_addr_v4) = echo_addr else {
        panic!("UDP TUN fake DNS IPIfNonMatch test expects IPv4 echo server");
    };
    let (dns_server, dns_handle) = spawn_udp_dns_a_responder(*echo_addr_v4.ip()).await;
    let mut config =
        runtime_tun_config_with_fake_ip_ip_if_non_match_routed_freedom_outbound(unused_proxy_port);
    config.routing.rules.insert(
        0,
        RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: vec!["dns-route".to_owned()],
            networks: None,
            port_ranges: None,
            domain_matchers: None,
            ip_matchers: None,
            target: RoutingRuleTarget::Outbound("direct".to_owned()),
            local_os: Vec::new(),
        },
    );
    config.dns.tag = "dns-route".to_owned();
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "MOBILE.RESOLVER.EXAMPLE.COM.".to_owned(),
        port: dns_server.port(),
    }];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("mobile.resolver.example.com".to_owned()),
        DnsHostTarget::Ip(dns_server.ip()),
    )]);
    config.routing.domain_strategy = strategy;
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap()
    .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let dns_query = build_dns_a_query(0x1204, "www.example.com");
    let dns_request = ipv4_udp_packet(
        client_addr,
        53_001,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        &dns_query,
    );
    core.tun()
        .push_inbound(Bytes::from(dns_request))
        .await
        .unwrap();

    let dns_reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .and_then(dns_response_answer_ipv4)
            .is_some()
    })
    .await;
    let fake_ip = ipv4_udp_payload(&dns_reply)
        .and_then(dns_response_answer_ipv4)
        .unwrap();
    assert_in_fake_ip_pool(fake_ip);

    let request = ipv4_udp_packet(
        client_addr,
        49_153,
        fake_ip,
        echo_addr_v4.port(),
        b"hello tun ip if non match",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello tun ip if non match")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        fake_ip,
        echo_addr_v4.port(),
        client_addr,
        49_153,
        b"hello tun ip if non match",
    );
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_udp_vless_echo_scenario() {
    let (vless_addr, vless_handle) = spawn_fake_vless_udp_server().await;
    let echo_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let mut core = Core::new(runtime_tun_config_with_vless_server(vless_addr)).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let request = ipv4_udp_packet(
        client_addr,
        49153,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        b"hello tun vless udp",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello tun vless udp")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        client_addr,
        49153,
        b"hello tun vless udp",
    );
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_udp_vless_xudp_echo_scenario() {
    let (vless_addr, vless_handle) = spawn_fake_vless_xudp_server().await;
    let echo_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let mut core = Core::new(runtime_tun_config_with_vless_server(vless_addr)).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let request = ipv4_udp_packet(
        client_addr,
        49154,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        b"hello tun vless xudp",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello tun vless xudp")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        client_addr,
        49154,
        b"hello tun vless xudp",
    );
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_udp_vision_xudp_echo_scenario() {
    let (client_config, server_config) = tls_test_configs();
    let echo_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let (vless_addr, vless_handle) =
        spawn_fake_tls_vision_xudp_server(server_config, echo_addr).await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config = runtime_tun_config_with_tls_vision_vless_domain_server(
        "vless.test",
        vless_addr.port(),
        "vless.test",
    );
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));

    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(resolver), Arc::new(dialer)).unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let request = ipv4_udp_packet(
        client_addr,
        49154,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        b"hello vision xudp",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet)
            .map(|payload| payload == b"hello vision xudp")
            .unwrap_or(false)
    })
    .await;
    assert_ipv4_udp_packet(
        &reply,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        client_addr,
        49154,
        b"hello vision xudp",
    );
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_tun_regular_vision_udp443_rejection_scenario() {
    // Regular `xtls-rprx-vision` cannot carry UDP/443 (QUIC). Matching upstream
    // xray-core, the core must reject it and reply with ICMP port-unreachable so
    // the client falls back to TCP. No VLESS stream is ever opened, so no fake
    // server is contacted.
    let (client_config, _server_config) = tls_test_configs();
    let vless_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config = runtime_tun_config_with_tls_vision_vless_domain_server(
        "vless.test",
        vless_addr.port(),
        "vless.test",
    );
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));
    let mut core = Core::with_runtime_dependencies_and_tun_options(
        config,
        Arc::new(resolver),
        Arc::new(dialer),
        TunRuntimeOptions::default(),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    let request = ipv4_udp_packet(
        client_addr,
        49155,
        Ipv4Addr::LOCALHOST,
        443,
        b"hello vision xudp",
    );
    core.tun().push_inbound(Bytes::from(request)).await.unwrap();

    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_port_unreachable).await;
    // The ICMP port-unreachable is addressed back to the originating client.
    assert_eq!(&reply[16..20], &client_addr.octets());

    let stats = core.tun().stats().await;
    assert!(stats.udp_vision_udp443_rejections >= 1);
    assert_eq!(stats.udp_remote_open_events, 0);
    core.stop().await.unwrap();
}

/// The same port first sends to another port, which Vision carries over
/// XUDP: that destination becomes the port's full-cone leg, and UDP/443
/// from the port is still refused on its own.
async fn run_tun_regular_vision_udp443_beside_a_leg_scenario() {
    let (client_config, _server_config) = tls_test_configs();
    let vless_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        allocate_unused_loopback_port(),
    );
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config = runtime_tun_config_with_tls_vision_vless_domain_server(
        "vless.test",
        vless_addr.port(),
        "vless.test",
    );
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));
    let mut core = Core::with_runtime_dependencies_and_tun_options(
        config,
        Arc::new(resolver),
        Arc::new(dialer),
        TunRuntimeOptions::default(),
    )
    .unwrap();
    core.start().await.unwrap();

    let client_addr = Ipv4Addr::new(10, 10, 0, 2);
    for port in [5000, 443] {
        let request = ipv4_udp_packet(client_addr, 49156, Ipv4Addr::LOCALHOST, port, b"hello");
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
    }
    let reply = poll_tun_outbound_until(core.tun(), is_ipv4_icmp_port_unreachable).await;
    assert_eq!(&reply[16..20], &client_addr.octets());
    let stats = core.tun().stats().await;
    assert_eq!(stats.udp_vision_udp443_rejections, 1);
    core.stop().await.unwrap();
}

async fn run_tun_regular_vision_udp443_rejection_storm_scenario() {
    const FLOW_COUNT: usize = 256;

    for logging_enabled in [false, true] {
        let (client_config, _server_config) = tls_test_configs();
        let vless_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            allocate_unused_loopback_port(),
        );
        let resolver = StaticDnsResolver {
            domain: "vless.test",
            addr: vless_addr,
        };
        let config = runtime_tun_config_with_tls_vision_vless_domain_server(
            "vless.test",
            vless_addr.port(),
            "vless.test",
        );
        let dialer = TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(
            client_config,
        ));
        let mut core = Core::with_runtime_dependencies_and_tun_options(
            config,
            Arc::new(resolver),
            Arc::new(dialer),
            TunRuntimeOptions::default(),
        )
        .unwrap();
        let log_dir =
            logging_enabled.then(|| create_runtime_log_temp_dir("xray-rust-udp443-storm"));
        if let Some(log_dir) = &log_dir {
            core.set_runtime_logger(
                RuntimeLogger::new(RuntimeLogConfig::directory(&log_dir.path)).unwrap(),
            );
        }
        core.start().await.unwrap();

        let started = TokioInstant::now();
        let client_addr = Ipv4Addr::new(10, 10, 0, 2);
        for index in 0..FLOW_COUNT {
            let source_port = 40_000 + u16::try_from(index).unwrap();
            let request = ipv4_udp_packet(
                client_addr,
                source_port,
                Ipv4Addr::new(203, 0, 113, 9),
                443,
                b"instagram quic probe",
            );
            core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        }

        let deadline = TokioInstant::now() + Duration::from_secs(5);
        let stats = loop {
            while core.tun().try_poll_outbound().await.unwrap().is_some() {}
            let stats = core.tun().stats().await;
            if stats.udp_vision_udp443_rejections >= FLOW_COUNT as u64
                && stats.active_udp_flows == 0
            {
                break stats;
            }
            assert!(
                TokioInstant::now() < deadline,
                "timed out draining UDP/443 storm with logging={logging_enabled}: {stats:?}"
            );
            sleep(Duration::from_millis(5)).await;
        };

        assert_eq!(stats.udp_vision_udp443_rejections, FLOW_COUNT as u64);
        assert_eq!(stats.active_udp_flows, 0);
        assert_eq!(stats.udp_remote_open_events, 0);
        core.stop().await.unwrap();
        drop(core);

        if let Some(log_dir) = &log_dir {
            let error_log = std::fs::read_to_string(log_dir.path.join("xray-error.log")).unwrap();
            // Counted, not logged as an error each: apps retry QUIC all the time.
            assert!(!error_log.contains("udpVisionUDP443Rejected"));
            assert!(error_log.contains(&format!("udpVisionUDP443Rejections={FLOW_COUNT} ")));
        }
        eprintln!(
            "UDP/443 storm logging={logging_enabled} flows={FLOW_COUNT} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
}

async fn run_socks_to_routed_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config = runtime_config_with_routed_freedom_outbound(allocate_unused_loopback_port());

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello routed freedom").await.unwrap();
    let mut echoed = vec![0; "hello routed freedom".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello routed freedom");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_to_domain_routed_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let IpAddr::V4(echo_ip) = echo_addr.ip() else {
        panic!("loopback echo server must use IPv4");
    };
    let (dns_server, dns_handle) = spawn_udp_dns_a_responder(echo_ip).await;
    let mut config =
        runtime_config_with_domain_routed_freedom_outbound(allocate_unused_loopback_port());
    config.dns.servers = vec![DnsServerConfig::Domain {
        domain: "MOBILE.RESOLVER.EXAMPLE.COM.".to_owned(),
        port: dns_server.port(),
    }];
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("mobile.resolver.example.com".to_owned()),
        DnsHostTarget::Ip(dns_server.ip()),
    )]);

    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect_domain(&mut client, "api.example.com", echo_addr.port()).await;

    client
        .write_all(b"hello domain routed freedom")
        .await
        .unwrap();
    let mut echoed = vec![0; "hello domain routed freedom".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello domain routed freedom");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_route_only_http_sniffing_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config =
        runtime_socks_config_with_route_only_http_sniffing(allocate_unused_loopback_port());

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    let request = b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut echoed = vec![0; request.len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, request);
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_mapped_fake_ip_http_sniffing_precedence_scenario() {
    let mapped_domain = "mapped-a.example";
    let conflicting_domain = "sniffed-b.example";
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut config = runtime_listener_config_with_dns_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        DnsOutboundSettings::default(),
        vec![Network::Tcp],
    );
    config.inbounds[0].sniffing = Some(InboundSniffingConfig {
        enabled: true,
        dest_override: vec![SniffingDestination::Http],
        metadata_only: false,
        route_only: false,
        ..Default::default()
    });
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    let resolver = StaticDnsResolver {
        domain: mapped_domain,
        addr: echo_addr,
    };
    let mut core = Core::with_dns_resolver(config, Arc::new(resolver))
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut dns_client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(
        &mut dns_client,
        SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
    )
    .await;
    let query = build_dns_a_query(0x2258, mapped_domain);
    dns_client
        .write_all(&dns_tcp_stream_for_messages(std::slice::from_ref(&query)))
        .await
        .unwrap();
    let response_len = usize::from(dns_client.read_u16().await.unwrap());
    let mut response = vec![0_u8; response_len];
    dns_client.read_exact(&mut response).await.unwrap();
    let fake_ip = dns_response_answer_ipv4(&response).unwrap();
    drop(dns_client);

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, SocketAddr::from((fake_ip, echo_addr.port()))).await;
    let request = format!("GET / HTTP/1.1\r\nHost: {conflicting_domain}\r\n\r\n").into_bytes();
    client.write_all(&request).await.unwrap();
    let mut echoed = vec![0; request.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, request);

    drop(client);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_in_pool_unmapped_route_only_http_sniffing_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let mut config =
        runtime_socks_config_with_route_only_http_sniffing(allocate_unused_loopback_port());
    config.dns.fake_ip = Some(DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).unwrap(),
        pool_size: 32_768,
        ttl: 60,
    });
    config.dns.hosts = DomainHostIndex::from_iter([(
        DomainMatcher::Full("routed.example".to_owned()),
        DnsHostTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )]);
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(
        &mut client,
        SocketAddr::from((Ipv4Addr::new(198, 18, 20, 20), echo_addr.port())),
    )
    .await;
    let request = b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut echoed = vec![0; request.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, request);

    drop(client);
    core.stop().await.unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_route_only_http_sniffing_split_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config =
        runtime_socks_config_with_route_only_http_sniffing(allocate_unused_loopback_port());

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    let first = b"GET / HTTP/1.1\r\nHost: rout";
    let second = b"ed.example\r\n\r\n";
    client.write_all(first).await.unwrap();
    sleep(Duration::from_millis(10)).await;
    client.write_all(second).await.unwrap();

    let mut echoed = vec![0; first.len() + second.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed[..first.len()], first);
    assert_eq!(&echoed[first.len()..], second);

    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_to_ip_routed_freedom_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let config = runtime_config_with_ip_routed_freedom_outbound(allocate_unused_loopback_port());

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello ip routed freedom").await.unwrap();
    let mut echoed = vec![0; "hello ip routed freedom".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello ip routed freedom");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_to_resolved_ip_routed_freedom_echo_scenario(strategy: RoutingDomainStrategy) {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let resolver = StaticDnsResolver {
        domain: "ip-route.example.test",
        addr: echo_addr,
    };
    let mut config = runtime_config_with_ip_if_non_match_routed_freedom_outbound(
        InboundProtocol::Socks(Default::default()),
        "socks-in",
        allocate_unused_loopback_port(),
    );

    config.routing.domain_strategy = strategy;
    let mut core = Core::with_dns_resolver(config, Arc::new(resolver)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect_domain(&mut client, "ip-route.example.test", echo_addr.port()).await;

    client.write_all(b"hello ip if non match").await.unwrap();
    let mut echoed = vec![0; "hello ip if non match".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello ip if non match");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_http_to_vless_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (vless_addr, vless_handle) = spawn_fake_vless_server().await;
    let config = runtime_http_config_with_vless_server(vless_addr);

    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let http_addr = core.inbound_addr(Some("http-in")).unwrap();

    let mut client = TcpStream::connect(http_addr).await.unwrap();
    http_connect(&mut client, echo_addr).await;

    client.write_all(b"hello http runtime").await.unwrap();
    let mut echoed = vec![0; "hello http runtime".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello http runtime");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_http_to_resolved_ip_routed_freedom_echo_scenario(strategy: RoutingDomainStrategy) {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let IpAddr::V4(echo_ip) = echo_addr.ip() else {
        panic!("loopback echo server must use IPv4");
    };
    let (dns_server, dns_handle) = spawn_udp_dns_a_responder(echo_ip).await;
    let mut config = runtime_config_with_ip_if_non_match_routed_freedom_outbound(
        InboundProtocol::Http(Default::default()),
        "http-in",
        allocate_unused_loopback_port(),
    );
    config.dns.servers = vec![DnsServerConfig::Ip(dns_server)];

    config.routing.domain_strategy = strategy;
    let mut core = Core::with_tun_runtime_options(
        config,
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..TunRuntimeOptions::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();
    let http_addr = core.inbound_addr(Some("http-in")).unwrap();

    let mut client = TcpStream::connect(http_addr).await.unwrap();
    http_connect_domain(&mut client, "http-ip-route.example.test", echo_addr.port()).await;

    client
        .write_all(b"hello http ip if non match")
        .await
        .unwrap();
    let mut echoed = vec![0; "hello http ip if non match".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello http ip if non match");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), dns_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_socks_to_vless_tls_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (client_config, server_config) = tls_test_configs();
    let (vless_addr, vless_handle) = spawn_fake_tls_vless_server(server_config).await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config =
        runtime_config_with_tls_vless_domain_server("vless.test", vless_addr.port(), "vless.test");
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config));

    let mut core =
        Core::with_runtime_dependencies(config, Arc::new(resolver), Arc::new(dialer)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello tls runtime").await.unwrap();
    let mut echoed = vec![0; "hello tls runtime".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello tls runtime");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_domain_vless_server_echo_scenario() {
    let (echo_addr, echo_handle) = spawn_echo_server().await;
    let (vless_addr, vless_handle) = spawn_fake_vless_server().await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let config = runtime_config_with_vless_domain_server("vless.test", vless_addr.port());

    let mut core = Core::with_dns_resolver(config, Arc::new(resolver)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;

    client.write_all(b"hello dns runtime").await.unwrap();
    let mut echoed = vec![0; "hello dns runtime".len()];
    client.read_exact(&mut echoed).await.unwrap();

    assert_eq!(echoed, b"hello dns runtime");
    drop(client);
    core.stop().await.unwrap();

    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), echo_handle)
        .await
        .unwrap()
        .unwrap();
}

async fn run_domain_target_preservation_scenario(strategy: RoutingDomainStrategy) {
    let expected_target = Target::new(
        RoutingTargetAddr::Domain("example.com".to_owned()),
        443,
        RoutingNetwork::Tcp,
    );
    let (vless_addr, vless_handle) = spawn_vless_target_assertion_server(expected_target).await;
    let resolver = StaticDnsResolver {
        domain: "vless.test",
        addr: vless_addr,
    };
    let mut config = runtime_config_with_vless_domain_server("vless.test", vless_addr.port());

    config.routing.domain_strategy = strategy;
    if strategy == RoutingDomainStrategy::IpOnDemand {
        config.dns.hosts = DomainHostIndex::from_iter([(
            DomainMatcher::Full("example.com".to_owned()),
            DnsHostTarget::Ip("203.0.113.7".parse().unwrap()),
        )]);
        config.routing.rules = vec![RoutingRule {
            attributes: None,
            protocols: None,
            origin: Default::default(),
            inbound_tags: Vec::new(),
            networks: None,
            port_ranges: None,
            domain_matchers: None,
            ip_matchers: Some(ip_matcher_set(
                IpCidr::new("203.0.113.7".parse().unwrap(), 32).unwrap(),
            )),
            target: RoutingRuleTarget::Outbound("proxy".to_owned()),
            local_os: Vec::new(),
        }];
    }

    let mut core = Core::with_dns_resolver(config, Arc::new(resolver)).unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();

    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect_domain(&mut client, "example.com", 443).await;
    // The VLESS header waits for the first payload, as in Xray-core.
    client.write_all(b"x").await.unwrap();
    timeout(Duration::from_secs(1), vless_handle)
        .await
        .unwrap()
        .unwrap();

    drop(client);
    core.stop().await.unwrap();
}

struct TunTcpClient {
    iface: SmolInterface,
    device: TestPacketDevice,
    sockets: SocketSet<'static>,
    tcp: SocketHandle,
}

impl TunTcpClient {
    fn new() -> Self {
        Self::with_mtu(1500, 8192)
    }

    fn with_mtu(mtu: usize, buffer_size: usize) -> Self {
        let mut device = TestPacketDevice::new(mtu);
        let mut iface_config = SmolInterfaceConfig::new(SmolHardwareAddress::Ip);
        iface_config.random_seed = 0x7475_6e74_6573_7401;
        let mut iface = SmolInterface::new(iface_config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(SmolIpCidr::new(SmolIpAddress::v4(10, 10, 0, 2), 24))
                .unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(SmolIpv4Address::new(10, 10, 0, 1))
            .unwrap();

        let mut tcp_socket = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; buffer_size]),
            smol_tcp::SocketBuffer::new(vec![0; buffer_size]),
        );
        // Keep the synthetic local link independent of Cargo's unified
        // congestion-control features enabled for the WireGuard Internet path.
        tcp_socket.set_congestion_control(smol_tcp::CongestionControl::None);
        let mut sockets = SocketSet::new(Vec::new());
        let tcp = sockets.add(tcp_socket);

        Self {
            iface,
            device,
            sockets,
            tcp,
        }
    }

    fn connect(&mut self, target: SocketAddr) {
        let SocketAddr::V4(target) = target else {
            panic!("TUN TCP test client currently covers IPv4 targets only");
        };
        self.sockets
            .get_mut::<smol_tcp::Socket>(self.tcp)
            .connect(self.iface.context(), (*target.ip(), target.port()), 49152)
            .unwrap();
    }

    fn may_send(&mut self) -> bool {
        self.sockets.get::<smol_tcp::Socket>(self.tcp).may_send()
    }

    fn is_open(&mut self) -> bool {
        self.sockets.get::<smol_tcp::Socket>(self.tcp).is_open()
    }

    /// False once the remote end has closed its side.
    fn may_recv(&mut self) -> bool {
        self.sockets.get::<smol_tcp::Socket>(self.tcp).may_recv()
    }

    fn send_payload(&mut self, payload: &[u8]) {
        self.sockets
            .get_mut::<smol_tcp::Socket>(self.tcp)
            .send_slice(payload)
            .unwrap();
    }

    fn recv_available(&mut self) -> Vec<u8> {
        let mut received = Vec::new();
        let socket = self.sockets.get_mut::<smol_tcp::Socket>(self.tcp);
        while socket.can_recv() {
            socket
                .recv(|data| {
                    received.extend_from_slice(data);
                    (data.len(), ())
                })
                .unwrap();
        }
        received
    }

    fn poll(&mut self) {
        self.iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
    }
}

struct TunTcpMultiClient {
    iface: SmolInterface,
    device: TestPacketDevice,
    sockets: SocketSet<'static>,
    tcp: Vec<SocketHandle>,
}

impl TunTcpMultiClient {
    fn new(flow_count: usize) -> Self {
        let mut device = TestPacketDevice::new(1500);
        let mut iface_config = SmolInterfaceConfig::new(SmolHardwareAddress::Ip);
        iface_config.random_seed = 0x7475_6e74_6573_7402;
        let mut iface = SmolInterface::new(iface_config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(SmolIpCidr::new(SmolIpAddress::v4(10, 10, 0, 2), 24))
                .unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(SmolIpv4Address::new(10, 10, 0, 1))
            .unwrap();

        let mut sockets = SocketSet::new(Vec::new());
        let tcp = (0..flow_count)
            .map(|_| {
                let mut socket = smol_tcp::Socket::new(
                    smol_tcp::SocketBuffer::new(vec![0; 8192]),
                    smol_tcp::SocketBuffer::new(vec![0; 8192]),
                );
                socket.set_congestion_control(smol_tcp::CongestionControl::None);
                sockets.add(socket)
            })
            .collect();

        Self {
            iface,
            device,
            sockets,
            tcp,
        }
    }

    fn connect_all(&mut self, target: SocketAddr) {
        self.connect_targets(|_| target);
    }

    fn connect_targets(&mut self, mut target_for_index: impl FnMut(usize) -> SocketAddr) {
        for (index, handle) in self.tcp.iter().copied().enumerate() {
            let SocketAddr::V4(target) = target_for_index(index) else {
                panic!("TUN TCP test client currently covers IPv4 targets only");
            };
            let target_endpoint = (*target.ip(), target.port());
            let source_port = 49152 + u16::try_from(index).unwrap();
            self.sockets
                .get_mut::<smol_tcp::Socket>(handle)
                .connect(self.iface.context(), target_endpoint, source_port)
                .unwrap();
        }
    }

    fn all_may_send(&mut self) -> bool {
        self.tcp
            .iter()
            .copied()
            .all(|handle| self.sockets.get::<smol_tcp::Socket>(handle).may_send())
    }

    fn send_payload(&mut self, index: usize, payload: &[u8]) {
        self.sockets
            .get_mut::<smol_tcp::Socket>(self.tcp[index])
            .send_slice(payload)
            .unwrap();
    }

    fn recv_available(&mut self, index: usize) -> Vec<u8> {
        let mut received = Vec::new();
        let socket = self.sockets.get_mut::<smol_tcp::Socket>(self.tcp[index]);
        while socket.can_recv() {
            socket
                .recv(|data| {
                    received.extend_from_slice(data);
                    (data.len(), ())
                })
                .unwrap();
        }
        received
    }

    fn poll(&mut self) {
        self.iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
    }

    fn state_summary(&self) -> String {
        self.tcp
            .iter()
            .copied()
            .enumerate()
            .map(|(index, handle)| {
                let socket = self.sockets.get::<smol_tcp::Socket>(handle);
                format!(
                    "#{index}:open={} active={} may_send={} can_recv={}",
                    socket.is_open(),
                    socket.is_active(),
                    socket.may_send(),
                    socket.can_recv()
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

async fn pump_tun_until(
    client: &mut TunTcpClient,
    tun: &TunEndpoint,
    is_done: impl FnMut(&mut TunTcpClient) -> bool,
) {
    pump_tun_until_with_timeout(client, tun, Duration::from_millis(750), is_done).await;
}

async fn pump_tun_until_with_timeout(
    client: &mut TunTcpClient,
    tun: &TunEndpoint,
    wait: Duration,
    mut is_done: impl FnMut(&mut TunTcpClient) -> bool,
) {
    let deadline = TokioInstant::now() + wait;
    loop {
        client.poll();
        while let Some(packet) = client.device.pop_outbound() {
            tun.push_inbound(packet).await.unwrap();
        }
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            client.device.push_inbound(packet);
        }
        client.poll();

        if is_done(client) {
            return;
        }
        assert!(
            TokioInstant::now() < deadline,
            "timed out waiting for TUN TCP client state"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

async fn pump_multi_tun_until(
    client: &mut TunTcpMultiClient,
    tun: &TunEndpoint,
    mut is_done: impl FnMut(&mut TunTcpMultiClient) -> bool,
) {
    let deadline = TokioInstant::now() + Duration::from_millis(1500);
    loop {
        client.poll();
        while let Some(packet) = client.device.pop_outbound() {
            tun.push_inbound(packet).await.unwrap();
        }
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            client.device.push_inbound(packet);
        }
        client.poll();

        if is_done(client) {
            return;
        }
        assert!(
            TokioInstant::now() < deadline,
            "timed out waiting for concurrent TUN TCP client state: {}",
            client.state_summary()
        );
        sleep(Duration::from_millis(5)).await;
    }
}

async fn pump_multi_tun_once(client: &mut TunTcpMultiClient, tun: &TunEndpoint) {
    client.poll();
    while let Some(packet) = client.device.pop_outbound() {
        tun.push_inbound(packet).await.unwrap();
    }
    while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
        client.device.push_inbound(packet);
    }
    client.poll();
    sleep(Duration::from_millis(1)).await;
}

async fn pump_tun_once(client: &mut TunTcpClient, tun: &TunEndpoint) {
    client.poll();
    while let Some(packet) = client.device.pop_outbound() {
        tun.push_inbound(packet).await.unwrap();
    }
    while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
        client.device.push_inbound(packet);
    }
    client.poll();
    sleep(Duration::from_millis(1)).await;
}

async fn poll_tun_outbound_until(tun: &TunEndpoint, is_done: impl FnMut(&[u8]) -> bool) -> Bytes {
    poll_tun_outbound_until_with_timeout(tun, Duration::from_millis(750), is_done).await
}

async fn poll_tun_outbound_until_with_timeout(
    tun: &TunEndpoint,
    wait: Duration,
    mut is_done: impl FnMut(&[u8]) -> bool,
) -> Bytes {
    let deadline = TokioInstant::now() + wait;
    loop {
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            if is_done(&packet) {
                return packet;
            }
        }

        assert!(
            TokioInstant::now() < deadline,
            "timed out waiting for TUN outbound packet"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

fn malformed_tun_packet(index: usize) -> Bytes {
    let len = index % 97;
    let mut packet = vec![0; len];
    let mut state = (index as u64)
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    for byte in &mut packet {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *byte = state.wrapping_mul(2_685_821_657_736_338_717) as u8;
    }

    match index % 4 {
        0 => {
            if !packet.is_empty() {
                packet[0] = 0x45;
            }
            if packet.len() > 9 {
                packet[9] = UDP_PROTOCOL;
            }
        }
        1 => {
            if !packet.is_empty() {
                packet[0] = 0x60;
            }
            if packet.len() > 6 {
                packet[6] = UDP_PROTOCOL;
            }
        }
        2 => {
            if !packet.is_empty() {
                packet[0] = 0x45;
            }
            if packet.len() > 9 {
                packet[9] = 6;
            }
            if packet.len() > 33 {
                packet[33] = 0;
            }
        }
        _ => {
            if !packet.is_empty() {
                packet[0] &= 0x0f;
            }
        }
    }

    Bytes::from(packet)
}

fn ipv4_icmp_echo_request(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    ident: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total_len = 20 + icmp_len;
    let mut packet = vec![0; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = ICMPV4_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let icmp = &mut packet[20..];
    icmp[0] = 8;
    icmp[4..6].copy_from_slice(&ident.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let icmp_checksum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());

    packet
}

fn ipv6_icmp_echo_request(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    ident: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total_len = 40 + icmp_len;
    let mut packet = vec![0; total_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    packet[6] = ICMPV6_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let icmp = &mut packet[40..];
    icmp[0] = 128;
    icmp[4..6].copy_from_slice(&ident.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let checksum = ipv6_transport_checksum(source, destination, ICMPV6_PROTOCOL, icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

    packet
}

fn ipv4_udp_packet(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut packet = vec![0; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv4_udp_checksum(source, destination, udp));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    packet
}

fn is_ipv4_icmp_echo_reply(packet: &[u8]) -> bool {
    packet.len() >= 28 && packet[0] >> 4 == 4 && packet[9] == ICMPV4_PROTOCOL && packet[20] == 0
}

fn is_ipv4_icmp_port_unreachable(packet: &[u8]) -> bool {
    packet.len() >= 28
        && packet[0] >> 4 == 4
        && packet[9] == ICMPV4_PROTOCOL
        && packet[20] == 3
        && packet[21] == 3
}

fn is_ipv6_icmp_echo_reply(packet: &[u8]) -> bool {
    packet.len() >= 48 && packet[0] >> 4 == 6 && packet[6] == ICMPV6_PROTOCOL && packet[40] == 129
}

fn ipv4_udp_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != UDP_PROTOCOL {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let udp_len = usize::from(u16::from_be_bytes([
        packet[header_len + 4],
        packet[header_len + 5],
    ]));
    if udp_len < 8 || packet.len() < header_len + udp_len {
        return None;
    }
    Some(&packet[header_len + 8..header_len + udp_len])
}

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    build_dns_query(id, domain, 1, 1)
}

fn build_dns_https_query(id: u16, domain: &str) -> Vec<u8> {
    build_dns_query(id, domain, 65, 1)
}

fn build_dns_query(id: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&qclass.to_be_bytes());
    packet
}

fn dns_test_wire_name_end(packet: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    loop {
        let label_len = *packet.get(offset)?;
        if label_len & 0xc0 == 0xc0 {
            packet.get(offset.checked_add(1)?)?;
            return offset.checked_add(2);
        }
        if label_len & 0xc0 != 0 || label_len > 63 {
            return None;
        }
        offset = offset.checked_add(1)?;
        if label_len == 0 {
            return Some(offset);
        }
        offset = offset.checked_add(usize::from(label_len))?;
        packet.get(offset.checked_sub(1)?)?;
    }
}

fn dns_query_record_type(packet: &[u8]) -> Option<u16> {
    let name_end = dns_test_wire_name_end(packet, 12)?;
    let record_type = packet.get(name_end..name_end.checked_add(2)?)?;
    Some(u16::from_be_bytes([record_type[0], record_type[1]]))
}

fn dns_response_first_answer_ttl(packet: &[u8]) -> Option<u32> {
    if u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) == 0 {
        return None;
    }
    let question_name_end = dns_test_wire_name_end(packet, 12)?;
    let answer_name_start = question_name_end.checked_add(4)?;
    let answer_name_end = dns_test_wire_name_end(packet, answer_name_start)?;
    let ttl_start = answer_name_end.checked_add(4)?;
    let ttl = packet.get(ttl_start..ttl_start.checked_add(4)?)?;
    Some(u32::from_be_bytes([ttl[0], ttl[1], ttl[2], ttl[3]]))
}

fn dns_response_answer_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 16 {
        return None;
    }
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    if answer_count == 0 {
        return None;
    }
    let mut offset = 12usize;
    loop {
        let len = usize::from(*packet.get(offset)?);
        offset += 1;
        if len == 0 {
            break;
        }
        offset = offset.checked_add(len)?;
        if offset > packet.len() {
            return None;
        }
    }
    offset = offset.checked_add(4)?;
    if packet.get(offset)? & 0xc0 != 0xc0 {
        return None;
    }
    offset = offset.checked_add(2 + 2 + 2 + 4)?;
    let rdlen = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    offset += 2;
    if rdlen != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        *packet.get(offset)?,
        *packet.get(offset + 1)?,
        *packet.get(offset + 2)?,
        *packet.get(offset + 3)?,
    ))
}

fn assert_ipv4_icmp_echo_reply(
    packet: &[u8],
    source: Ipv4Addr,
    destination: Ipv4Addr,
    ident: u16,
    sequence: u16,
    payload: &[u8],
) {
    assert_eq!(packet[0] >> 4, 4);
    assert_eq!(packet[9], ICMPV4_PROTOCOL);
    assert_eq!(&packet[12..16], &source.octets());
    assert_eq!(&packet[16..20], &destination.octets());
    assert_eq!(internet_checksum(&packet[..20]), 0);

    let icmp = &packet[20..];
    assert_eq!(icmp[0], 0);
    assert_eq!(icmp[1], 0);
    assert_eq!(internet_checksum(icmp), 0);
    assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), ident);
    assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), sequence);
    assert_eq!(&icmp[8..], payload);
}

fn assert_ipv6_icmp_echo_reply(
    packet: &[u8],
    source: Ipv6Addr,
    destination: Ipv6Addr,
    ident: u16,
    sequence: u16,
    payload: &[u8],
) {
    assert_eq!(packet[0] >> 4, 6);
    assert_eq!(packet[6], ICMPV6_PROTOCOL);
    assert_eq!(&packet[8..24], &source.octets());
    assert_eq!(&packet[24..40], &destination.octets());

    let icmp = &packet[40..];
    assert_eq!(icmp[0], 129);
    assert_eq!(icmp[1], 0);
    assert_eq!(
        ipv6_transport_checksum(source, destination, ICMPV6_PROTOCOL, icmp),
        0
    );
    assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), ident);
    assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), sequence);
    assert_eq!(&icmp[8..], payload);
}

fn assert_ipv4_udp_packet(
    packet: &[u8],
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) {
    assert_eq!(packet[0] >> 4, 4);
    assert_eq!(packet[9], UDP_PROTOCOL);
    assert_eq!(&packet[12..16], &source.octets());
    assert_eq!(&packet[16..20], &destination.octets());
    assert_eq!(internet_checksum(&packet[..20]), 0);

    let udp = &packet[20..];
    assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), source_port);
    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), destination_port);
    assert_eq!(
        u16::from_be_bytes([udp[4], udp[5]]),
        (8 + payload.len()) as u16
    );
    assert_eq!(ipv4_udp_checksum(source, destination, udp), 0);
    assert_eq!(&udp[8..], payload);
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&byte) = chunks.remainder().first() {
        sum += u32::from(byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv6_transport_checksum(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + payload.len());
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_header]);
    pseudo.extend_from_slice(payload);
    internet_checksum(&pseudo)
}

fn ipv4_udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&[0, UDP_PROTOCOL]);
    pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp);
    internet_checksum(&pseudo)
}

fn nonzero_udp_checksum(checksum: u16) -> u16 {
    if checksum == 0 {
        u16::MAX
    } else {
        checksum
    }
}

#[derive(Debug)]
struct TestPacketDevice {
    mtu: usize,
    inbound: VecDeque<Bytes>,
    outbound: VecDeque<Bytes>,
}

impl TestPacketDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
        }
    }

    fn push_inbound(&mut self, packet: Bytes) {
        self.inbound.push_back(packet);
    }

    fn pop_outbound(&mut self) -> Option<Bytes> {
        self.outbound.pop_front()
    }
}

impl SmolDevice for TestPacketDevice {
    type RxToken<'a>
        = TestRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TestTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((
            TestRxToken { packet },
            TestTxToken {
                mtu: self.mtu,
                outbound: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TestTxToken {
            mtu: self.mtu,
            outbound: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> SmolDeviceCapabilities {
        let mut capabilities = SmolDeviceCapabilities::default();
        capabilities.medium = SmolMedium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = None;
        capabilities.checksum = ChecksumCapabilities::default();
        capabilities
    }
}

#[derive(Debug)]
struct TestRxToken {
    packet: Bytes,
}

impl SmolRxToken for TestRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

#[derive(Debug)]
struct TestTxToken<'a> {
    mtu: usize,
    outbound: &'a mut VecDeque<Bytes>,
}

impl SmolTxToken for TestTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len.min(self.mtu)];
        let result = f(&mut packet);
        self.outbound.push_back(Bytes::from(packet));
        result
    }
}

async fn spawn_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut read_half, mut write_half) = stream.split();
        tokio::io::copy(&mut read_half, &mut write_half)
            .await
            .unwrap();
    });
    (addr, handle)
}

async fn spawn_tcp_accept_probe() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_for_task = Arc::clone(&accepted);
    let handle = tokio::spawn(async move {
        if timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_ok()
        {
            accepted_for_task.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, accepted, handle)
}

async fn spawn_multi_echo_server(connection_count: usize) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut handles = Vec::with_capacity(connection_count);
        for _ in 0..connection_count {
            let (mut stream, _) = listener.accept().await.unwrap();
            handles.push(tokio::spawn(async move {
                let (mut read_half, mut write_half) = stream.split();
                let _ = tokio::io::copy(&mut read_half, &mut write_half).await;
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
    });
    (addr, handle)
}

struct RuntimeLogTempDir {
    path: std::path::PathBuf,
}

impl Drop for RuntimeLogTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn create_runtime_log_temp_dir(prefix: &str) -> RuntimeLogTempDir {
    let base = std::env::temp_dir();
    for attempt in 0..100 {
        let path = base.join(format!("{prefix}-{}-{attempt}", std::process::id()));
        match std::fs::create_dir(&path) {
            Ok(()) => return RuntimeLogTempDir { path },
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create temp log dir {path:?}: {error}"),
        }
    }
    panic!("failed to allocate temp log dir for {prefix}");
}

async fn spawn_udp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        socket.send_to(&buffer[..len], peer).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_ipv6_udp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        socket.send_to(&buffer[..len], peer).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_udp_dns_responder(extra_bytes: usize) -> (SocketAddr, JoinHandle<()>) {
    spawn_udp_dns_responder_with_transaction_id(extra_bytes, None).await
}

async fn spawn_udp_dns_wrong_question_then_valid_responder() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 1232];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = &buffer[..len];
        let transaction_id = u16::from_be_bytes([query[0], query[1]]);
        let mut unrelated = build_dns_query(transaction_id, "unrelated.example", 65, 1);
        unrelated[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        socket.send_to(&unrelated, peer).await.unwrap();

        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        socket.send_to(&response, peer).await.unwrap();
    });
    (addr, handle)
}

#[derive(Clone)]
struct ObservedUdpDnsProbe {
    queries: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ObservedUdpDnsProbe {
    fn snapshot(&self) -> Vec<Vec<u8>> {
        self.queries.lock().unwrap().clone()
    }
}

struct ObservedUdpDnsServer {
    addr: SocketAddr,
    probe: ObservedUdpDnsProbe,
    shutdown: Arc<Notify>,
    handle: JoinHandle<()>,
}

impl ObservedUdpDnsServer {
    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn probe(&self) -> ObservedUdpDnsProbe {
        self.probe.clone()
    }

    async fn stop(self) {
        self.shutdown.notify_one();
        timeout(Duration::from_secs(1), self.handle)
            .await
            .unwrap()
            .unwrap();
    }
}

async fn spawn_observed_udp_dns_a_server(answer: Ipv4Addr) -> ObservedUdpDnsServer {
    spawn_observed_udp_dns_a_server_with_delay(answer, Duration::ZERO).await
}

async fn spawn_observed_udp_dns_a_server_with_delay(
    answer: Ipv4Addr,
    response_delay: Duration,
) -> ObservedUdpDnsServer {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let queries = Arc::new(Mutex::new(Vec::new()));
    let queries_for_task = Arc::clone(&queries);
    let shutdown = Arc::new(Notify::new());
    let shutdown_for_task = Arc::clone(&shutdown);
    let handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 1232];
        loop {
            let received = tokio::select! {
                received = socket.recv_from(&mut buffer) => Some(received.unwrap()),
                () = shutdown_for_task.notified() => None,
            };
            let Some((len, peer)) = received else {
                return;
            };
            let query = &buffer[..len];
            queries_for_task.lock().unwrap().push(query.to_vec());
            let response = match dns_query_record_type(query) {
                Some(1) => build_dns_a_response_for_query(query, answer),
                Some(28) => build_dns_nodata_response_for_query(query),
                record_type => panic!("unexpected observed DNS query type {record_type:?}"),
            };
            sleep(response_delay).await;
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    ObservedUdpDnsServer {
        addr,
        probe: ObservedUdpDnsProbe { queries },
        shutdown,
        handle,
    }
}

async fn spawn_udp_dns_a_responder(answer: Ipv4Addr) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for _ in 0..2 {
            let mut buffer = [0_u8; 1232];
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..len];
            assert!(query.len() >= 16, "DNS query must contain a question");
            let response = match u16::from_be_bytes([query[len - 4], query[len - 3]]) {
                1 => build_dns_a_response_for_query(query, answer),
                28 => build_dns_nodata_response_for_query(query),
                record_type => panic!("unexpected DNS query type {record_type}"),
            };
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (addr, handle)
}

async fn spawn_tcp_dns_responder() -> (SocketAddr, JoinHandle<()>) {
    spawn_tcp_dns_responder_with_flags(0x8180).await
}

#[derive(Debug, Clone)]
struct ScriptedDnsTcpConnection {
    expected_queries: Vec<Vec<u8>>,
    actions: Vec<ScriptedDnsTcpAction>,
}

#[derive(Debug, Clone)]
enum ScriptedDnsTcpAction {
    Delay(Duration),
    Reply {
        query_index: usize,
        flags: u16,
    },
    WrongQuestion {
        query_index: usize,
        domain: String,
        flags: u16,
    },
    MalformedMatching {
        query_index: usize,
    },
    Close,
    Hang,
    ExpectEof,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScriptedDnsTcpTranscript {
    accepted_connections: usize,
    received_queries: Vec<Vec<u8>>,
    received_by_connection: Vec<Vec<Vec<u8>>>,
    sent_responses: Vec<Vec<u8>>,
    observed_eof_connections: Vec<usize>,
}

#[derive(Clone)]
struct ScriptedDnsTcpProbe {
    transcript: Arc<Mutex<ScriptedDnsTcpTranscript>>,
    changed: Arc<Notify>,
}

impl ScriptedDnsTcpProbe {
    fn snapshot(&self) -> ScriptedDnsTcpTranscript {
        self.transcript.lock().unwrap().clone()
    }

    fn received_query_count(&self) -> usize {
        self.transcript.lock().unwrap().received_queries.len()
    }

    fn observed_eof_count(&self) -> usize {
        self.transcript
            .lock()
            .unwrap()
            .observed_eof_connections
            .len()
    }

    async fn wait_for_received_queries(&self, expected_count: usize) {
        timeout(Duration::from_secs(1), async {
            loop {
                if self.received_query_count() >= expected_count {
                    return;
                }
                self.changed.notified().await;
            }
        })
        .await
        .expect("scripted DNS TCP responder did not receive expected queries");
    }

    async fn wait_for_observed_eof(&self, expected_count: usize) {
        timeout(Duration::from_secs(1), async {
            loop {
                if self.observed_eof_count() >= expected_count {
                    return;
                }
                self.changed.notified().await;
            }
        })
        .await
        .expect("scripted DNS TCP responder did not observe expected EOF");
    }
}

struct ScriptedDnsTcpServer {
    addr: SocketAddr,
    probe: ScriptedDnsTcpProbe,
    shutdown: Arc<Notify>,
    handle: JoinHandle<()>,
}

impl ScriptedDnsTcpServer {
    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn probe(&self) -> ScriptedDnsTcpProbe {
        self.probe.clone()
    }

    async fn stop(self) {
        self.shutdown.notify_one();
        await_scripted_dns_tcp_server(self.handle).await;
    }

    async fn finish(self) {
        await_scripted_dns_tcp_server(self.handle).await;
    }
}

async fn await_scripted_dns_tcp_server(mut handle: JoinHandle<()>) {
    match timeout(Duration::from_secs(1), &mut handle).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            panic!("scripted DNS TCP responder did not finish");
        }
    }
}

async fn spawn_scripted_dns_tcp_server(
    scripts: Vec<ScriptedDnsTcpConnection>,
) -> ScriptedDnsTcpServer {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let transcript = Arc::new(Mutex::new(ScriptedDnsTcpTranscript::default()));
    let changed = Arc::new(Notify::new());
    let shutdown = Arc::new(Notify::new());
    let transcript_for_task = Arc::clone(&transcript);
    let changed_for_task = Arc::clone(&changed);
    let shutdown_for_task = Arc::clone(&shutdown);
    let handle = tokio::spawn(async move {
        for script in scripts {
            let accepted = tokio::select! {
                accepted = listener.accept() => Some(accepted.unwrap()),
                () = shutdown_for_task.notified() => None,
            };
            let Some((mut stream, _)) = accepted else {
                return;
            };
            let connection_index = {
                let mut transcript = transcript_for_task.lock().unwrap();
                transcript.accepted_connections += 1;
                transcript.received_by_connection.push(Vec::new());
                transcript.accepted_connections - 1
            };
            changed_for_task.notify_one();

            let should_stop = run_scripted_dns_tcp_connection(
                &mut stream,
                connection_index,
                script,
                &transcript_for_task,
                &changed_for_task,
                &shutdown_for_task,
            )
            .await;
            if should_stop {
                return;
            }
        }
    });
    ScriptedDnsTcpServer {
        addr,
        probe: ScriptedDnsTcpProbe {
            transcript,
            changed,
        },
        shutdown,
        handle,
    }
}

async fn run_scripted_dns_tcp_connection(
    stream: &mut TcpStream,
    connection_index: usize,
    script: ScriptedDnsTcpConnection,
    transcript: &Arc<Mutex<ScriptedDnsTcpTranscript>>,
    changed: &Arc<Notify>,
    shutdown: &Arc<Notify>,
) -> bool {
    let mut received_queries = Vec::with_capacity(script.expected_queries.len());
    for expected_query in script.expected_queries {
        let query_len = usize::from(stream.read_u16().await.unwrap());
        let mut query = vec![0_u8; query_len];
        stream.read_exact(&mut query).await.unwrap();
        assert_eq!(query, expected_query);
        {
            let mut transcript = transcript.lock().unwrap();
            transcript.received_queries.push(query.clone());
            transcript.received_by_connection[connection_index].push(query.clone());
        }
        changed.notify_one();
        received_queries.push(query);
    }

    for action in script.actions {
        match action {
            ScriptedDnsTcpAction::Delay(delay) => {
                tokio::select! {
                    () = sleep(delay) => {}
                    () = shutdown.notified() => return true,
                }
            }
            ScriptedDnsTcpAction::Reply { query_index, flags } => {
                let query = received_queries
                    .get(query_index)
                    .expect("scripted DNS TCP reply query index");
                let response = dns_response_for_query_with_flags(query, flags);
                write_scripted_dns_tcp_response(stream, &response, transcript).await;
            }
            ScriptedDnsTcpAction::WrongQuestion {
                query_index,
                domain,
                flags,
            } => {
                let query = received_queries
                    .get(query_index)
                    .expect("scripted DNS TCP wrong-question query index");
                let transaction_id = u16::from_be_bytes([query[0], query[1]]);
                let mut response = build_dns_a_query(transaction_id, &domain);
                response[2..4].copy_from_slice(&flags.to_be_bytes());
                write_scripted_dns_tcp_response(stream, &response, transcript).await;
            }
            ScriptedDnsTcpAction::MalformedMatching { query_index } => {
                let query = received_queries
                    .get(query_index)
                    .expect("scripted malformed DNS TCP response query index");
                let response = malformed_matching_dns_response(query);
                write_scripted_dns_tcp_response(stream, &response, transcript).await;
            }
            ScriptedDnsTcpAction::Close => {
                stream.shutdown().await.unwrap();
                return false;
            }
            ScriptedDnsTcpAction::Hang => {
                shutdown.notified().await;
                return true;
            }
            ScriptedDnsTcpAction::ExpectEof => {
                let mut byte = [0_u8; 1];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
                transcript
                    .lock()
                    .unwrap()
                    .observed_eof_connections
                    .push(connection_index);
                changed.notify_one();
            }
        }
    }
    false
}

fn malformed_matching_dns_response(query: &[u8]) -> Vec<u8> {
    let mut response = dns_success_response_for_query(query);
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&[192, 0]);
    response
}

async fn write_scripted_dns_tcp_response(
    stream: &mut TcpStream,
    response: &[u8],
    transcript: &Arc<Mutex<ScriptedDnsTcpTranscript>>,
) {
    stream
        .write_u16(u16::try_from(response.len()).unwrap())
        .await
        .unwrap();
    stream.write_all(response).await.unwrap();
    stream.flush().await.unwrap();
    transcript
        .lock()
        .unwrap()
        .sent_responses
        .push(response.to_vec());
}

async fn reply_to_expected_dns_tcp_queries<S>(stream: &mut S, expected_query_stream: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let expected_queries =
        complete_dns_tcp_messages(expected_query_stream).expect("complete DNS-over-TCP queries");
    for expected_query in expected_queries {
        let query_len = usize::from(stream.read_u16().await.unwrap());
        let mut query = vec![0_u8; query_len];
        stream.read_exact(&mut query).await.unwrap();
        assert_eq!(query, expected_query);

        let response = dns_success_response_for_query(&query);
        stream
            .write_u16(u16::try_from(response.len()).unwrap())
            .await
            .unwrap();
        stream.write_all(&response).await.unwrap();
    }
}

async fn spawn_tcp_dns_stream_responder(
    expected_query_stream: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        reply_to_expected_dns_tcp_queries(&mut tcp, &expected_query_stream).await;
    });
    (addr, handle)
}

async fn spawn_tcp_dns_responder_with_flags(response_flags: u16) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let query_len = usize::from(tcp.read_u16().await.unwrap());
        let mut response = vec![0_u8; query_len];
        tcp.read_exact(&mut response).await.unwrap();
        response[2..4].copy_from_slice(&response_flags.to_be_bytes());
        tcp.write_u16(u16::try_from(response.len()).unwrap())
            .await
            .unwrap();
        tcp.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn read_and_reply_to_dns_tcp_query(stream: &mut TcpStream) {
    let query_len = usize::from(stream.read_u16().await.unwrap());
    let mut query = vec![0_u8; query_len];
    stream.read_exact(&mut query).await.unwrap();
    let response = dns_success_response_for_query(&query);
    stream
        .write_u16(u16::try_from(response.len()).unwrap())
        .await
        .unwrap();
    stream.write_all(&response).await.unwrap();
    stream.flush().await.unwrap();
}

async fn spawn_persistent_tcp_dns_responder(query_count: usize) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        for _ in 0..query_count {
            read_and_reply_to_dns_tcp_query(&mut tcp).await;
        }
    });
    (addr, handle)
}

async fn spawn_stale_tcp_dns_responder() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        read_and_reply_to_dns_tcp_query(&mut first).await;
        first.shutdown().await.unwrap();
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        read_and_reply_to_dns_tcp_query(&mut second).await;
    });
    (addr, handle)
}

async fn spawn_reused_timeout_tcp_dns_responder() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut reused, _) = listener.accept().await.unwrap();
        read_and_reply_to_dns_tcp_query(&mut reused).await;

        let stalled_query_len = usize::from(reused.read_u16().await.unwrap());
        let mut stalled_query = vec![0_u8; stalled_query_len];
        reused.read_exact(&mut stalled_query).await.unwrap();

        let (mut fresh, _) = listener.accept().await.unwrap();
        let fresh_query_len = usize::from(fresh.read_u16().await.unwrap());
        let mut fresh_query = vec![0_u8; fresh_query_len];
        fresh.read_exact(&mut fresh_query).await.unwrap();
        assert_eq!(fresh_query, stalled_query);
        let response = dns_success_response_for_query(&fresh_query);
        fresh
            .write_u16(u16::try_from(response.len()).unwrap())
            .await
            .unwrap();
        fresh.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_delayed_pooled_tcp_dns_responder(
    query_count: usize,
    response_delay: Duration,
) -> (SocketAddr, JoinHandle<()>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let accepted_for_task = Arc::clone(&accepted_connections);
    let handle = tokio::spawn(async move {
        let completed_queries = Arc::new(AtomicUsize::new(0));
        let all_queries_completed = Arc::new(Notify::new());
        let mut handlers = JoinSet::new();
        while completed_queries.load(Ordering::Relaxed) < query_count {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    accepted_for_task.fetch_add(1, Ordering::Relaxed);
                    let completed_queries = Arc::clone(&completed_queries);
                    let all_queries_completed = Arc::clone(&all_queries_completed);
                    handlers.spawn(async move {
                        while let Ok(query_len) = stream.read_u16().await {
                            let mut query = vec![0_u8; usize::from(query_len)];
                            if stream.read_exact(&mut query).await.is_err() {
                                break;
                            }
                            sleep(response_delay).await;
                            let response = dns_success_response_for_query(&query);
                            if stream
                                .write_u16(u16::try_from(response.len()).unwrap())
                                .await
                                .is_err()
                                || stream.write_all(&response).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                break;
                            }
                            if completed_queries.fetch_add(1, Ordering::Relaxed) + 1 == query_count {
                                all_queries_completed.notify_one();
                            }
                        }
                    });
                }
                () = all_queries_completed.notified() => {}
            }
        }
        drop(listener);
        while let Some(result) = handlers.join_next().await {
            result.unwrap();
        }
    });
    (addr, handle, accepted_connections)
}

async fn spawn_blackhole_tcp_dns_responder(
) -> (SocketAddr, JoinHandle<()>, Arc<AtomicUsize>, Arc<Notify>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let accepted_for_task = Arc::clone(&accepted_connections);
    let shutdown = Arc::new(Notify::new());
    let shutdown_for_task = Arc::clone(&shutdown);
    let handle = tokio::spawn(async move {
        let mut handlers = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    accepted_for_task.fetch_add(1, Ordering::Relaxed);
                    handlers.spawn(async move {
                        while let Ok(query_len) = stream.read_u16().await {
                            let mut query = vec![0_u8; usize::from(query_len)];
                            if stream.read_exact(&mut query).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                () = shutdown_for_task.notified() => break,
            }
        }
        drop(listener);
        handlers.abort_all();
        while let Some(result) = handlers.join_next().await {
            if let Err(error) = result {
                assert!(error.is_cancelled());
            }
        }
    });
    (addr, handle, accepted_connections, shutdown)
}

async fn spawn_udp_dns_aaaa_responder(answer: Ipv6Addr) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for _ in 0..2 {
            let mut buffer = [0_u8; 1232];
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..len];
            assert!(query.len() >= 16, "DNS query must contain a question");
            let response = match u16::from_be_bytes([query[len - 4], query[len - 3]]) {
                1 => build_dns_nodata_response_for_query(query),
                28 => build_dns_aaaa_response_for_query(query, answer),
                record_type => panic!("unexpected DNS query type {record_type}"),
            };
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (addr, handle)
}

async fn spawn_udp_tcp_dns_a_responder(answer: Ipv4Addr) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let handle = tokio::spawn(async move {
        for _ in 0..2 {
            let mut udp_query = [0_u8; 1232];
            let (udp_len, udp_peer) = udp.recv_from(&mut udp_query).await.unwrap();
            let query = &udp_query[..udp_len];
            assert!(query.len() >= 16, "DNS query must contain a question");
            match u16::from_be_bytes([query[udp_len - 4], query[udp_len - 3]]) {
                1 => {
                    let mut truncated = Vec::with_capacity(query.len());
                    truncated.extend_from_slice(&query[..2]);
                    truncated.extend_from_slice(&0x8380_u16.to_be_bytes());
                    truncated.extend_from_slice(&1_u16.to_be_bytes());
                    truncated.extend_from_slice(&0_u16.to_be_bytes());
                    truncated.extend_from_slice(&0_u16.to_be_bytes());
                    truncated.extend_from_slice(&0_u16.to_be_bytes());
                    truncated.extend_from_slice(&query[12..]);
                    udp.send_to(&truncated, udp_peer).await.unwrap();

                    let (mut tcp, _) = listener.accept().await.unwrap();
                    let query_len = usize::from(tcp.read_u16().await.unwrap());
                    let mut query = vec![0_u8; query_len];
                    tcp.read_exact(&mut query).await.unwrap();
                    let response = build_dns_a_response_for_query(&query, answer);
                    tcp.write_u16(u16::try_from(response.len()).unwrap())
                        .await
                        .unwrap();
                    tcp.write_all(&response).await.unwrap();
                }
                28 => {
                    let response = build_dns_nodata_response_for_query(query);
                    udp.send_to(&response, udp_peer).await.unwrap();
                }
                record_type => panic!("unexpected DNS query type {record_type}"),
            }
        }
    });
    (addr, handle)
}

/// The query up to the end of its question: a responder answers that, so an
/// OPT record in the query never lands in front of the answer.
fn dns_query_question(query: &[u8]) -> &[u8] {
    let end = dns_test_wire_name_end(query, 12).map_or(query.len(), |end| end + 4);
    &query[..end.min(query.len())]
}

fn build_dns_a_response_for_query(query: &[u8], answer: Ipv4Addr) -> Vec<u8> {
    let query = dns_query_question(query);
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
    response
}

fn build_dns_aaaa_response_for_query(query: &[u8], answer: Ipv6Addr) -> Vec<u8> {
    let mut response = Vec::with_capacity(query.len() + 28);
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response.extend_from_slice(&0xC00C_u16.to_be_bytes());
    response.extend_from_slice(&28_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&16_u16.to_be_bytes());
    response.extend_from_slice(&answer.octets());
    response
}

fn build_dns_nodata_response_for_query(query: &[u8]) -> Vec<u8> {
    let query = dns_query_question(query);
    let mut response = Vec::with_capacity(query.len());
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response
}

async fn spawn_udp_dns_responder_with_transaction_id(
    extra_bytes: usize,
    transaction_id: Option<u16>,
) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buffer = vec![0; u16::MAX as usize];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let mut response = buffer[..len].to_vec();
        assert!(response.len() >= 12, "DNS query must contain a header");
        if let Some(transaction_id) = transaction_id {
            response[0..2].copy_from_slice(&transaction_id.to_be_bytes());
        }
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        response.resize(response.len() + extra_bytes, 0x5a);
        socket.send_to(&response, peer).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_header(&mut inbound).await;
        let mut target_stream = TcpStream::connect(target).await.unwrap();
        inbound.write_all(&[0, 0]).await.unwrap();
        if let Err(error) = copy_bidirectional(&mut inbound, &mut target_stream).await {
            assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        }
    });
    (addr, handle)
}

async fn spawn_observed_fake_vless_server(
    connection_count: usize,
) -> (SocketAddr, JoinHandle<()>, Arc<Mutex<Vec<SocketAddr>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let observed_targets = Arc::new(Mutex::new(Vec::with_capacity(connection_count)));
    let observed_for_task = Arc::clone(&observed_targets);
    let handle = tokio::spawn(async move {
        let mut handlers = JoinSet::new();
        for _ in 0..connection_count {
            let (mut inbound, _) = listener.accept().await.unwrap();
            let target = read_vless_header(&mut inbound).await;
            observed_for_task.lock().unwrap().push(target);
            handlers.spawn(async move {
                let mut target_stream = TcpStream::connect(target).await.unwrap();
                inbound.write_all(&[0, 0]).await.unwrap();
                if let Err(error) = copy_bidirectional(&mut inbound, &mut target_stream).await {
                    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
                }
            });
        }
        while let Some(result) = handlers.join_next().await {
            result.unwrap();
        }
    });
    (addr, handle, observed_targets)
}

async fn spawn_fake_vless_udp_server() -> (SocketAddr, JoinHandle<()>) {
    spawn_fake_vless_udp_server_for_payload(b"hello tun vless udp").await
}

async fn spawn_fake_vless_udp_server_for_payload(
    expected_payload: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target_with_command(&mut inbound, 2).await;
        assert_eq!(target.network, RoutingNetwork::Udp);
        inbound.write_all(&[0, 0]).await.unwrap();

        let payload = read_udp_packet(&mut inbound).await.unwrap();
        assert_eq!(&payload[..], expected_payload);
        inbound
            .write_all(&encode_udp_packet(&payload).unwrap())
            .await
            .unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_xudp_target_server(
    expected_target: Target,
    expected_payload: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        read_vless_mux_header(&mut inbound).await;
        inbound.write_all(&[0, 0]).await.unwrap();

        let packet = read_xudp_packet(&mut inbound).await.unwrap();
        let target = packet.source.expect("xudp new frame carries target");
        assert_eq!(target, expected_target);
        assert_eq!(&packet.payload[..], expected_payload);
        let response = encode_xudp_keep_packet(Some(&target), &packet.payload).unwrap();
        inbound.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_dns_server(
    expected_upstream: SocketAddr,
    expected_query: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    spawn_fake_vless_dns_server_with_delay(expected_upstream, expected_query, Duration::ZERO).await
}

async fn spawn_fake_vless_dns_server_with_delay(
    expected_upstream: SocketAddr,
    expected_query: Vec<u8>,
    response_delay: Duration,
) -> (SocketAddr, JoinHandle<()>) {
    spawn_fake_vless_dns_target_server(
        Target::new(
            RoutingTargetAddr::Ip(expected_upstream.ip()),
            expected_upstream.port(),
            RoutingNetwork::Udp,
        ),
        expected_query,
        response_delay,
    )
    .await
}

async fn spawn_fake_vless_dns_target_server(
    expected_target: Target,
    expected_query: Vec<u8>,
    response_delay: Duration,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target_with_command(&mut inbound, 2).await;
        assert_eq!(target, expected_target);
        inbound.write_all(&[0, 0]).await.unwrap();

        let payload = read_udp_packet(&mut inbound).await.unwrap();
        assert_eq!(&payload[..], expected_query);
        sleep(response_delay).await;
        let mut response = payload.to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        inbound
            .write_all(&encode_udp_packet(&response).unwrap())
            .await
            .unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_dynamic_dns_a_server(
    expected_target: Target,
    answer: Ipv4Addr,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target_with_command(&mut inbound, 2).await;
        assert_eq!(target, expected_target);
        inbound.write_all(&[0, 0]).await.unwrap();

        let query = read_udp_packet(&mut inbound).await.unwrap();
        let response = build_dns_a_response_for_query(&query, answer);
        inbound
            .write_all(&encode_udp_packet(&response).unwrap())
            .await
            .unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_dns_tcp_target_server(
    expected_target: Target,
    expected_query_stream: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target_with_command(&mut inbound, 1).await;
        assert_eq!(target, expected_target);
        inbound.write_all(&[0, 0]).await.unwrap();

        reply_to_expected_dns_tcp_queries(&mut inbound, &expected_query_stream).await;
    });
    (addr, handle)
}

async fn spawn_fake_vless_dns_tcp_query_server(
    expected_target: Target,
    expected_query: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target_with_command(&mut inbound, 1).await;
        assert_eq!(target, expected_target);
        inbound.write_all(&[0, 0]).await.unwrap();

        let query_len = usize::from(inbound.read_u16().await.unwrap());
        let mut response = vec![0_u8; query_len];
        inbound.read_exact(&mut response).await.unwrap();
        assert_eq!(response, expected_query);
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        inbound
            .write_u16(u16::try_from(response.len()).unwrap())
            .await
            .unwrap();
        inbound.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_xudp_dns_target_server(
    expected_target: Target,
    expected_query: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        read_vless_mux_header(&mut inbound).await;
        inbound.write_all(&[0, 0]).await.unwrap();

        let packet = read_xudp_packet(&mut inbound).await.unwrap();
        let target = packet.source.expect("xudp new frame carries DNS target");
        assert_eq!(target, expected_target);
        assert_eq!(&packet.payload[..], expected_query);
        let mut response = packet.payload.to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        let response = encode_xudp_keep_packet(Some(&target), &response).unwrap();
        inbound.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_fake_vless_xudp_server() -> (SocketAddr, JoinHandle<()>) {
    spawn_fake_vless_xudp_server_for_payload(b"hello tun vless xudp").await
}

async fn spawn_fake_vless_xudp_server_for_payload(
    expected_payload: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        read_vless_mux_header(&mut inbound).await;
        inbound.write_all(&[0, 0]).await.unwrap();

        let packet = read_xudp_packet(&mut inbound).await.unwrap();
        let target = packet.source.expect("xudp new frame carries target");
        assert_eq!(target.network, RoutingNetwork::Udp);
        assert_eq!(&packet.payload[..], expected_payload);

        let response = encode_xudp_keep_packet(Some(&target), &packet.payload).unwrap();
        inbound.write_all(&response).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_vless_target_assertion_server(
    expected_target: Target,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let target = read_vless_target(&mut inbound).await;
        assert_eq!(target, expected_target);
    });
    (addr, handle)
}

fn tls_test_configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["vless.test".to_owned()])
            .expect("generate self-signed certificate");
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root");
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring provider should support default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring provider should support default TLS versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("build TLS server config");

    (Arc::new(client_config), Arc::new(server_config))
}

async fn spawn_fake_tls_vless_server(
    server_config: Arc<rustls::ServerConfig>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut inbound = acceptor.accept(stream).await.unwrap();
        let target = read_vless_header(&mut inbound).await;
        let mut target_stream = TcpStream::connect(target).await.unwrap();
        inbound.write_all(&[0, 0]).await.unwrap();
        if let Err(error) = copy_bidirectional(&mut inbound, &mut target_stream).await {
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        }
    });

    (addr, handle)
}

async fn spawn_fake_tls_vision_xudp_server(
    server_config: Arc<rustls::ServerConfig>,
    expected_target: SocketAddr,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut inbound = acceptor.accept(stream).await.unwrap();
        read_vless_mux_header(&mut inbound).await;
        inbound.write_all(&[0, 0]).await.unwrap();

        let vision_payload = read_vision_payload(&mut inbound).await;
        let mut cursor = Cursor::new(vision_payload.to_vec());
        let packet = read_xudp_packet(&mut cursor).await.unwrap();
        let target = packet.source.expect("xudp new frame carries target");
        assert_eq!(target.network, RoutingNetwork::Udp);
        assert_eq!(target.port, expected_target.port());
        assert_eq!(
            target.addr,
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(&packet.payload[..], b"hello vision xudp");

        let response = encode_xudp_keep_packet(Some(&target), &packet.payload).unwrap();
        let mut padding = VisionPadding::new(TEST_UUID_BYTES, [0, 0, 0, 0]);
        let padded = padding
            .pad(BytesMut::from(&response[..]), VisionCommand::Continue, 0)
            .unwrap();
        inbound.write_all(&padded).await.unwrap();
    });

    (addr, handle)
}

async fn spawn_fake_tls_vision_xudp_dns_server(
    server_config: Arc<rustls::ServerConfig>,
    expected_upstream: SocketAddr,
    expected_query: Vec<u8>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut inbound = acceptor.accept(stream).await.unwrap();
        read_vless_mux_header(&mut inbound).await;
        inbound.write_all(&[0, 0]).await.unwrap();

        let vision_payload = read_vision_payload(&mut inbound).await;
        let metadata_len = usize::from(u16::from_be_bytes([vision_payload[0], vision_payload[1]]));
        assert_eq!(metadata_len, 20, "IPv4 NEW frame metadata layout changed");
        let metadata = &vision_payload[2..2 + metadata_len];
        assert_eq!(metadata[2], 1, "DNS query must open a new XUDP session");
        assert_eq!(
            &metadata[metadata.len() - 8..],
            &[0; 8],
            "per-query DNS XUDP streams use the independent GlobalID"
        );

        let mut cursor = Cursor::new(vision_payload.to_vec());
        let packet = read_xudp_packet(&mut cursor).await.unwrap();
        let target = packet.source.expect("xudp new frame carries target");
        assert_eq!(target.network, RoutingNetwork::Udp);
        assert_eq!(target.port, expected_upstream.port());
        assert_eq!(target.addr, RoutingTargetAddr::Ip(expected_upstream.ip()));
        assert_eq!(&packet.payload[..], expected_query);

        let mut response = packet.payload.to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        let response = encode_xudp_keep_packet(Some(&target), &response).unwrap();
        let mut padding = VisionPadding::new(TEST_UUID_BYTES, [0, 0, 0, 0]);
        let padded = padding
            .pad(BytesMut::from(&response[..]), VisionCommand::Continue, 0)
            .unwrap();
        inbound.write_all(&padded).await.unwrap();
    });

    (addr, handle)
}

async fn socks5_connect(client: &mut TcpStream, target: SocketAddr) {
    let SocketAddr::V4(target) = target else {
        panic!("this E2E covers IPv4 SOCKS targets only");
    };

    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.unwrap();

    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
}

async fn socks5_connect_domain(client: &mut TcpStream, domain: &str, port: u16) {
    let domain_len = u8::try_from(domain.len()).unwrap();

    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut request = vec![5, 1, 0, 3, domain_len];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).await.unwrap();

    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
}

async fn socks5_udp_associate(client: &mut TcpStream) -> SocketAddr {
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    client
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();

    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socks5_ipv4_reply_addr(reply)
}

fn socks5_ipv4_reply_addr(reply: [u8; 10]) -> SocketAddr {
    SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ))
}

fn quic_initial_packet_with_sni(host: &str) -> Vec<u8> {
    const INITIAL_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];

    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    let packet_number = 0u64;
    let packet_number_len = 1usize;

    let handshake = tls_client_hello_handshake_with_sni(host);
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    encode_quic_varint(0, &mut plaintext);
    encode_quic_varint(handshake.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(&handshake);

    let initial_secret = {
        let hk = Hkdf::<Sha256>::new(Some(&INITIAL_SALT), &dcid);
        let mut secret = [0u8; 32];
        hk.expand(&hkdf_label(32, b"client in"), &mut secret)
            .expect("initial secret label is valid");
        secret
    };
    let hk = Hkdf::<Sha256>::from_prk(&initial_secret).expect("initial secret is valid");
    let mut key = [0u8; 16];
    hk.expand(&hkdf_label(16, b"quic key"), &mut key)
        .expect("key label is valid");
    let mut iv = [0u8; 12];
    hk.expand(&hkdf_label(12, b"quic iv"), &mut iv)
        .expect("iv label is valid");
    let mut hp = [0u8; 16];
    hk.expand(&hkdf_label(16, b"quic hp"), &mut hp)
        .expect("hp label is valid");

    let mut header = Vec::new();
    header.push(0xc0);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    encode_quic_varint(0, &mut header);
    encode_quic_varint(
        packet_number_len as u64 + plaintext.len() as u64 + 16,
        &mut header,
    );
    let packet_number_offset = header.len();
    header.push(packet_number as u8);

    let mut nonce = iv;
    for (index, byte) in packet_number.to_be_bytes().iter().enumerate() {
        nonce[4 + index] ^= byte;
    }
    let cipher = Aes128Gcm::new_from_slice(&key).expect("key length is valid");
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            AeadPayload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .expect("fixture encryption should succeed");

    let mut packet = header;
    packet.extend_from_slice(&ciphertext);

    let sample_offset = packet_number_offset + 4;
    let mask = {
        let cipher = Aes128::new_from_slice(&hp).expect("hp key length is valid");
        let mut block =
            aes::cipher::Block::<Aes128>::try_from(&packet[sample_offset..sample_offset + 16])
                .expect("sample is one AES block");
        cipher.encrypt_block(&mut block);
        block
    };
    packet[0] ^= mask[0] & 0x0f;
    for index in 0..packet_number_len {
        packet[packet_number_offset + index] ^= mask[index + 1];
    }
    packet
}

fn tls_client_hello_handshake_with_sni(host: &str) -> Vec<u8> {
    let mut sni_entry = Vec::new();
    sni_entry.push(0);
    sni_entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_entry.extend_from_slice(host.as_bytes());

    let mut sni_extension = Vec::new();
    sni_extension.extend_from_slice(&((sni_entry.len()) as u16).to_be_bytes());
    sni_extension.extend_from_slice(&sni_entry);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_extension.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_extension);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(1);
    handshake.extend_from_slice(&[
        ((body.len() >> 16) & 0xff) as u8,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&body);
    handshake
}

fn encode_quic_varint(value: u64, output: &mut Vec<u8>) {
    if value < 64 {
        output.push(value as u8);
    } else if value < 16_384 {
        let encoded = (value as u16) | 0x4000;
        output.extend_from_slice(&encoded.to_be_bytes());
    } else {
        panic!("test varint value is too large: {value}");
    }
}

fn hkdf_label(length: u16, label: &[u8]) -> Vec<u8> {
    let full_label_len = b"tls13 ".len() + label.len();
    let mut output = Vec::with_capacity(2 + 1 + full_label_len + 1);
    output.extend_from_slice(&length.to_be_bytes());
    output.push(full_label_len as u8);
    output.extend_from_slice(b"tls13 ");
    output.extend_from_slice(label);
    output.push(0);
    output
}

async fn http_connect(client: &mut TcpStream, target: SocketAddr) {
    let authority = target.to_string();
    http_connect_authority(client, &authority).await;
}

async fn http_connect_domain(client: &mut TcpStream, domain: &str, port: u16) {
    let authority = format!("{domain}:{port}");
    http_connect_authority(client, &authority).await;
}

async fn http_connect_authority(client: &mut TcpStream, authority: &str) {
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();

    let response = read_http_response_head(client).await;
    let response = std::str::from_utf8(&response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 Connection established\r\n"),
        "unexpected HTTP CONNECT response: {response:?}"
    );
}

async fn read_http_response_head(client: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    loop {
        response.push(client.read_u8().await.unwrap());
        if response.ends_with(b"\r\n\r\n") {
            return response;
        }
    }
}

async fn read_vless_target<S>(stream: &mut S) -> Target
where
    S: AsyncRead + Unpin,
{
    read_vless_target_with_command(stream, 1).await
}

async fn read_vless_target_with_command<S>(stream: &mut S, expected_command: u8) -> Target
where
    S: AsyncRead + Unpin,
{
    let version = stream.read_u8().await.unwrap();
    assert_eq!(version, 0);

    let mut uuid = [0; 16];
    stream.read_exact(&mut uuid).await.unwrap();
    assert_eq!(uuid, TEST_UUID_BYTES);

    let addons_len = stream.read_u8().await.unwrap();
    assert_eq!(addons_len, 0);
    let mut addons = vec![0; usize::from(addons_len)];
    stream.read_exact(&mut addons).await.unwrap();

    let command = stream.read_u8().await.unwrap();
    assert_eq!(command, expected_command);

    let port = stream.read_u16().await.unwrap();
    let address_type = stream.read_u8().await.unwrap();
    let addr = match address_type {
        1 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await.unwrap();
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        2 => {
            let len = stream.read_u8().await.unwrap();
            let mut domain = vec![0; usize::from(len)];
            stream.read_exact(&mut domain).await.unwrap();
            RoutingTargetAddr::Domain(String::from_utf8(domain).unwrap())
        }
        3 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await.unwrap();
            RoutingTargetAddr::Ip(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        other => panic!("unsupported VLESS address type {other}"),
    };

    let network = match command {
        1 => RoutingNetwork::Tcp,
        2 => RoutingNetwork::Udp,
        other => panic!("unsupported VLESS command {other}"),
    };
    Target::new(addr, port, network)
}

async fn read_vless_mux_header<S>(stream: &mut S)
where
    S: AsyncRead + Unpin,
{
    let version = stream.read_u8().await.unwrap();
    assert_eq!(version, 0);

    let mut uuid = [0; 16];
    stream.read_exact(&mut uuid).await.unwrap();
    assert_eq!(uuid, TEST_UUID_BYTES);

    let addons_len = stream.read_u8().await.unwrap();
    let mut addons = vec![0; usize::from(addons_len)];
    stream.read_exact(&mut addons).await.unwrap();

    let command = stream.read_u8().await.unwrap();
    assert_eq!(command, 3);
}

async fn read_vision_payload<S>(stream: &mut S) -> BytesMut
where
    S: AsyncRead + Unpin,
{
    let mut header = vec![0; 21];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..16], &TEST_UUID_BYTES);

    let content_len = usize::from(u16::from_be_bytes([header[17], header[18]]));
    let padding_len = usize::from(u16::from_be_bytes([header[19], header[20]]));
    let mut rest = vec![0; content_len + padding_len];
    stream.read_exact(&mut rest).await.unwrap();
    header.extend_from_slice(&rest);

    let block = unpad_vision_block(&header, &TEST_UUID_BYTES).unwrap();
    assert_eq!(block.command, VisionCommand::Continue);
    block.payload
}

async fn read_vless_header<S>(stream: &mut S) -> SocketAddr
where
    S: AsyncRead + Unpin,
{
    let target = read_vless_target(stream).await;
    let RoutingTargetAddr::Ip(ip) = target.addr else {
        panic!("this E2E expects an IP VLESS target");
    };
    SocketAddr::new(ip, target.port)
}

#[test]
fn ws_config_builds_an_outbound_carrying_the_transport() {
    let raw = r#"{
        "inbounds": [],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "203.0.113.10",
                            "port": 443,
                            "users": [
                                {
                                    "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                                    "encryption": "none"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": { "serverName": "server.example" },
                    "wsSettings": {
                        "path": "/chat?ed=2048",
                        "headers": { "X-Extra": "value" }
                    }
                }
            }
        ]
    }"#;
    let parsed = parse_xray_json(raw).expect("a ws config should parse");

    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("a ws config must now build an outbound rather than fail closed");

    let TransportLayer::WebSocket(websocket) = selected.transport_layer() else {
        panic!("expected the WebSocket transport layer");
    };
    assert_eq!(websocket.path, "/chat");
    assert_eq!(
        websocket.early_data_bytes, 2048,
        "`?ed=N` is stripped from the path and becomes the early-data budget"
    );
    // Host falls back to the TLS server name when wsSettings.host is absent.
    assert_eq!(websocket.host, "server.example");
    assert_eq!(
        websocket.headers,
        vec![("X-Extra".to_owned(), "value".to_owned())]
    );
}

#[test]
fn httpupgrade_host_falls_back_past_tls_to_the_destination() {
    let raw = r#"{
        "inbounds": [],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "10.0.113.10",
                            "port": 443,
                            "users": [{ "id": "00010203-0405-0607-0809-0a0b0c0d0e0f" }]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "httpupgrade",
                    "httpupgradeSettings": { "path": "/up" }
                }
            }
        ]
    }"#;
    let parsed = parse_xray_json(raw).expect("an httpupgrade config should parse");

    let selected = compile_vless_tcp_outbound_one_shot(&parsed.config)
        .expect("an httpupgrade config must build");

    let TransportLayer::HttpUpgrade(upgrade) = selected.transport_layer() else {
        panic!("expected the HTTPUpgrade transport layer");
    };
    assert_eq!(upgrade.path, "/up");
    // No wsSettings.host and no TLS, so the destination address stands in --
    // and never with a port. Plaintext VLESS needs a private server address.
    assert_eq!(upgrade.host, "10.0.113.10");
}

#[path = "hysteria_runtime/support.rs"]
mod hysteria_support;

#[tokio::test]
#[ignore = "requires pinned reference; use check-hysteria-interop.sh or check-native-hysteria-interop.sh"]
async fn hysteria_runtime_tun_raised_budget_keeps_96_tcp_flows_on_one_session() {
    timeout(Duration::from_secs(30), async {
        const FLOWS: usize = 96;
        let server = hysteria_support::ReferenceServer::start().await;
        let (target, _echo) = hysteria_support::tcp_echo().await;
        let (mut core, protector, bootstrap, _) = hysteria_support::core_with_options(
            &server,
            TunRuntimeOptions {
                hysteria_stream_limits: xray_core_rs::HysteriaStreamLimits::new(128, 64).unwrap(),
                profile: TunRuntimeProfile::MobilePlus,
                ..Default::default()
            },
        );
        core.start().await.unwrap();
        let mut clients = TunTcpMultiClient::new(FLOWS);
        clients.connect_all(target);
        pump_multi_tun_until(&mut clients, core.tun(), TunTcpMultiClient::all_may_send).await;
        for i in 0..FLOWS {
            clients.send_payload(i, &[i as u8; 32]);
        }
        let mut replies = vec![Vec::new(); FLOWS];
        pump_multi_tun_until(&mut clients, core.tun(), |clients| {
            for (i, reply) in replies.iter_mut().enumerate() {
                reply.extend(clients.recv_available(i));
            }
            replies.iter().all(|reply| reply.len() == 32)
        })
        .await;
        for (i, reply) in replies.iter().enumerate() {
            assert_eq!(reply, &[i as u8; 32]);
        }
        assert_eq!(core.connection_snapshot().connections.len(), FLOWS);
        assert_eq!(
            protector.0.load(Ordering::SeqCst),
            1,
            "one shared QUIC carrier"
        );
        assert_eq!(bootstrap.0.load(Ordering::SeqCst), 1);
        assert_eq!(core.rebind_hysteria(), 1);
        while protector.0.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        for i in 0..FLOWS {
            clients.send_payload(i, &[255 - i as u8; 32]);
        }
        let mut replies = vec![Vec::new(); FLOWS];
        pump_multi_tun_until(&mut clients, core.tun(), |clients| {
            for (i, reply) in replies.iter_mut().enumerate() {
                reply.extend(clients.recv_available(i));
            }
            replies.iter().all(|reply| reply.len() == 32)
        })
        .await;
        for (i, reply) in replies.iter().enumerate() {
            assert_eq!(reply, &[255 - i as u8; 32]);
        }
        core.stop().await.unwrap();
        assert_eq!(core.rebind_hysteria(), 0);
        wait_for_empty_connection_snapshot(&core).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires pinned reference; use check-hysteria-interop.sh or check-native-hysteria-interop.sh"]
async fn hysteria_runtime_tun_tcp_udp_and_host_close() {
    timeout(hysteria_support::DEADLINE, async {
        let server = hysteria_support::ReferenceServer::start().await;
        let (tcp_address, _tcp) = hysteria_support::tcp_echo().await;
        let (udp_address, _udp) = hysteria_support::udp_echo().await;
        let (mut core, protector, bootstrap, _) = hysteria_support::core(&server);
        core.start().await.unwrap();
        let mut client = TunTcpClient::new();
        client.connect(tcp_address);
        pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
        let payload = b"tun tcp over hysteria";
        client.send_payload(payload);
        let mut received = Vec::new();
        pump_tun_until(&mut client, core.tun(), |client| {
            received.extend_from_slice(&client.recv_available());
            received.len() >= payload.len()
        })
        .await;
        assert_eq!(received, payload);
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let udp_payload = vec![0xa5; 1200];
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_ip,
                49154,
                Ipv4Addr::LOCALHOST,
                udp_address.port(),
                &udp_payload,
            )))
            .await
            .unwrap();
        let reply = poll_tun_outbound_until_with_timeout(
            core.tun(),
            hysteria_support::DEADLINE,
            |packet| ipv4_udp_payload(packet).is_some_and(|p| p == udp_payload),
        )
        .await;
        assert_ipv4_udp_packet(
            &reply,
            Ipv4Addr::LOCALHOST,
            udp_address.port(),
            client_ip,
            49154,
            &udp_payload,
        );
        assert_eq!(protector.0.load(Ordering::SeqCst), 1);
        assert_eq!(bootstrap.0.load(Ordering::SeqCst), 1);
        let connections = core.connection_snapshot().connections;
        assert_eq!(connections.len(), 2);
        for connection in connections {
            core.close_connection(connection.id).unwrap();
        }
        wait_for_empty_connection_snapshot(&core).await;
        let accounting = core.outbound_accounting_snapshot();
        let proxy = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("proxy"))
            .unwrap();
        assert_eq!(proxy.host_closed_connections, 2);
        assert_eq!(
            proxy.uplink_bytes,
            (payload.len() + udp_payload.len()) as u64
        );
        assert_eq!(proxy.downlink_bytes, proxy.uplink_bytes);
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires pinned reference; use check-hysteria-interop.sh or check-native-hysteria-interop.sh"]
async fn hysteria_runtime_tun_dns_wire_and_managed_destination_lookup() {
    timeout(hysteria_support::DEADLINE, async {
        let server = hysteria_support::ReferenceServer::start().await;
        let upstream = spawn_observed_udp_dns_a_server(Ipv4Addr::LOCALHOST).await;
        let upstream_probe = upstream.probe();
        let (echo_address, _tcp) = hysteria_support::tcp_echo().await;
        let (_, protector, _, dialer) = hysteria_support::core(&server);
        let mut json = hysteria_support::profile(server.address);
        json["dns"] = serde_json::json!({
            "queryStrategy":"UseIPv4", "hosts":{"bootstrap.example":"127.0.0.1"},
            "servers":[{"address":"127.0.0.1","port":upstream.addr().port()}]
        });
        let config = parse_xray_json(&json.to_string()).unwrap().config;
        let mut core = Core::with_transport_dialer_and_tun_options(config, dialer, TunRuntimeOptions { dns_bootstrap: DnsBootstrapMode::StaticOnly, ..Default::default() }).unwrap();
        core.start().await.unwrap();
        let query = build_dns_a_query(0x7262, "wire-hysteria.example");
        let anchor = Ipv4Addr::new(198,18,0,1);
        let client_ip = Ipv4Addr::new(10,10,0,2);
        core.tun().push_inbound(Bytes::from(ipv4_udp_packet(client_ip, 53044, anchor, 53, &query))).await.unwrap();
        let reply = poll_tun_outbound_until_with_timeout(core.tun(), hysteria_support::DEADLINE, |packet| ipv4_udp_payload(packet).is_some_and(|p| p.get(..2) == Some(&0x7262_u16.to_be_bytes()))).await;
        let response = ipv4_udp_payload(&reply).unwrap();
        assert_eq!(dns_response_answer_ipv4(response), Some(Ipv4Addr::LOCALHOST));
        assert_ipv4_udp_packet(&reply, anchor, 53, client_ip, 53044, response);
        assert_eq!(protector.0.load(Ordering::SeqCst), 1);
        assert_eq!(upstream_probe.snapshot().len(), 1);
        core.stop().await.unwrap();

        // IPOnDemand forces a managed lookup through Hysteria. The selected
        // Freedom TCP route then consumes the answer locally.
        json["outbounds"].as_array_mut().unwrap().push(serde_json::json!({"tag":"direct","protocol":"freedom"}));
        json["routing"] = serde_json::json!({"domainStrategy":"IPOnDemand", "rules":[{"type":"field","network":"tcp","ip":["127.0.0.1"],"outboundTag":"direct"}]});
        let (_, second_protector, _, dialer) = hysteria_support::core(&server);
        let mut managed = Core::with_transport_dialer_and_tun_options(parse_xray_json(&json.to_string()).unwrap().config, dialer, TunRuntimeOptions { dns_bootstrap: DnsBootstrapMode::StaticOnly, ..Default::default() }).unwrap();
        managed.start().await.unwrap();
        let (mut tcp, _) = hysteria_support::socks(managed.inbound_addr(Some("socks-in")).unwrap(), 1, "lookup-hysteria.example", echo_address.port()).await;
        hysteria_support::echo(&mut tcp, b"routed managed dns").await;
        assert_eq!(second_protector.0.load(Ordering::SeqCst), 2);
        assert!(upstream_probe.snapshot().len() >= 2);
        managed.stop().await.unwrap();
        upstream.stop().await;
    }).await.unwrap();
}

#[path = "wireguard_runtime/support.rs"]
mod wireguard_support;

#[tokio::test]
#[ignore = "requires pinned reference; use check-wireguard-runtime.sh or check-native-wireguard-interop.sh"]
async fn wireguard_runtime_tun_tcp_udp_and_host_close() {
    timeout(wireguard_support::DEADLINE, async {
        let server = wireguard_support::ReferenceServer::start().await;
        let (tcp_address, _tcp) = wireguard_support::tcp_echo().await;
        let (udp_address, _udp) = wireguard_support::udp_echo().await;
        let (mut core, protector, bootstrap, _) = wireguard_support::core(&server);
        core.start().await.unwrap();
        let mut client = TunTcpClient::new();
        client.connect(SocketAddr::new(
            wireguard_support::INNER_IP.into(),
            tcp_address.port(),
        ));
        pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
        let payload = b"tun tcp over wireguard";
        client.send_payload(payload);
        let mut received = Vec::new();
        pump_tun_until(&mut client, core.tun(), |client| {
            received.extend_from_slice(&client.recv_available());
            received.len() >= payload.len()
        })
        .await;
        assert_eq!(received, payload);
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let udp_payload = vec![0xa5; 1200];
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_ip,
                49154,
                wireguard_support::INNER_IP,
                udp_address.port(),
                &udp_payload,
            )))
            .await
            .unwrap();
        let reply = poll_tun_outbound_until_with_timeout(
            core.tun(),
            wireguard_support::DEADLINE,
            |packet| ipv4_udp_payload(packet).is_some_and(|p| p == udp_payload),
        )
        .await;
        assert_ipv4_udp_packet(
            &reply,
            wireguard_support::INNER_IP,
            udp_address.port(),
            client_ip,
            49154,
            &udp_payload,
        );
        // 1393 bytes exceed what the default 1420-byte tunnel carries over
        // IPv4: the host gets "fragmentation needed" with MTU 1420, only that
        // datagram is dropped, and the flow keeps carrying smaller ones.
        let udp_flow = core
            .connection_snapshot()
            .connections
            .into_iter()
            .find(|c| c.network == RoutingNetwork::Udp)
            .unwrap()
            .id;
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_ip,
                49154,
                wireguard_support::INNER_IP,
                udp_address.port(),
                &[0x5a; 1393],
            )))
            .await
            .unwrap();
        let icmp = poll_tun_outbound_until_with_timeout(
            core.tun(),
            wireguard_support::DEADLINE,
            |packet| packet.get(9) == Some(&1),
        )
        .await;
        assert_eq!((icmp[20], icmp[21]), (3, 4));
        assert_eq!(icmp[26..28], 1420u16.to_be_bytes());
        assert_eq!(icmp[40..44], client_ip.octets());
        assert_eq!(icmp[44..48], wireguard_support::INNER_IP.octets());
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                client_ip,
                49154,
                wireguard_support::INNER_IP,
                udp_address.port(),
                &udp_payload,
            )))
            .await
            .unwrap();
        poll_tun_outbound_until_with_timeout(core.tun(), wireguard_support::DEADLINE, |packet| {
            ipv4_udp_payload(packet).is_some_and(|p| p == udp_payload)
        })
        .await;
        let stats = core.tun().stats().await;
        assert_eq!(stats.udp_oversize_datagrams, 1);
        assert_eq!(stats.udp_remote_write_errors, 0);
        assert!(core
            .connection_snapshot()
            .connections
            .iter()
            .any(|c| c.id == udp_flow));
        assert_eq!(protector.0.load(Ordering::SeqCst), 1);
        assert_eq!(bootstrap.0.load(Ordering::SeqCst), 1);
        let connections = core.connection_snapshot().connections;
        assert_eq!(connections.len(), 2);
        for connection in connections {
            core.close_connection(connection.id).unwrap();
        }
        wait_for_empty_connection_snapshot(&core).await;
        let accounting = core.outbound_accounting_snapshot();
        let proxy = accounting
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_tag.as_deref() == Some("proxy"))
            .unwrap();
        assert_eq!(proxy.host_closed_connections, 2);
        assert_eq!(
            proxy.uplink_bytes,
            (payload.len() + 2 * udp_payload.len()) as u64
        );
        assert_eq!(proxy.downlink_bytes, proxy.uplink_bytes);
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires pinned reference; use check-wireguard-runtime.sh or check-native-wireguard-interop.sh"]
async fn wireguard_runtime_tun_dns_wire_and_managed_destination_lookup() {
    timeout(wireguard_support::DEADLINE, async {
        let upstream = spawn_observed_udp_dns_a_server(wireguard_support::INNER_IP).await;
        let server = wireguard_support::ReferenceServer::start_with_dns(upstream.addr().port()).await;
        let upstream_probe = upstream.probe();
        let (echo_address, _tcp) = wireguard_support::tcp_echo().await;
        let (_, protector, _, dialer) = wireguard_support::core(&server);
        let mut json = wireguard_support::profile(server.address);
        json["outbounds"][0]["settings"]["remoteDNS"] = serde_json::json!(["198.51.100.53"]);
        json["outbounds"][0]["settings"]["address"] = serde_json::json!(["10.44.0.2"]);
        json["dns"] = serde_json::json!({
            "queryStrategy":"UseIPv4", "hosts":{"bootstrap.example":"127.0.0.1"},
            "servers":[{"address":"198.51.100.7","port":upstream.addr().port()}]
        });
        let config = parse_xray_json(&json.to_string()).unwrap().config;
        let mut core = Core::with_transport_dialer_and_tun_options(config, dialer, TunRuntimeOptions { dns_bootstrap: DnsBootstrapMode::StaticOnly, ..Default::default() }).unwrap();
        core.start().await.unwrap();
        let query = build_dns_a_query(0x7262, "wire-wireguard.example");
        let anchor = Ipv4Addr::new(198,18,0,1);
        let client_ip = Ipv4Addr::new(10,10,0,2);
        core.tun().push_inbound(Bytes::from(ipv4_udp_packet(client_ip, 53044, anchor, 53, &query))).await.unwrap();
        let reply = poll_tun_outbound_until_with_timeout(core.tun(), wireguard_support::DEADLINE, |packet| ipv4_udp_payload(packet).is_some_and(|p| p.get(..2) == Some(&0x7262_u16.to_be_bytes()))).await;
        let response = ipv4_udp_payload(&reply).unwrap();
        assert_eq!(dns_response_answer_ipv4(response), Some(wireguard_support::INNER_IP));
        assert_ipv4_udp_packet(&reply, anchor, 53, client_ip, 53044, response);
        assert_eq!(protector.0.load(Ordering::SeqCst), 1);
        assert_eq!(upstream_probe.snapshot().len(), 1);
        core.stop().await.unwrap();

        // IPOnDemand performs target DNS inside WireGuard before TCP opens;
        // both the DNS request and TCP stream reuse the same protected device.
        json["routing"] = serde_json::json!({"domainStrategy":"IPOnDemand", "rules":[{"type":"field","network":"tcp","ip":["198.51.100.7"],"outboundTag":"proxy"}]});
        let (_, second_protector, _, dialer) = wireguard_support::core(&server);
        let mut managed = Core::with_transport_dialer_and_tun_options(parse_xray_json(&json.to_string()).unwrap().config, dialer, TunRuntimeOptions { dns_bootstrap: DnsBootstrapMode::StaticOnly, ..Default::default() }).unwrap();
        managed.start().await.unwrap();
        let (mut tcp, _) = wireguard_support::socks(managed.inbound_addr(Some("socks-in")).unwrap(), 1, "lookup-wireguard.example", echo_address.port()).await;
        wireguard_support::echo(&mut tcp, b"routed managed dns").await;
        assert_eq!(second_protector.0.load(Ordering::SeqCst), 1);
        assert!(upstream_probe.snapshot().len() >= 2);
        managed.stop().await.unwrap();
        upstream.stop().await;
    }).await.unwrap();
}

#[tokio::test]
#[ignore = "requires pinned reference; use check-wireguard-runtime.sh or check-native-wireguard-interop.sh"]
async fn wireguard_runtime_split_tunnel_resolves_with_caller_dns_when_remote_dns_is_outside() {
    timeout(wireguard_support::DEADLINE, async {
        let server = wireguard_support::ReferenceServer::start().await;
        let (echo_address, _tcp) = wireguard_support::tcp_echo().await;
        let (_, protector, _, dialer) = wireguard_support::core(&server);
        let mut json = wireguard_support::profile(server.address);
        // wg-quick split tunnel: only the echo host is routed, DNS = 192.0.2.53 is not.
        json["outbounds"][0]["settings"]["peers"][0]["allowedIPs"] =
            serde_json::json!([format!("{}/32", wireguard_support::INNER_IP)]);
        json["outbounds"][0]["settings"]["address"] = serde_json::json!(["10.44.0.2"]);
        json["outbounds"][0]["settings"]["remoteDNS"] = serde_json::json!(["192.0.2.53"]);
        json["dns"] = serde_json::json!({"queryStrategy":"UseIPv4", "hosts":{
            "bootstrap.example":"127.0.0.1",
            "split-wireguard.example":wireguard_support::INNER_IP.to_string()
        }});
        let config = parse_xray_json(&json.to_string()).unwrap().config;
        let mut core = Core::with_transport_dialer_and_tun_options(
            config,
            dialer,
            TunRuntimeOptions {
                dns_bootstrap: DnsBootstrapMode::StaticOnly,
                ..Default::default()
            },
        )
        .unwrap();
        core.start().await.unwrap();
        let (mut tcp, _) = wireguard_support::socks(
            core.inbound_addr(Some("socks-in")).unwrap(),
            1,
            "split-wireguard.example",
            echo_address.port(),
        )
        .await;
        wireguard_support::echo(&mut tcp, b"split tunnel caller dns").await;
        assert_eq!(protector.0.load(Ordering::SeqCst), 1);
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[path = "trojan_runtime/tun_tests.rs"]
mod trojan_tun_tests;

#[tokio::test]
async fn socks_freedom_fragment_flushes_first_record_and_leaves_later_writes_unchanged() {
    timeout(Duration::from_secs(3), async {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let mut config = runtime_config_with_freedom_outbound();
        let parsed = xray_config::parse_xray_json(r#"{"outbounds":[{"protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":2,"interval":0}}}]}"#).unwrap();
        config.outbounds[0].stream.tcp_fragment = parsed.config.outbounds[0].stream.tcp_fragment.clone();
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap()).await.unwrap();
        socks5_connect(&mut client, echo_addr).await;
        let record = [22,3,1,0,4,1,2,3,4];
        client.write_all(&record).await.unwrap();
        let mut fragmented = [0;14];
        client.read_exact(&mut fragmented).await.unwrap();
        assert_eq!(fragmented, [22,3,1,0,2,1,2,22,3,1,0,2,3,4]);
        client.write_all(&record).await.unwrap();
        let mut later = [0;9];client.read_exact(&mut later).await.unwrap();
        assert_eq!(later, record);
        drop(client);core.stop().await.unwrap();echo_task.await.unwrap();
    }).await.unwrap();
}

/// Freedom cuts the writes `packets` selects into raw pieces, each its own
/// write spaced by the delay, and sends the others whole.
#[tokio::test]
async fn socks_freedom_fragment_cuts_selected_writes_into_raw_pieces() {
    timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&reads);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 64];
            loop {
                let read = stream.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                recorded.lock().unwrap().push(buffer[..read].to_vec());
                stream.write_all(&buffer[..read]).await.unwrap();
            }
        });
        let mut config = runtime_config_with_freedom_outbound();
        let parsed = xray_config::parse_xray_json(
            r#"{"outbounds":[{"protocol":"freedom","settings":{"fragment":{"packets":"1-2","length":3,"interval":5}}}]}"#,
        )
        .unwrap();
        config.outbounds[0].stream.tcp_fragment =
            parsed.config.outbounds[0].stream.tcp_fragment.clone();
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
            .await
            .unwrap();
        socks5_connect(&mut client, target).await;
        for write in [&b"abcdefgh"[..], b"ijkl", b"mnopqrst"] {
            client.write_all(write).await.unwrap();
            let mut echoed = vec![0; write.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, write);
        }
        let expected = [&b"abc"[..], b"def", b"gh", b"ijk", b"l", b"mnopqrst"];
        assert_eq!(*reads.lock().unwrap(), expected.map(<[u8]>::to_vec));
        drop(client);
        core.stop().await.unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}
