mod diagnostic;
mod geodata;
mod geodata_cache;
mod geodata_wire;
mod json_comments;
pub use json_comments::strip as strip_json_comments;
mod model;
mod parser;
pub mod profile_import;
mod surface;
pub mod tooling;
mod xray_uuid;

pub use xray_vless_encryption::Encryption as VlessEncryption;

pub use diagnostic::{Diagnostic, DiagnosticSeverity};
pub use geodata_cache::{
    geodata_cache_stats, trim_geodata_cache, GeodataCacheStats, RETAINED_UNUSED_GEODATA_BYTES,
};
pub use model::{
    compile_dns_domain_matchers, compile_domain_matchers, deciding_final_rule, go_lowercase,
    mux_tcp_concurrency, AddressFamilies, AddressPortRecords, AddressPortStrategy,
    ConfigModelError, ContentAttributes, CoreConfig, CustomSocketOption, DnsConfig,
    DnsFakeIpConfig, DnsFakeServerConfig, DnsFakeSplitConfig, DnsHostTarget, DnsIpFilter,
    DnsNameServerConfig, DnsOutboundRule, DnsOutboundRuleAction, DnsOutboundSettings,
    DnsQTypeRange, DnsQueryStrategy, DnsServerConfig, DnsServerEndpoint, DnsServerTransport,
    DomainHostIndex, DomainMatcher, DomainMatcherSet, DomainNameMode, DomainStrategy,
    FragmentPackets, FragmentRange, FreedomBlockDelay, FreedomFinalReply, FreedomFinalRule,
    FreedomNoise, FreedomNoiseFamily, FreedomNoisePacket, FreedomOutboundSettings, FreedomRedirect,
    FreedomRuleAction, FreedomRuleLogLevel, GrpcSettings, HappyEyeballsSettings, HeaderCustomArg,
    HeaderCustomExpr, HeaderCustomItem, HeaderCustomTcp, HeaderCustomUdp, HttpUpgradeSettings,
    HysteriaOutboundSettings, HysteriaSettings, InboundConfig, InboundProtocol,
    InboundSniffingConfig, IpCidr, IpMatcherSet, KcpHeader, KcpMask, KcpSettings,
    LoopbackOutboundSettings, MuxSettings, MuxUdp443, Network, ObservatoryConfig, OutboundConfig,
    OutboundProtocol, OutboundProxySettings, OutboundSettings, PolicyConfig, PolicyLevelConfig,
    PolicySystemConfig, ProxyProtocolVersion, QuicBbrProfile, QuicCongestion, QuicIntervalRange,
    QuicParamsSettings, QuicUdpHopSettings, RawHttpHeader, RealitySettings, RealityShortId,
    RegexMatcher, RouteContext, RoutingAttributes, RoutingBalancer, RoutingBalancerStrategy,
    RoutingConfig, RoutingDomainStrategy, RoutingLeastLoadCost, RoutingLeastLoadCostPattern,
    RoutingLeastLoadSettings, RoutingOrigin, RoutingPortRange, RoutingRule, RoutingRuleTarget,
    RoutingUsers, Shadowsocks2022OutboundSettings, SniffingDestination, SocketOptions,
    StreamSecurity, StreamSettings, StreamTransport, SudokuMask, TargetAddr, TcpFragmentSettings,
    TlsSettings, TproxyMode, TrojanOutboundSettings, VlessOutboundSettings, VlessReverseSettings,
    VlessUser, VmessOutboundSettings, WebSocketSettings, WireguardOutboundSettings,
    WireguardPeerSettings, XhttpDownloadSettings, XhttpMode, XhttpPaddingMethod,
    XhttpPaddingPlacement, XhttpPlacement, XhttpRange, XhttpSettings, XhttpUplinkDataPlacement,
    XhttpXmuxSettings, DEFAULT_DNS_POLICY_KEY, DEFAULT_DNS_SERVER_TIMEOUT_MS,
    DEFAULT_OBSERVATORY_PROBE_INTERVAL, DEFAULT_OBSERVATORY_PROBE_URL, LOCAL_OS,
    MAX_DNS_SERVER_TIMEOUT_MS, MAX_DNS_SERVE_EXPIRED_TTL_SECONDS, OBSERVATORY_PROBE_TIMEOUT,
};
pub use model::{xdrive_default_xmux, XdriveS3Settings, XdriveService, XdriveSettings};
pub use model::{
    BlackholeOutboundSettings, BlackholeResponse, ForwardSettings, HttpInboundSettings,
    HttpOutboundSettings, NoiseSegment, RealmIpMode, RealmMask, RealmPortMapping, RealmScheme,
    RealmStunServer, SalamanderMask, SocksInboundSettings, SocksOutboundSettings, TproxySettings,
    UdpNoiseItem, UdpNoiseSettings, UdpSudoku, XdnsDomain, XdnsMask, XdnsProtocol, XdnsResolver,
    XicmpMask, XmcMask, XmcPaddingTurn, XmcProfile, XmcYggdrasil, XmcYggdrasilAllow,
};
pub use model::{
    BurstObservatoryConfig, BurstPingConfig, DEFAULT_BURST_OBSERVATORY_DESTINATION,
    DEFAULT_BURST_OBSERVATORY_HTTP_METHOD, DEFAULT_BURST_OBSERVATORY_INTERVAL,
    DEFAULT_BURST_OBSERVATORY_SAMPLING, DEFAULT_BURST_OBSERVATORY_TIMEOUT,
    MAX_BURST_OBSERVATORY_INTERVAL, MAX_BURST_OBSERVATORY_SAMPLING, MAX_BURST_OBSERVATORY_TIMEOUT,
    MIN_BURST_OBSERVATORY_INTERVAL,
};
pub use model::{MasqueOutboundSettings, MasqueSettings, MasqueWarpSettings, MASQUE_DEFAULT_XMUX};
pub use parser::{
    parse_xray_json, parse_xray_json_with_exclusive_geodata_dirs, parse_xray_json_with_geodata_dir,
    parse_xray_json_with_geodata_dirs, ConfigParseError, ParsedConfig, MAX_CONFIG_DOMAIN_MATCHERS,
};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
