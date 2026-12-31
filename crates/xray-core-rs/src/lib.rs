use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use xray_config::{
    CoreConfig, DnsHostTarget, DnsIpFilter, DnsQueryStrategy as ConfigDnsQueryStrategy,
    DnsServerConfig, DnsServerEndpoint, DnsServerTransport as ConfigDnsServerTransport,
    DomainHostIndex, DomainMatcherSet, InboundProtocol,
};
use xray_runtime::Shutdown;
use xray_transport::{
    CachingDnsResolver, CompiledNameServerPolicies, ConfiguredDnsResolver,
    DnsQueryStrategy as TransportDnsQueryStrategy, DnsQueryTransport, DnsResolver, NameServer,
    NameServerPolicy, NameServerTransport, NetworkChanges, RouteProbe, SocketProtector,
    SystemDnsResolver, SystemRouteDnsResolver, TransportDialer, TransportError,
};
use xray_tun::{TunConfig, TunEndpoint};

mod connection;
mod debug_log;
mod dns;
mod dns_admission;
mod dns_outbound;
mod dns_outbound_runtime;
mod error_category;
mod fake_dns;
mod health;
mod http;
mod http_forward;
mod outbound;
mod policy;
mod reverse;
mod runtime_log;
mod runtime_stats_log;
mod sniffing;
mod socks;
mod startup_probe;
mod tun;
mod tun_admission;
mod tun_fd;
mod udp_ingress;

use error_category::ErrorCategory;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use sniffing::{sniff_initial_payload_for_fuzzing, sniff_quic_initial_sni_for_fuzzing};

const TUN_INBOUND_QUEUE_DEPTH: usize = 1024;
const TUN_OUTBOUND_QUEUE_DEPTH: usize = 4096;
const GENERATED_DNS_TAG_PREFIX: &str = "xray.system.";

pub use connection::{
    ConnectionCloseError, ConnectionId, ConnectionInfo, ConnectionRegistry, ConnectionSnapshot,
    ConnectionState, OutboundAccounting, OutboundAccountingSnapshot,
};
pub use dns_outbound::{
    build_refused_response, build_return_response, parse_dns_query, CompiledDnsOutboundPolicy,
    DnsHijackUnsafe, DnsOutboundDecision, DnsOutboundQuery, DnsQueryParseError,
};
pub use fake_dns::FakeIpStore;
pub use outbound::{
    open_tcp_stream_with_resolver_and_dialer, open_vless_tcp_stream,
    open_vless_tcp_stream_with_resolver, open_vless_tcp_stream_with_resolver_and_dialer,
    open_vless_udp_stream_with_resolver_and_dialer, DnsOutbound, OutboundFactory, OutboundGraph,
    OutboundHealthFailure, OutboundHealthSnapshot, OutboundHealthState,
    OutboundHealthStatusSnapshot, OutboundNode, OutboundNodeId, OutboundNodeKind,
    OutboundProxyGraphError, OutboundRouter, OutboundSelectionOverlay, OutboundSelectionSnapshot,
    OutboundSelectorGroup, OutboundSelectorGroupSnapshot, RoutingPolicySnapshot, TcpOutbound,
    UdpOutbound, VlessTcpOutbound, VlessUdpFraming,
};
pub use runtime_log::{RuntimeLogConfig, RuntimeLogger};
pub use startup_probe::{
    OutboundProbeError, OutboundProbeOutcome, StartupProbeError, StartupProbeOptions,
    MAX_OUTBOUND_PROBE_TIMEOUT,
};
pub use tun_admission::{TunAdmissionPolicy, TunFlow, TunFlowAdmission};
pub use tun_fd::{TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime};

/// What [`Core::network_changed`] asked to move to the new network. Requests
/// accepted, coalesced with those still pending, and not sockets bound,
/// handshakes completed or connections that will survive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkChangeReport {
    /// What [`Core::rebind_wireguard`] returns.
    pub wireguard: u64,
    /// What [`Core::rebind_hysteria`] and [`Core::rebind_quic`] return,
    /// added up.
    pub quic: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreState {
    Created,
    Running,
    Stopped,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunRuntimeOptions {
    pub collect_tcp_timings: bool,
    pub profile: TunRuntimeProfile,
    pub dns_bootstrap: DnsBootstrapMode,
    /// Host resource limits for each Hysteria outbound, shared by all inbounds.
    /// Independent of the TUN profile and never interpreted as Xray JSON fields.
    pub hysteria_stream_limits: HysteriaStreamLimits,
    /// MTU of the host's TUN interface. The host must give the interface the
    /// same value (`VpnService.Builder.setMtu`, `NEPacketTunnelNetworkSettings.mtu`).
    pub mtu: TunMtu,
}

/// MTU of the TUN link, validated to [`TunMtu::MIN`]..=[`TunMtu::MAX`].
/// The default stays 1500 on every profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunMtu(u16);

impl Default for TunMtu {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TunMtu {
    /// The IPv6 minimum link MTU (RFC 8200).
    pub const MIN: u32 = 1280;
    pub const MAX: u32 = 9000;
    pub const DEFAULT: Self = Self(1500);

    /// Rejects values outside `MIN..=MAX` instead of clamping them, so a
    /// host never runs with an MTU other than the one it gave its interface.
    pub fn new(mtu: u32) -> Result<Self, CoreError> {
        if !(Self::MIN..=Self::MAX).contains(&mtu) {
            return Err(CoreError::InvalidTunMtu(mtu));
        }
        Ok(Self(mtu as u16))
    }

    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

/// Bounded concurrent streams per Hysteria connection. A new TCP stream past
/// the limit fails; a new UDP session closes the least recently active one.
/// Increasing the limits admits more flows, not larger per-flow queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HysteriaStreamLimits {
    max_tcp_streams: u32,
    max_udp_sessions: u32,
}

impl Default for HysteriaStreamLimits {
    fn default() -> Self {
        Self {
            max_tcp_streams: 64,
            max_udp_sessions: 128,
        }
    }
}

impl HysteriaStreamLimits {
    pub fn new(max_tcp_streams: u32, max_udp_sessions: u32) -> Result<Self, CoreError> {
        if !(1..=1024).contains(&max_tcp_streams) || !(1..=128).contains(&max_udp_sessions) {
            return Err(xray_transport::hysteria::HysteriaError::Configuration.into());
        }
        Ok(Self {
            max_tcp_streams,
            max_udp_sessions,
        })
    }

    pub fn max_tcp_streams(self) -> u32 {
        self.max_tcp_streams
    }
    pub fn max_udp_sessions(self) -> u32 {
        self.max_udp_sessions
    }

    pub(crate) fn transport_limits(self) -> xray_transport::hysteria::HysteriaLimits {
        xray_transport::hysteria::HysteriaLimits {
            max_tcp_streams: self.max_tcp_streams as usize,
            max_udp_sessions: self.max_udp_sessions as usize,
            ..Default::default()
        }
    }
}

/// Controls bootstrap and no-configured-server fallback for managed runtime DNS.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DnsBootstrapMode {
    /// Resolve destinations through `dns.hosts` and configured `dns.servers`.
    /// With no configured servers, use the operating-system resolver. DNS
    /// upstream and outbound-server bootstrap uses `dns.hosts` plus the
    /// operating-system resolver. This is the default for embeddings that do
    /// not install a local DNS anchor and for future server runtimes.
    #[default]
    System,
    /// Resolve destinations through `dns.hosts` and configured `dns.servers`, and
    /// fail closed when neither can answer. Bootstrap itself uses only
    /// `dns.hosts`, so it cannot recurse through a tunnel-local DNS anchor.
    /// Mobile VPN integrations should use this after installing that anchor.
    /// Low-level constructors that inject a complete resolver bypass managed
    /// DNS policy and therefore do not use this mode.
    StaticOnly,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TunRuntimeProfile {
    #[default]
    Default,
    Mobile,
    MobilePlus,
    Desktop,
    LowMemory,
    Throughput,
}

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const DEFAULT_DNS_RUNTIME_PROFILE: TunRuntimeProfile = TunRuntimeProfile::Mobile;

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
)))]
const DEFAULT_DNS_RUNTIME_PROFILE: TunRuntimeProfile = TunRuntimeProfile::Desktop;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DnsRuntimeLimits {
    max_concurrent_operations: usize,
    idle_ttl_cap: Duration,
}

impl DnsRuntimeLimits {
    fn for_profile(profile: TunRuntimeProfile) -> Self {
        match profile {
            TunRuntimeProfile::Default => Self::for_profile(DEFAULT_DNS_RUNTIME_PROFILE),
            TunRuntimeProfile::LowMemory => Self {
                max_concurrent_operations: 8,
                idle_ttl_cap: Duration::from_secs(15),
            },
            TunRuntimeProfile::Mobile => Self {
                max_concurrent_operations: 16,
                idle_ttl_cap: Duration::from_secs(30),
            },
            TunRuntimeProfile::MobilePlus => Self {
                max_concurrent_operations: 32,
                idle_ttl_cap: Duration::from_secs(45),
            },
            TunRuntimeProfile::Desktop => Self {
                max_concurrent_operations: 32,
                idle_ttl_cap: Duration::from_secs(60),
            },
            TunRuntimeProfile::Throughput => Self {
                max_concurrent_operations: 64,
                idle_ttl_cap: Duration::from_secs(60),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunQueueOptions {
    pub mtu: usize,
    pub inbound_queue_depth: usize,
    pub outbound_queue_depth: usize,
}

impl TunRuntimeProfile {
    /// The phone profiles keep multiplexed transports' buffers small, and the
    /// desktop ones size them for throughput; `Default` follows the target.
    fn transport_memory_class(self) -> Option<xray_transport::MemoryClass> {
        match self {
            Self::Default => None,
            Self::Mobile | Self::MobilePlus | Self::LowMemory => {
                Some(xray_transport::MemoryClass::Constrained)
            }
            Self::Desktop | Self::Throughput => Some(xray_transport::MemoryClass::Standard),
        }
    }

    /// The TCP flows each WireGuard device and MASQUE tunnel carries at
    /// once, the queue for more, and each flow's buffers. `Default` follows
    /// the target.
    fn tunnel_flow_limits(self) -> xray_wireguard::FlowLimits {
        use xray_wireguard::FlowLimits;
        let limits = match self {
            Self::Default => FlowLimits::default(),
            Self::LowMemory => FlowLimits::LOW_MEMORY,
            Self::Mobile | Self::MobilePlus => FlowLimits::MOBILE,
            Self::Desktop | Self::Throughput => FlowLimits::DESKTOP,
        };
        // A TUN flow waiting for a place holds one of the TUN's pending-open
        // permits, which flows to every outbound share: one tunnel's queue
        // takes at most half of them.
        let waiting = (tun::tcp_pending_open_limit(self) / 2).min(FlowLimits::MAX_TCP_WAITING);
        FlowLimits::new(limits.tcp(), waiting, limits.tcp_buffer()).unwrap_or(limits)
    }
}

impl TunRuntimeOptions {
    pub fn with_profile(profile: TunRuntimeProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    pub fn tun_queue_options(self) -> TunQueueOptions {
        match self.profile {
            TunRuntimeProfile::LowMemory => TunQueueOptions {
                mtu: self.mtu.get(),
                inbound_queue_depth: 256,
                outbound_queue_depth: 512,
            },
            TunRuntimeProfile::Throughput => TunQueueOptions {
                mtu: self.mtu.get(),
                inbound_queue_depth: 2048,
                outbound_queue_depth: 8192,
            },
            TunRuntimeProfile::MobilePlus => TunQueueOptions {
                mtu: self.mtu.get(),
                inbound_queue_depth: 2048,
                outbound_queue_depth: 8192,
            },
            TunRuntimeProfile::Default | TunRuntimeProfile::Mobile | TunRuntimeProfile::Desktop => {
                TunQueueOptions {
                    mtu: self.mtu.get(),
                    inbound_queue_depth: TUN_INBOUND_QUEUE_DEPTH,
                    outbound_queue_depth: TUN_OUTBOUND_QUEUE_DEPTH,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundInbound {
    pub tag: Option<String>,
    pub addr: SocketAddr,
}

#[derive(Debug)]
struct RuntimeState {
    inbounds: Vec<BoundInbound>,
    tasks: Vec<JoinHandle<()>>,
    probe_dns: ProbeDnsResolvers,
    fake_ip_carry_over: Option<fake_dns::FakeIpCarryOver>,
}

/// Runtime DNS resolvers shared by the startup probe, the observatory, and
/// host-requested outbound probes while the core runs.
#[derive(Clone)]
struct ProbeDnsResolvers {
    destination: Arc<dyn DnsResolver>,
    bootstrap: Arc<dyn DnsResolver>,
}

impl std::fmt::Debug for ProbeDnsResolvers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProbeDnsResolvers")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Trojan(#[from] xray_proxy::trojan::WireError),
    #[error(transparent)]
    Socks(#[from] xray_proxy::outbound::SocksClientError),
    #[error(transparent)]
    Http(#[from] xray_proxy::outbound::HttpClientError),
    #[error(transparent)]
    Hysteria(#[from] xray_transport::hysteria::HysteriaError),
    #[error(transparent)]
    Wireguard(#[from] xray_wireguard::Error),
    #[error(transparent)]
    Masque(#[from] xray_transport::masque::MasqueError),
    #[error("TUN MTU {0} is outside {min}..={max}", min = TunMtu::MIN, max = TunMtu::MAX)]
    InvalidTunMtu(u32),
    #[error("core is already running")]
    AlreadyRunning,
    #[error("core is already stopped")]
    AlreadyStopped,
    #[error("startup probe was cancelled")]
    StartupProbeCancelled,
    #[error("no supported inbound found")]
    NoSupportedInbound,
    #[error(
        "TPROXY inbound requires Linux; configure a TUN, SOCKS or HTTP inbound on this platform"
    )]
    UnsupportedTproxyPlatform,
    #[error("no supported outbound found")]
    NoSupportedOutbound,
    /// A path that needs a dialable transport (an internal DNS client, a
    /// probe or a TUN DNS upstream) was routed to a `blackhole` outbound.
    /// Session inbounds handle blackhole selection themselves and never dial.
    #[error("traffic was routed to a blackhole outbound")]
    BlackholeOutbound,
    /// A path with no destination to route again, such as a probe of the
    /// outbound itself, reached a `loopback` outbound.
    #[error("traffic was routed to a loopback outbound with nothing to route again")]
    LoopbackOutbound,
    /// A connection met more loopback outbounds in a row than it may pass.
    #[error("traffic passed through more than {0} loopback outbounds in a row")]
    LoopbackChainTooLong(usize),
    #[error("outbound selector group {0:?} was not found")]
    OutboundSelectorGroupNotFound(String),
    #[error("outbound {outbound:?} is not a candidate of selector group {group:?}")]
    OutboundSelectorCandidateNotFound { group: String, outbound: String },
    #[error("routing policy references unknown outbound {0:?}")]
    RoutingPolicyOutboundNotFound(String),
    #[error("routing policy references unknown balancer {0:?}")]
    RoutingPolicyBalancerNotFound(String),
    #[error("routing policy cannot change balancer topology; create a new core handle")]
    RoutingPolicyBalancerTopologyChanged,
    #[error("routing policy revision is exhausted")]
    RoutingPolicyRevisionExhausted,
    #[error("IPOnDemand DNS answer exceeds the routing limit of {limit} addresses")]
    RoutingDnsAddressLimitExceeded { limit: usize },
    #[error(transparent)]
    OutboundProxyGraph(#[from] OutboundProxyGraphError),
    #[error("outbound chaining does not support {0}")]
    UnsupportedOutboundProxyNetwork(&'static str),
    #[error("unauthenticated SOCKS/HTTP or dokodemo-door forwarder listener requires explicit LAN exposure permission")]
    UnauthenticatedLanExposure,
    #[error("invalid fake-IP configuration")]
    InvalidFakeIpConfiguration,
    #[error("invalid observatory probe URL")]
    InvalidObservatoryProbeUrl,
    #[error("outbound network is not supported")]
    UnsupportedOutboundNetwork,
    #[error("outbound security is not supported")]
    UnsupportedOutboundSecurity,
    // Reserved for future config address kinds; current VLESS TCP selection supports IP and domain servers.
    #[error("outbound server address is not supported")]
    UnsupportedOutboundServerAddress,
    #[error("outbound flow is not supported")]
    UnsupportedOutboundFlow,
    /// Carries the offending value because the other outbound-config errors
    /// above cannot: told only that "outbound network is not supported", a user
    /// whose `grpcSettings.authority` holds a `/` would conclude that
    /// `network: "grpc"` is unimplemented, which is now the wrong answer to a
    /// question about one character in one string.
    ///
    /// Names the key as well as the value, because
    /// [`Self::UnrepresentableGrpcAuthority`] is the same complaint about a
    /// value the user never wrote and the two have to be told apart from the
    /// message alone.
    ///
    /// **Debug-formatted, as are both variants below it, and for a reason all
    /// three share.** Each carries a value that arrived as free-form profile
    /// JSON, and no layer between that JSON and this message checks any of them
    /// for control characters: this one is filtered for emptiness and nothing
    /// else (`crates/xray-config/src/parser.rs:2869-2872`), and the sources
    /// [`Self::UnrepresentableGrpcAuthority`] derives from are no better off.
    /// So each value can hold a CR LF, and under `{0}` the message would render
    /// as two lines rather than one — the second of them written by the
    /// profile, wherever the error is shown. `xray-cli` prints it to stderr
    /// (`crates/xray-cli/src/main.rs:10`) and `xray-ffi` hands `to_string()` to
    /// the error struct the host app logs (`crates/xray-ffi/src/lib.rs:866` on
    /// load, `lib.rs:1542` on start). Escaping costs the message nothing:
    /// `{0:?}` also quotes the value, which is all the backticks it replaced
    /// were doing.
    #[error("grpcSettings.authority {0:?} is not a valid HTTP/2 authority")]
    InvalidGrpcAuthority(String),
    /// The rest of Xray's `:authority` chain — `tlsSettings.serverName`, the
    /// destination domain, the `host:port` last resort
    /// (`Xray-core/transport/internet/grpc/dial.go:159-167`) — resolving to
    /// something `http::uri::Authority` will not hold.
    ///
    /// Separate from [`Self::InvalidGrpcAuthority`] because the *cause* is
    /// separate. That one is a string in `grpcSettings.authority` and the user
    /// can edit the character that is wrong. This one is a value we derived on
    /// their behalf, so naming `grpcSettings.authority` would send them
    /// looking for a key their config does not contain; `key` names the one it
    /// does. Why it is still a refusal rather than a fallback is in
    /// `outbound::grpc_authority` — briefly, `h2` reads `:authority` out of an
    /// `http::Uri` and nothing else, so a value no `Authority` can hold is one
    /// no request can carry.
    ///
    /// `value` is Debug-formatted for the reason
    /// [`Self::InvalidGrpcAuthority`] gives. Deriving the value is no
    /// sanitisation of it: `tlsSettings.serverName` is copied out of the JSON
    /// unchecked (`crates/xray-config/src/parser.rs:3157-3160`) and
    /// `settings.vnext[0].address` becomes a domain verbatim whenever it does
    /// not parse as an `IpAddr` (`parser.rs:2439-2451`), so every branch of the
    /// chain can hand this variant a CR LF.
    #[error("the gRPC :authority derived from {key} {value:?} is not a valid HTTP/2 authority")]
    UnrepresentableGrpcAuthority {
        /// The config key that produced the value, so the message hands the
        /// user something to search their profile for. Names *two* keys on the
        /// last-resort branch, where the authority is composed rather than
        /// copied and neither key on its own holds `value`.
        key: &'static str,
        /// The resolved authority: the named key's value verbatim on the
        /// branches that copy one, and `address:port` on the last-resort
        /// branch, which is why `key` names the port key there too.
        value: String,
    },
    /// A `grpcSettings.user_agent` that no HTTP header can carry, refused when
    /// the outbound is built rather than on every dial for as long as the
    /// config stands. `xray_transport::stream::GrpcConfig::user_agent` has the
    /// reasoning and the measurements behind it — briefly, grpc-go's client
    /// sends the value unvalidated and a grpc-go peer then resets every stream
    /// it opens, so refusing here costs no profile that worked upstream.
    ///
    /// **Debug-formatted, as its two `:authority` neighbours now are** — but
    /// this variant came by it first, because the values it rejects are exactly
    /// the ones holding control characters. That made the exposure impossible to
    /// miss here and easy to miss next door, where a CR LF is only one of many
    /// ways to fail an `Authority` parse; [`Self::InvalidGrpcAuthority`] now
    /// states the rule for all three.
    #[error("grpcSettings.user_agent {0:?} is not a valid HTTP header value")]
    InvalidGrpcUserAgent(String),
    /// An XHTTP setting that parsed successfully but cannot be represented by
    /// the selected HTTP engine without silently changing its behavior.
    #[error("invalid or unsupported XHTTP configuration: {0:?}")]
    InvalidXhttpConfiguration(String),
    #[error("invalid or unsupported XDRIVE configuration: {0}")]
    InvalidXdriveConfiguration(String),
    #[error("XTLS rejected UDP/443 traffic")]
    VisionUdp443Rejected,
    #[error("transport error: {0}")]
    Transport(#[from] xray_transport::TransportError),
    #[error("vless header error: {0}")]
    VlessHeader(#[from] xray_proxy::vless::WireError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("startup probe failed: {0}")]
    StartupProbe(#[from] StartupProbeError),
}

pub struct Core {
    config: Arc<CoreConfig>,
    state: CoreState,
    shutdown: Shutdown,
    probe_shutdown: Shutdown,
    probe_generation: watch::Sender<u64>,
    startup_probe_shutdown: Shutdown,
    tun: Arc<TunEndpoint>,
    runtime: Option<RuntimeState>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Option<Arc<dyn DnsResolver>>,
    managed_dns_fallback_resolver: Option<Arc<dyn DnsResolver>>,
    dns_rules: DnsRules,
    managed_dns_resolver: bool,
    transport_dialer: Arc<TransportDialer>,
    /// What `addressPortStrategy` asks on a phone without `/etc/resolv.conf`.
    unconfigured_records: Arc<xray_transport::RecordResolverSlot>,
    outbound_router: Arc<OutboundRouter>,
    connection_registry: Arc<ConnectionRegistry>,
    tun_runtime_options: TunRuntimeOptions,
    tun_admission: Option<TunAdmissionPolicy>,
    startup_probe: Option<StartupProbeOptions>,
    runtime_logger: RuntimeLogger,
    fake_ip_store: FakeIpStore,
}

impl Drop for Core {
    fn drop(&mut self) {
        // Preflight can build DNS on a core that never starts or calls stop.
        // The slot owns a resolver whose query transport holds the dialer,
        // and the dialer holds the slot. Break that cycle on every exit.
        self.unconfigured_records.set(None);
    }
}

struct CoreDnsDependencies {
    destination: Arc<dyn DnsResolver>,
    bootstrap: Option<Arc<dyn DnsResolver>>,
    managed_fallback: Option<Arc<dyn DnsResolver>>,
    rules: DnsRules,
    managed: bool,
}

impl Core {
    pub fn new(config: CoreConfig) -> Result<Self, CoreError> {
        let transport_dialer = Arc::new(TransportDialer::system()?);
        Self::with_managed_dns_dependencies(
            config,
            system_dns_resolver(transport_dialer.network_changes()),
            transport_dialer,
            TunRuntimeOptions::default(),
        )
    }

    /// Creates a core with an injected DNS resolver.
    ///
    /// The injected resolver is used as-is for deterministic tests and custom
    /// integrations. `config.dns` hosts and servers are applied by the default
    /// constructors (`new` and `with_tun_runtime_options`) instead.
    pub fn with_dns_resolver(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, CoreError> {
        let dns_rules = DnsRules::injected(&mut config);
        Self::build(
            config,
            CoreDnsDependencies {
                destination: Arc::clone(&dns_resolver),
                bootstrap: Some(dns_resolver),
                managed_fallback: None,
                rules: dns_rules,
                managed: false,
            },
            Arc::new(TransportDialer::system()?),
            TunRuntimeOptions::default(),
        )
    }

    pub fn with_tun_runtime_options(
        config: CoreConfig,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        let transport_dialer = Arc::new(TransportDialer::system()?);
        Self::with_managed_dns_dependencies(
            config,
            system_dns_resolver(transport_dialer.network_changes()),
            transport_dialer,
            tun_runtime_options,
        )
    }

    /// Creates a managed-DNS core with an embedding-provided platform resolver.
    ///
    /// In [`DnsBootstrapMode::System`], the resolver is used only after
    /// `dns.hosts` for destination fallback and non-recursive upstream/carrier
    /// bootstrap. Configured `dns.servers` remain active for destinations and
    /// are never used to bootstrap themselves. [`DnsBootstrapMode::StaticOnly`]
    /// ignores this dependency and continues to fail closed outside
    /// `dns.hosts`.
    pub fn with_platform_dns_resolver(
        config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, CoreError> {
        Self::with_platform_dns_resolver_and_tun_options(
            config,
            platform_dns_resolver,
            TunRuntimeOptions::default(),
        )
    }

    /// The tun-policy variant of [`Core::with_platform_dns_resolver`].
    pub fn with_platform_dns_resolver_and_tun_options(
        config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            platform_dns_resolver,
            Arc::new(TransportDialer::system()?),
            tun_runtime_options,
        )
    }

    /// Creates a core whose System-mode direct DNS sockets and managed TUN
    /// routed Freedom DNS sockets share the dialer's socket-protection policy.
    pub fn with_transport_dialer_and_tun_options(
        config: CoreConfig,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            system_dns_resolver(transport_dialer.network_changes()),
            transport_dialer,
            tun_runtime_options,
        )
    }

    fn with_managed_dns_dependencies(
        mut config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        let dns_rules = DnsRules::from_config(&mut config);
        let (dns_resolver, dns_bootstrap_resolver, managed_dns_fallback_resolver) =
            match tun_runtime_options.dns_bootstrap {
                DnsBootstrapMode::System => (
                    configured_dns_resolver_for_config_with_socket_protector(
                        &config,
                        Arc::clone(&platform_dns_resolver),
                        dns_rules.clone(),
                        transport_dialer.socket_protector_arc(),
                    ),
                    Some(host_only_dns_resolver_for_config(
                        &config,
                        Arc::clone(&platform_dns_resolver),
                        dns_rules.hosts_only(),
                    )),
                    Some(platform_dns_resolver),
                ),
                DnsBootstrapMode::StaticOnly => {
                    let resolver = static_only_dns_resolver_for_config(
                        &config,
                        Arc::clone(&dns_rules.static_hosts),
                    );
                    (
                        Arc::clone(&resolver),
                        Some(resolver),
                        Some(Arc::new(FailClosedDnsResolver) as Arc<dyn DnsResolver>),
                    )
                }
            };
        Self::build(
            config,
            CoreDnsDependencies {
                destination: dns_resolver,
                bootstrap: dns_bootstrap_resolver,
                managed_fallback: managed_dns_fallback_resolver,
                rules: dns_rules,
                managed: true,
            },
            transport_dialer,
            tun_runtime_options,
        )
    }

    pub fn with_runtime_dependencies(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
    ) -> Result<Self, CoreError> {
        let dns_rules = DnsRules::injected(&mut config);
        Self::build(
            config,
            CoreDnsDependencies {
                destination: Arc::clone(&dns_resolver),
                bootstrap: Some(dns_resolver),
                managed_fallback: None,
                rules: dns_rules,
                managed: false,
            },
            transport_dialer,
            TunRuntimeOptions::default(),
        )
    }

    pub fn with_runtime_dependencies_and_tun_options(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        let dns_bootstrap_resolver = Some(Arc::clone(&dns_resolver));
        let dns_rules = DnsRules::injected(&mut config);
        Self::build(
            config,
            CoreDnsDependencies {
                destination: dns_resolver,
                bootstrap: dns_bootstrap_resolver,
                managed_fallback: None,
                rules: dns_rules,
                managed: false,
            },
            transport_dialer,
            tun_runtime_options,
        )
    }

    fn build(
        mut config: CoreConfig,
        mut dns: CoreDnsDependencies,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunRuntimeOptions,
    ) -> Result<Self, CoreError> {
        // Every socket takes Xray-core's defaults, TCP keepalive among them,
        // unless the dialer given sets options of its own; an outbound's
        // `sockopt` replaces them for its sockets.
        let transport_dialer = if transport_dialer.socket_options().is_some() {
            transport_dialer
        } else {
            Arc::new(
                transport_dialer
                    .as_ref()
                    .clone()
                    .with_socket_options(Arc::new(xray_transport::SocketOptions::default())),
            )
        };
        // A realm mask's STUN servers and rendezvous are resolved like an
        // outbound's server. A phone's SRV and TXT lookups ask `dns.servers`
        // once a start has a query transport for them.
        let unconfigured_records = Arc::new(xray_transport::RecordResolverSlot::default());
        let transport_dialer = Arc::new(
            transport_dialer
                .as_ref()
                .clone()
                .with_realm_resolver(
                    dns.bootstrap
                        .clone()
                        .unwrap_or_else(|| Arc::clone(&dns.destination)),
                )
                .with_unconfigured_record_resolver(Arc::clone(&unconfigured_records)),
        );
        dns.rules
            .route_probe
            .get_or_insert_with(|| transport_dialer.route_probe());
        if config.observatory.as_ref().is_some_and(|observatory| {
            startup_probe::parse_probe_url(&observatory.probe_url).is_err()
        }) {
            return Err(CoreError::InvalidObservatoryProbeUrl);
        }
        if config
            .burst_observatory
            .as_ref()
            .is_some_and(|observatory| {
                std::iter::once(&observatory.ping.destination)
                    .chain(&observatory.ping.connectivity)
                    .any(|url| startup_probe::parse_probe_url(url).is_err())
            })
        {
            return Err(CoreError::InvalidObservatoryProbeUrl);
        }
        // A split `fakedns` plans over `dns.servers`, which only the managed
        // resolver asks.
        if config.dns.fake_dns_split.is_some() && !dns.managed {
            return Err(CoreError::InvalidFakeIpConfiguration);
        }
        if fake_ip_pool(&config).is_some_and(|fake_ip| {
            fake_ip.enabled
                && fake_dns::FakeIpMapper::from_config(
                    fake_ip,
                    config.dns.query_strategy,
                    &[tun::TUN_DNS_ANCHOR, tun::TUN_CLIENT_IPV4],
                )
                .is_none()
        }) {
            return Err(CoreError::InvalidFakeIpConfiguration);
        }
        ensure_effective_dns_tag(&mut config);
        for outbound in &config.outbounds {
            // Freedom's flows and WireGuard's socket carry plain datagrams,
            // which their UDP masks shape directly, as Xray-core's
            // `FinalMask.DialUDP` wraps those sockets; WireGuard checks its
            // own as it is built below.
            if matches!(
                outbound.settings,
                xray_config::OutboundSettings::Freedom(_)
                    | xray_config::OutboundSettings::Wireguard(_)
            ) {
                outbound::direct_udp_masks(&outbound.stream)?;
            } else {
                outbound::validate_udp_noise(&outbound.stream)?;
            }
            if (outbound.stream.udp_noise.is_some()
                || outbound.stream.udp_header_custom.is_some()
                || outbound.stream.udp_sudoku.is_some()
                || outbound.stream.udp_xdns.is_some()
                || outbound.stream.udp_realm.is_some()
                || outbound.stream.udp_xicmp.is_some()
                || outbound.stream.udp_salamander.is_some())
                && matches!(
                    outbound.settings,
                    xray_config::OutboundSettings::Blackhole(_)
                        | xray_config::OutboundSettings::Dns(_)
                )
            {
                return Err(CoreError::UnsupportedOutboundNetwork);
            }
            if let Some(fragment) = &outbound.stream.tcp_fragment {
                // `tlshello` needs a TLS record to split; raw pieces go on
                // any TCP carrier.
                let tls_hello = fragment.packets == xray_config::FragmentPackets::TlsHello;
                if outbound.stream.network != xray_config::Network::Tcp
                    || matches!(outbound.settings, xray_config::OutboundSettings::Freedom(_))
                        && (outbound.stream.security != xray_config::StreamSecurity::None
                            || outbound.stream.transport != xray_config::StreamTransport::Raw)
                    || tls_hello
                        && !matches!(outbound.settings, xray_config::OutboundSettings::Freedom(_))
                        && outbound.stream.security == xray_config::StreamSecurity::None
                    || matches!(&outbound.stream.transport, xray_config::StreamTransport::Xhttp(xhttp) if xhttp.download.is_some() || matches!(&outbound.stream.security, xray_config::StreamSecurity::Tls(tls) if tls.alpn == ["h3"]))
                    || matches!(
                        &outbound.stream.transport,
                        xray_config::StreamTransport::Kcp(_)
                    )
                    || matches!(
                        outbound.settings,
                        xray_config::OutboundSettings::Dns(_)
                            | xray_config::OutboundSettings::Hysteria(_)
                            | xray_config::OutboundSettings::Wireguard(_)
                            | xray_config::OutboundSettings::Blackhole(_)
                            | xray_config::OutboundSettings::Loopback(_)
                    )
                {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                outbound::tcp_fragment_config(&outbound.stream)?;
            }
            // `header-custom`, `sudoku` and `xmc` run on the TCP carriers of
            // the outbounds that proxy over a stream transport, MASQUE's over
            // HTTP/2 among them, not on direct or DNS dials. Freedom writes a
            // `proxy-protocol` header too.
            if (outbound.stream.tcp_header_custom.is_some()
                || outbound.stream.tcp_proxy_protocol.is_some()
                    && !matches!(outbound.settings, xray_config::OutboundSettings::Freedom(_))
                || outbound.stream.tcp_sudoku.is_some()
                || outbound.stream.tcp_xmc.is_some())
                && !matches!(
                    outbound.settings,
                    xray_config::OutboundSettings::Vless(_)
                        | xray_config::OutboundSettings::Vmess(_)
                        | xray_config::OutboundSettings::Trojan(_)
                        | xray_config::OutboundSettings::Shadowsocks2022(_)
                        | xray_config::OutboundSettings::Socks(_)
                        | xray_config::OutboundSettings::Http(_)
                )
                && !outbound::masque::over_http2(outbound)
            {
                return Err(CoreError::UnsupportedOutboundNetwork);
            }
            if matches!(
                outbound.settings,
                xray_config::OutboundSettings::Wireguard(_)
            ) {
                outbound::WireguardOutbound::new(outbound)?;
            }
            if matches!(
                outbound.settings,
                xray_config::OutboundSettings::Hysteria(_)
            ) || matches!(
                outbound.stream.transport,
                xray_config::StreamTransport::Hysteria(_)
            ) {
                outbound::HysteriaOutbound::new(outbound)?;
            }
            // Built for each flow's first use; its refusals belong to the
            // start, as Hysteria's and WireGuard's.
            if matches!(outbound.settings, xray_config::OutboundSettings::Masque(_)) {
                outbound::MasqueOutbound::new(outbound)?;
            }
            // So is an XDRIVE storage.
            if let xray_config::StreamTransport::Xdrive(xdrive) = &outbound.stream.transport {
                outbound::xdrive::build_xdrive_transport(xdrive, &outbound.stream)?;
            }
        }
        let config = Arc::new(config);
        // Before any outbound exists: transports read it as they connect.
        xray_transport::set_memory_class(tun_runtime_options.profile.transport_memory_class());
        let outbound_graph = Arc::new(OutboundGraph::new(Arc::clone(&config)));
        outbound_graph.validate_proxy_chains()?;
        let outbound_factory = Arc::new(
            OutboundFactory::with_hysteria_stream_limits(
                outbound_graph,
                tun_runtime_options.hysteria_stream_limits,
            )
            .with_tunnel_flow_limits(tun_runtime_options.profile.tunnel_flow_limits()),
        );
        let outbound_router = Arc::new(OutboundRouter::from_factory(outbound_factory));
        // A bridge's outbound is dialed from the start, so its refusals
        // belong to the start too.
        for (index, _, _) in reverse::bridges(&config) {
            if let Some(node) = outbound_router.graph().nodes().get(index) {
                outbound_router.factory().cached_tcp_outbound(node.id())?;
            }
        }
        let shutdown = Shutdown::new();
        let tun_queue_options = tun_runtime_options.tun_queue_options();
        let tun = Arc::new(TunEndpoint::new_with_queue_depths(
            TunConfig {
                mtu: tun_queue_options.mtu,
                queue_depth: tun_queue_options.inbound_queue_depth,
            },
            tun_queue_options.inbound_queue_depth,
            tun_queue_options.outbound_queue_depth,
        ));

        Ok(Self {
            config,
            state: CoreState::Created,
            shutdown,
            probe_shutdown: Shutdown::new(),
            probe_generation: watch::Sender::new(0),
            startup_probe_shutdown: Shutdown::new(),
            tun,
            runtime: None,
            dns_resolver: dns.destination,
            dns_bootstrap_resolver: dns.bootstrap,
            managed_dns_fallback_resolver: dns.managed_fallback,
            dns_rules: dns.rules,
            managed_dns_resolver: dns.managed,
            transport_dialer,
            unconfigured_records,
            outbound_router,
            connection_registry: Arc::new(ConnectionRegistry::new()),
            tun_runtime_options,
            tun_admission: None,
            startup_probe: None,
            runtime_logger: RuntimeLogger::disabled(),
            fake_ip_store: FakeIpStore::process(),
        })
    }

    pub fn state(&self) -> CoreState {
        self.state
    }

    pub fn with_startup_probe(mut self, options: StartupProbeOptions) -> Self {
        self.startup_probe = Some(options);
        self
    }

    /// Sets the store this core takes fake-IP mappings from as it starts and
    /// leaves its own in as it stops, in place of [`FakeIpStore::process`].
    pub fn with_fake_ip_store(mut self, store: FakeIpStore) -> Self {
        self.fake_ip_store = store;
        self
    }

    /// Configure admission before start; existing flows cannot be reclassified.
    pub fn set_tun_admission(
        &mut self,
        policy: Option<TunAdmissionPolicy>,
    ) -> Result<(), CoreError> {
        if self.state == CoreState::Running {
            return Err(CoreError::AlreadyRunning);
        }
        self.tun_admission = policy;
        Ok(())
    }

    pub fn set_startup_probe(&mut self, options: Option<StartupProbeOptions>) {
        self.startup_probe = options;
    }

    pub fn set_runtime_logger(&mut self, runtime_logger: RuntimeLogger) {
        // A socket option that fails without failing its dial is logged, as
        // Xray-core logs it.
        let logger = runtime_logger.clone();
        self.transport_dialer = Arc::new(
            self.transport_dialer
                .as_ref()
                .clone()
                .with_socket_options_report(Arc::new(move |error: &std::io::Error| {
                    logger.debug(|| format!("failed to apply socket options: {error}"));
                })),
        );
        self.runtime_logger = runtime_logger;
    }

    pub fn runtime_logger(&self) -> &RuntimeLogger {
        &self.runtime_logger
    }

    pub fn outbound_graph(&self) -> &OutboundGraph {
        self.outbound_router.graph()
    }

    pub fn outbound_factory(&self) -> &OutboundFactory {
        self.outbound_router.factory()
    }

    pub fn outbound_selection(&self) -> &OutboundSelectionOverlay {
        self.outbound_router.selection()
    }

    pub fn set_outbound_selector_override(
        &self,
        group_tag: &str,
        outbound_tag: &str,
    ) -> Result<u64, CoreError> {
        self.outbound_selection()
            .set_override(group_tag, outbound_tag)
    }

    pub fn clear_outbound_selector_override(&self, group_tag: &str) -> Result<u64, CoreError> {
        self.outbound_selection().clear_override(group_tag)
    }

    pub fn outbound_selection_snapshot(&self) -> OutboundSelectionSnapshot {
        self.outbound_selection().snapshot()
    }

    pub fn outbound_health_snapshot(&self) -> OutboundHealthSnapshot {
        self.outbound_selection().health_snapshot()
    }

    /// Atomically replaces the routing rules and compiled geodata matchers for
    /// new flows. Existing flows and the immutable outbound graph are retained.
    pub fn replace_routing_policy(
        &self,
        routing: xray_config::RoutingConfig,
    ) -> Result<u64, CoreError> {
        self.outbound_router.replace_routing_policy(routing)
    }

    pub fn routing_policy_snapshot(&self) -> RoutingPolicySnapshot {
        self.outbound_router.routing_policy_snapshot()
    }

    pub fn connection_snapshot(&self) -> ConnectionSnapshot {
        self.connection_registry.snapshot()
    }

    pub fn outbound_accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        self.connection_registry.accounting_snapshot()
    }

    pub fn close_connection(&self, id: ConnectionId) -> Result<u64, ConnectionCloseError> {
        self.connection_registry.close(id)
    }

    /// Queues fresh protected carrier sockets for live Hysteria connections.
    /// Retains QUIC state and endpoints; count denotes acceptance, not recovery.
    /// A connection still being dialed is dialed afresh and not counted.
    pub fn rebind_hysteria(&self) -> u64 {
        let accepted = self.outbound_factory().rebind_hysteria();
        self.log_rebind("hysteria", accepted);
        accepted
    }

    /// Asks the live QUIC connections that are not Hysteria's for a fresh
    /// protected socket after an OS network change: XHTTP, MASQUE and
    /// XDRIVE's storages over HTTP/3. Streams and tunnels are kept; a
    /// connection behind a `realm`, `xdns` or `xicmp` mask stays as it is.
    /// An mKCP connection on its own UDP socket, plain or behind `realm`,
    /// cannot move, as its server would not know the new socket: it fails
    /// with `NetworkDown`, at once if its source address changed and
    /// otherwise unless its peer is heard within seconds. The count
    /// is of connections told, these among them, not of paths validated or
    /// of connections that survive. The kept DNS-over-HTTPS and
    /// DNS-over-QUIC connections are not told or counted: they are dropped,
    /// and the next query dials on the new network. A connection still being
    /// dialed cannot move either: it is dialed afresh, and not counted.
    pub fn rebind_quic(&self) -> u64 {
        let accepted = self.transport_dialer.network_changes().notify();
        self.log_rebind("quic", accepted);
        accepted
    }

    /// Rebinds live WireGuard carrier transports after an OS network change.
    /// Returns accepted (coalesced) requests, not completed handshakes. Lazy
    /// outbounds remain lazy; current endpoints and inner flows are retained.
    pub fn rebind_wireguard(&self) -> u64 {
        let accepted = self.outbound_factory().rebind_wireguard();
        self.log_rebind("wireguard", accepted);
        accepted
    }

    /// A host that does not call [`Core::network_changed`] tells of a new
    /// network by the rebinds alone.
    fn log_rebind(&self, kind: &'static str, accepted: u64) {
        if self.state == CoreState::Running {
            self.runtime_logger
                .debug(|| format!("Debug core rebind kind={kind} accepted={accepted}"));
        }
    }

    /// The host's one report that the OS network changed, Wi-Fi to cellular
    /// or back: nothing the core keeps of the old network serves a new flow.
    ///
    /// What is kept between flows over stream connections is retired: the
    /// pooled connections of Mux.Cool and XUDP, of gRPC, of XHTTP over
    /// HTTP/1.1 and HTTP/2, an HTTP outbound's HTTP/2 connection, MASQUE
    /// tunnels over HTTP/2, an XDRIVE storage's HTTP/1.1 and HTTP/2
    /// connections, and DNS over TCP and TLS. One that carries no flow
    /// closes, as do the VLESS `testpre` connections opened ahead; an idle
    /// DNS or XDRIVE connection closes when the next query or request finds
    /// it, or at its idle time. One that carries flows keeps them until they
    /// end or fail on the dead network, then closes; no flow is closed here.
    /// A connection being dialed across the call is not kept either: it
    /// serves the flow that asked for it and no other, and a gRPC or QUIC
    /// dial is abandoned for one on the new network.
    ///
    /// The DNS answers cached for destinations and servers are dropped,
    /// failures and the stale answers of `serveStale` included, and the kept
    /// DNS-over-HTTPS and DNS-over-QUIC connections with them. FakeDNS
    /// mappings stay, as do the answers a WireGuard or MASQUE tunnel
    /// resolved through itself, and the outbound chosen for a flow or for
    /// the DNS queries of one TUN client socket.
    ///
    /// What can move is moved, as by [`Core::rebind_wireguard`] and by
    /// [`Core::rebind_hysteria`] with [`Core::rebind_quic`], whose counts
    /// are returned: a host that calls this needs neither.
    ///
    /// Nonblocking and without a runtime of its own. A second call finds
    /// nothing kept and coalesces its rebinds, but starts a QUIC dial in
    /// progress over again. On a core that is not running it finds nothing
    /// to do, and once the core has stopped it does nothing.
    pub fn network_changed(&self) -> NetworkChangeReport {
        // The caches and pools first, so that nothing a rebind sets off
        // finds an answer or a connection of the old network.
        self.transport_dialer.network_changes().retire_pooled();
        let factory = self.outbound_factory();
        factory.network_changed();
        let report = NetworkChangeReport {
            wireguard: factory.rebind_wireguard(),
            quic: factory.rebind_hysteria() + self.transport_dialer.network_changes().notify(),
        };
        if self.state == CoreState::Running {
            self.runtime_logger.debug(|| {
                format!(
                    "Debug core networkChanged wireguard={} quic={}",
                    report.wireguard, report.quic
                )
            });
        }
        report
    }

    /// Cancels current and future preflight probes, and on-demand probes on a running core.
    ///
    /// This shared, nonblocking teardown step lets hosts drain shared probe
    /// calls before taking their exclusive lifecycle lock. It leaves normal
    /// traffic and health state untouched. Creating a new core resets the latch;
    /// this does not disable the legacy startup probe inside `start`.
    pub fn cancel_outbound_probes(&self) {
        self.startup_probe_shutdown.signal();
        if self.state == CoreState::Running {
            self.probe_shutdown.signal();
        }
    }

    /// Cancels the on-demand probes already running on this core and leaves later
    /// probes enabled.
    ///
    /// Each cancelled probe returns [`OutboundProbeError::CancelledInFlight`]
    /// without a health failure; a probe that starts concurrently with this
    /// call may run to completion. Unlike [`Self::cancel_outbound_probes`], this
    /// is not a teardown latch and does not touch startup-probe preflights.
    /// Nonblocking and callable from any thread that may run shared calls.
    pub fn cancel_inflight_outbound_probes(&self) {
        self.probe_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Runs the configured startup probe without binding listeners or starting TUN.
    ///
    /// Only a newly created core accepts this call. It retains the original
    /// config (including TUN DNS restrictions), bootstrap policy, outbound and
    /// dialer. Success and failure leave the core in `Created`; hosts must omit
    /// the startup probe on the later data-path core to avoid probing twice.
    /// `cancel_outbound_probes` cancels this call and rejects later preflights.
    pub async fn preflight_startup_probe(&self) -> Result<(), CoreError> {
        match self.state {
            CoreState::Running => return Err(CoreError::AlreadyRunning),
            CoreState::Stopped => return Err(CoreError::AlreadyStopped),
            CoreState::Created => {}
        }
        let Some(options) = self.startup_probe.clone() else {
            return Ok(());
        };
        let mut cancellation = self.startup_probe_shutdown.subscribe();
        let has_tun = self
            .config
            .inbounds
            .iter()
            .any(|inbound| matches!(inbound.protocol, InboundProtocol::Tun));
        let dns = self.runtime_dns_resolvers(&self.config, &self.outbound_router, has_tun);
        self.runtime_logger
            .debug(|| "Debug startupProbe preflight start".to_owned());
        let result = tokio::select! {
            biased;
            _ = async {
                while !*cancellation.borrow_and_update() {
                    if cancellation.changed().await.is_err() {
                        break;
                    }
                }
            } => Err(CoreError::StartupProbeCancelled),
            result = startup_probe::run_startup_probe(
                self.outbound_router.as_ref(),
                options,
                dns.destination.as_ref(),
                dns.bootstrap.as_ref(),
                self.transport_dialer.as_ref(),
            ) => result.map_err(CoreError::StartupProbe),
        };
        match &result {
            Ok(()) => self
                .runtime_logger
                .debug(|| "Debug startupProbe preflight success".to_owned()),
            Err(error) => self.runtime_logger.error(|| {
                format!(
                    "Debug startupProbe preflight fail error={}",
                    ErrorCategory::from(error)
                )
            }),
        }
        result
    }

    /// Runs one host-requested HTTP(S) probe through a leaf outbound.
    ///
    /// `options.outbound_tag` names a configured leaf outbound; `None` uses the
    /// default outbound. Routing rules, balancers, and selector overrides are
    /// bypassed, as for the startup probe and observatory, whose bounded dial
    /// path and runtime DNS resolvers this reuses. The whole probe is bounded
    /// by `options.timeout`, which must be positive and at most
    /// [`MAX_OUTBOUND_PROBE_TIMEOUT`]. Only a running core accepts probes.
    ///
    /// Rejected arguments return [`OutboundProbeError`] without network
    /// activity. A probe that ran returns its typed outcome; it does not update
    /// outbound health, selector state, or connection accounting.
    pub async fn probe_outbound_url(
        &self,
        options: StartupProbeOptions,
    ) -> Result<OutboundProbeOutcome, OutboundProbeError> {
        let dns = match (self.state, self.runtime.as_ref()) {
            (CoreState::Running, Some(runtime)) => runtime.probe_dns.clone(),
            _ => return Err(OutboundProbeError::NotRunning),
        };
        startup_probe::validate_outbound_probe(&options, self.outbound_graph())?;
        let mut cancellation = self.probe_shutdown.subscribe();
        let mut generation = self.probe_generation.subscribe();
        let started_generation = *generation.borrow_and_update();

        let probe_url = startup_probe::diagnostic_probe_url(&options.url);
        let timeout_ms = options.timeout.as_millis();
        let outbound = if options.outbound_tag.is_some() {
            "<configured>"
        } else {
            "default"
        };
        self.runtime_logger.debug(|| {
            format!(
                "Debug outboundProbe start url={probe_url} timeoutMs={timeout_ms} outbound={outbound}"
            )
        });
        let result = tokio::select! {
            biased;
            _ = async {
                while !*cancellation.borrow_and_update() {
                    if cancellation.changed().await.is_err() {
                        break;
                    }
                }
            } => return Err(OutboundProbeError::Cancelled),
            _ = generation.wait_for(|current| *current != started_generation) => {
                return Err(OutboundProbeError::CancelledInFlight)
            }
            result = startup_probe::run_outbound_url_probe(
                self.outbound_router.as_ref(),
                options,
                dns.destination.as_ref(),
                dns.bootstrap.as_ref(),
                self.transport_dialer.as_ref(),
                startup_probe::ProbeStatusPolicy::Success,
            ) => result,
        };
        let outcome = match result {
            Ok(delay) => {
                self.runtime_logger.debug(|| {
                    format!(
                        "Debug outboundProbe success url={probe_url} delayMs={}",
                        delay.as_millis()
                    )
                });
                OutboundProbeOutcome::Reachable { delay }
            }
            Err(error) => {
                let failure = error.health_failure();
                self.runtime_logger.debug(|| {
                    let status = match failure {
                        OutboundHealthFailure::HttpStatus(status) => format!(" status={status}"),
                        _ => String::new(),
                    };
                    format!(
                        "Debug outboundProbe fail url={probe_url} kind={}{status} error={}",
                        startup_probe::health_failure_label(failure),
                        ErrorCategory::from(&error)
                    )
                });
                OutboundProbeOutcome::Failed(failure)
            }
        };
        Ok(outcome)
    }

    fn runtime_dns_resolvers(
        &self,
        config: &Arc<CoreConfig>,
        outbound_router: &Arc<OutboundRouter>,
        forbid_tun_runtime_servers: bool,
    ) -> dns::RuntimeDnsResolvers {
        let bootstrap = self
            .dns_bootstrap_resolver
            .clone()
            .unwrap_or_else(|| Arc::clone(&self.dns_resolver));
        let forbidden_servers: Vec<SocketAddr> = if forbid_tun_runtime_servers {
            vec![
                SocketAddr::new(std::net::IpAddr::V4(tun::TUN_DNS_ANCHOR), 0),
                SocketAddr::new(std::net::IpAddr::V4(tun::TUN_CLIENT_IPV4), 0),
            ]
        } else {
            Vec::new()
        };
        let dns_limits = DnsRuntimeLimits::for_profile(self.tun_runtime_options.profile);
        let direct_executor = Arc::new(dns_outbound_runtime::DnsDirectExecutor::with_pool_config(
            Arc::clone(&bootstrap),
            Arc::clone(&self.transport_dialer),
            forbidden_servers.clone(),
            dns_outbound_runtime::DnsDirectPoolConfig::from_runtime_limit(
                dns_limits.max_concurrent_operations,
                dns_limits.idle_ttl_cap,
            ),
        ));
        let fake_ip_mapper = fake_ip_pool(config)
            .and_then(|fake_ip| {
                fake_dns::FakeIpMapper::from_config(
                    fake_ip,
                    config.dns.query_strategy,
                    &[tun::TUN_DNS_ANCHOR, tun::TUN_CLIENT_IPV4],
                )
            })
            .map(|mut mapper| {
                if let Some(probe) = &self.dns_rules.route_probe {
                    if config.dns.check_system_routes {
                        mapper = mapper.with_route_probe(Arc::clone(probe));
                    }
                    if let Some(clients) = &self.dns_rules.fake_overrides {
                        mapper = mapper.with_conditional_ipv4(
                            Arc::clone(clients),
                            config.dns.disable_fallback,
                            config.dns.disable_fallback_if_match,
                            Arc::clone(probe),
                        );
                    }
                }
                Arc::new(Mutex::new(mapper))
            });
        let query_transport = self.managed_dns_resolver.then(|| {
            Arc::new(dns::RoutedDnsQueryTransport::with_direct_executor(
                Arc::clone(outbound_router),
                Arc::clone(&bootstrap),
                Arc::clone(&self.transport_dialer),
                forbidden_servers.clone(),
                Arc::clone(&direct_executor),
                dns_limits.max_concurrent_operations,
            )) as Arc<dyn DnsQueryTransport>
        });
        self.unconfigured_records
            .set(self.configured_record_resolver(query_transport.as_ref()));
        let fallback = self
            .managed_dns_fallback_resolver
            .as_ref()
            .filter(|_| self.managed_dns_resolver);
        let destination = if let Some(fallback) = fallback {
            let resolver = configured_dns_resolver_from_config_with_transport(
                config.as_ref(),
                Arc::clone(fallback),
                None,
                self.dns_rules.clone(),
                query_transport.clone(),
                transport_dns_query_strategy(config.dns.query_strategy),
            );
            destination_dns_cache_for_config(
                config.as_ref(),
                resolver,
                self.dns_rules.route_probe.as_ref(),
                self.transport_dialer.network_changes(),
            )
        } else {
            assert!(
                !self.managed_dns_resolver,
                "managed DNS retains its destination fallback resolver"
            );
            Arc::clone(&self.dns_resolver)
        };
        let mut outbound =
            dns_outbound_runtime::DnsOutboundRuntime::with_direct_executor_and_fake_ip(
                Arc::clone(&destination),
                direct_executor.clone(),
                fake_ip_mapper.clone(),
                Arc::clone(&self.dns_rules.static_hosts),
                dns_limits.max_concurrent_operations,
            );
        // A split `fakedns` answers applications from its own plan; names it
        // does not fake go to `destination` and its cache.
        if let (Some(split), Some(mapper), Some(fallback)) =
            (&self.dns_rules.fake_split, &fake_ip_mapper, fallback)
        {
            let inner = configured_dns_resolver_parts(
                config.as_ref(),
                Arc::clone(fallback),
                None,
                self.dns_rules.clone(),
                query_transport.clone(),
                transport_dns_query_strategy(config.dns.query_strategy),
                DnsResolverRole::Destination,
            );
            let mut answering: Arc<dyn DnsResolver> =
                Arc::new(xray_transport::FakeSplitDnsResolver::answering(
                    inner,
                    Arc::clone(split),
                    Arc::new(fake_dns::FakeIpAddresses(Arc::clone(mapper))),
                    Arc::clone(&destination),
                ));
            if let Some(probe) = self.dns_rules.route_probe.as_ref() {
                if config.dns.check_system_routes {
                    answering = Arc::new(SystemRouteDnsResolver::new(answering, Arc::clone(probe)));
                }
            }
            outbound = dns_outbound_runtime::DnsOutboundRuntime::with_direct_executor_and_fake_ip(
                answering,
                direct_executor,
                None,
                Arc::clone(&self.dns_rules.static_hosts),
                dns_limits.max_concurrent_operations,
            )
            .with_split_fake_dns(Arc::clone(mapper));
        }
        let outbound = Arc::new(outbound);
        dns::RuntimeDnsResolvers {
            destination,
            bootstrap,
            outbound,
            query_transport,
        }
    }

    /// SRV and TXT lookups over `dns.servers`, outside routing, or none
    /// without either `dns.servers` or `query_transport`.
    fn configured_record_resolver(
        &self,
        query_transport: Option<&Arc<dyn DnsQueryTransport>>,
    ) -> Option<Arc<dyn xray_transport::RecordResolver>> {
        let servers = self.dns_rules.name_servers.as_ref()?.record_servers();
        if servers.is_empty() {
            return None;
        }
        let resolver = xray_transport::ConfiguredRecordResolver::new(
            servers,
            Arc::clone(query_transport?),
            self.transport_dialer.socket_protector_arc(),
        );
        Some(Arc::new(resolver))
    }

    pub fn inbound_addr(&self, tag: Option<&str>) -> Option<SocketAddr> {
        self.runtime
            .as_ref()?
            .inbounds
            .iter()
            .find(|inbound| inbound.tag.as_deref() == tag)
            .map(|inbound| inbound.addr)
    }

    pub async fn start(&mut self) -> Result<(), CoreError> {
        if self.state == CoreState::Running {
            return Err(CoreError::AlreadyRunning);
        }
        if self.state == CoreState::Stopped {
            return Err(CoreError::AlreadyStopped);
        }

        self.runtime_logger.debug(|| {
            format!(
                "Debug core starting version={} os={} profile={:?} inbounds={} outbounds={}",
                version(),
                std::env::consts::OS,
                self.tun_runtime_options.profile,
                self.config.inbounds.len(),
                self.config.outbounds.len(),
            )
        });
        let result = self.start_runtime().await;
        match &result {
            Ok(()) => self
                .runtime_logger
                .debug(|| "Debug core started".to_owned()),
            Err(error) => self.runtime_logger.error(|| {
                format!(
                    "Debug core startFailed error={}",
                    ErrorCategory::from(error)
                )
            }),
        }
        result
    }

    async fn start_runtime(&mut self) -> Result<(), CoreError> {
        let mut bound_listeners = Vec::new();
        let mut tun_inbounds = Vec::new();
        let mut tproxy_inbounds = Vec::new();
        let mut forward_inbounds = Vec::new();
        for inbound in &self.config.inbounds {
            match &inbound.protocol {
                InboundProtocol::Tproxy(settings) => {
                    tproxy_inbounds.push((socks::tproxy::bind(inbound, *settings)?, inbound));
                    continue;
                }
                InboundProtocol::Forward(settings) => {
                    // A forwarder relays anyone who reaches it to its
                    // destination: the SOCKS/HTTP listen rule applies.
                    refuse_unconsented_lan_listen(inbound)?;
                    let bound = socks::forward::bind(inbound, settings).await?;
                    if !inbound.allow_unauthenticated_lan && !bound.addr.ip().is_loopback() {
                        return Err(CoreError::UnauthenticatedLanExposure);
                    }
                    forward_inbounds.push((bound, inbound));
                    continue;
                }
                InboundProtocol::Socks(_) | InboundProtocol::Http(_) => {}
                InboundProtocol::Tun => {
                    tun_inbounds.push((
                        inbound.tag.clone(),
                        inbound.sniffing.clone(),
                        policy::effective_policy_for_level(&self.config, inbound.user_level),
                    ));
                    continue;
                }
            }

            refuse_unconsented_lan_listen(inbound)?;
            let listener = TcpListener::bind((inbound.listen.as_str(), inbound.port)).await?;
            let addr = listener.local_addr()?;
            if !inbound.allow_unauthenticated_lan && !addr.ip().is_loopback() {
                return Err(CoreError::UnauthenticatedLanExposure);
            }
            bound_listeners.push((
                BoundInbound {
                    tag: inbound.tag.clone(),
                    addr,
                },
                inbound.protocol.clone(),
                inbound.sniffing.clone(),
                policy::effective_policy_for_level(&self.config, inbound.user_level),
                listener,
            ));
        }

        // A VLESS reverse proxy's bridge takes connections as an inbound does.
        let bridges = reverse::bridges(&self.config);
        if bound_listeners.is_empty()
            && tun_inbounds.is_empty()
            && tproxy_inbounds.is_empty()
            && forward_inbounds.is_empty()
            && bridges.is_empty()
        {
            return Err(CoreError::NoSupportedInbound);
        }

        let config = Arc::clone(&self.config);
        let outbound_router = Arc::clone(&self.outbound_router);
        let has_tun_inbound = !tun_inbounds.is_empty();
        let runtime_dns_resolvers =
            self.runtime_dns_resolvers(&config, &outbound_router, has_tun_inbound);
        // The fresh fake-IP mapper takes over the mappings the core stopped
        // last left, before any inbound can ask it for an address; a core
        // without fake IP or with another pool drops them.
        let fake_ip_carry_over = fake_dns::FakeIpCarryOver::adopt(
            &self.fake_ip_store,
            runtime_dns_resolvers.outbound.restore_fake_ip_mapper(),
        );
        if let Some(adopted) = fake_ip_carry_over
            .as_ref()
            .map(fake_dns::FakeIpCarryOver::adopted)
            .filter(|adopted| *adopted > 0)
        {
            self.runtime_logger
                .debug(|| format!("Debug fakeIp adopted mappings={adopted}"));
        }
        let mut inbounds = Vec::with_capacity(bound_listeners.len());
        let mut tasks = Vec::with_capacity(
            bound_listeners.len() + usize::from(has_tun_inbound) + usize::from(has_tun_inbound),
        );
        for (bound, protocol, sniffing, policy, listener) in bound_listeners {
            let inbound_tag = bound.tag.clone();
            let dns_resolvers = runtime_dns_resolvers.clone();
            let transport_dialer = Arc::clone(&self.transport_dialer);
            let task = match protocol {
                InboundProtocol::Socks(settings) => tokio::spawn(socks::serve_socks_listener(
                    listener,
                    Arc::new(settings),
                    inbound_tag,
                    Arc::clone(&config),
                    Arc::clone(&outbound_router),
                    dns_resolvers,
                    transport_dialer,
                    sniffing,
                    policy,
                    self.runtime_logger.clone(),
                    Arc::clone(&self.connection_registry),
                    self.shutdown.subscribe(),
                )),
                InboundProtocol::Http(settings) => tokio::spawn(http::serve_http_listener(
                    listener,
                    Arc::new(settings.accounts),
                    inbound_tag,
                    Arc::clone(&config),
                    Arc::clone(&outbound_router),
                    dns_resolvers,
                    transport_dialer,
                    sniffing,
                    policy,
                    self.runtime_logger.clone(),
                    Arc::clone(&self.connection_registry),
                    self.shutdown.subscribe(),
                )),
                InboundProtocol::Tun | InboundProtocol::Tproxy(_) | InboundProtocol::Forward(_) => {
                    continue
                }
            };
            inbounds.push(bound);
            tasks.push(task);
        }
        for (bound, inbound) in tproxy_inbounds {
            inbounds.push(BoundInbound {
                tag: inbound.tag.clone(),
                addr: bound.addr,
            });
            let context = socks::tproxy::Context {
                inbound_tag: inbound.tag.clone(),
                config: Arc::clone(&config),
                router: Arc::clone(&outbound_router),
                dns: runtime_dns_resolvers.clone(),
                dialer: Arc::clone(&self.transport_dialer),
                sniffing: inbound.sniffing.clone(),
                policy: policy::effective_policy_for_level(&config, inbound.user_level),
                logger: self.runtime_logger.clone(),
                registry: Arc::clone(&self.connection_registry),
            };
            tasks.push(tokio::spawn(socks::tproxy::serve(
                bound,
                context,
                self.shutdown.subscribe(),
            )));
        }
        for (bound, inbound) in forward_inbounds {
            inbounds.push(BoundInbound {
                tag: inbound.tag.clone(),
                addr: bound.addr,
            });
            let context = socks::ListenerContext {
                inbound_tag: inbound.tag.clone(),
                config: Arc::clone(&config),
                router: Arc::clone(&outbound_router),
                dns: runtime_dns_resolvers.clone(),
                dialer: Arc::clone(&self.transport_dialer),
                sniffing: inbound.sniffing.clone(),
                policy: policy::effective_policy_for_level(&config, inbound.user_level),
                logger: self.runtime_logger.clone(),
                registry: Arc::clone(&self.connection_registry),
            };
            tasks.push(tokio::spawn(socks::forward::serve(
                bound,
                context,
                self.shutdown.subscribe(),
            )));
        }
        for (index, settings, level) in bridges {
            if let Some(context) = reverse::context(
                index,
                settings,
                level,
                Arc::clone(&config),
                Arc::clone(&outbound_router),
                runtime_dns_resolvers.clone(),
                Arc::clone(&self.transport_dialer),
                self.runtime_logger.clone(),
                Arc::clone(&self.connection_registry),
            ) {
                tasks.push(tokio::spawn(reverse::run_bridge(
                    context,
                    self.shutdown.subscribe(),
                )));
            }
        }
        if has_tun_inbound {
            let tun_inbound_tag = tun_inbounds.first().and_then(|(tag, _, _)| tag.clone());
            let tun_runtime_options = TunRuntimeOptions {
                collect_tcp_timings: self.tun_runtime_options.collect_tcp_timings
                    || self.runtime_logger.is_enabled(),
                ..self.tun_runtime_options
            };
            tasks.push(tokio::spawn(tun::serve_tun_endpoint(
                Arc::clone(&self.tun),
                tun_inbound_tag,
                tun_inbounds
                    .first()
                    .and_then(|(_, sniffing, _)| sniffing.clone()),
                tun_inbounds
                    .first()
                    .map(|(_, _, policy)| *policy)
                    .unwrap_or_default(),
                Arc::clone(&config),
                Arc::clone(&outbound_router),
                Arc::clone(&runtime_dns_resolvers.destination),
                Some(Arc::clone(&runtime_dns_resolvers.bootstrap)),
                Arc::clone(&runtime_dns_resolvers.outbound),
                runtime_dns_resolvers.query_transport.clone(),
                Arc::clone(&self.transport_dialer),
                Arc::clone(&self.connection_registry),
                tun_runtime_options,
                self.tun_admission.clone(),
                self.runtime_logger.clone(),
                self.shutdown.subscribe(),
            )));
            if let Some(task) = runtime_stats_log::spawn_runtime_stats_logger(
                Arc::clone(&self.tun),
                self.runtime_logger.clone(),
                self.shutdown.subscribe(),
            ) {
                tasks.push(task);
            }
        }

        self.runtime = Some(RuntimeState {
            inbounds,
            tasks,
            probe_dns: ProbeDnsResolvers {
                destination: Arc::clone(&runtime_dns_resolvers.destination),
                bootstrap: Arc::clone(&runtime_dns_resolvers.bootstrap),
            },
            fake_ip_carry_over,
        });
        self.state = CoreState::Running;

        if let Some(options) = self.startup_probe.clone() {
            let probe_url = startup_probe::diagnostic_probe_url(&options.url);
            let probe_timeout_ms = options.timeout.as_millis();
            let probe_outbound = if options.outbound_tag.is_some() {
                "<configured>"
            } else {
                "default"
            };
            self.runtime_logger.debug(|| {
                format!(
                    "Debug startupProbe start url={probe_url} timeoutMs={probe_timeout_ms} outbound={probe_outbound}"
                )
            });
            if let Err(error) = startup_probe::run_startup_probe(
                outbound_router.as_ref(),
                options,
                runtime_dns_resolvers.destination.as_ref(),
                runtime_dns_resolvers.bootstrap.as_ref(),
                self.transport_dialer.as_ref(),
            )
            .await
            {
                self.runtime_logger.error(|| {
                    format!(
                        "Debug startupProbe fail url={probe_url} error={}",
                        ErrorCategory::from(&error)
                    )
                });
                let _ = self.stop().await;
                return Err(CoreError::StartupProbe(error));
            }
            self.runtime_logger
                .debug(|| format!("Debug startupProbe success url={probe_url}"));
        }

        if let Some(observatory) = config.observatory.clone() {
            let nodes = outbound_router
                .graph()
                .leaf_nodes_matching_prefixes(&observatory.subject_selectors);
            if !nodes.is_empty() {
                let runtime = health::ObservatoryRuntime::new(
                    observatory,
                    nodes,
                    Arc::clone(&outbound_router),
                    outbound_router.selection_handle(),
                    Arc::clone(&runtime_dns_resolvers.destination),
                    Arc::clone(&runtime_dns_resolvers.bootstrap),
                    Arc::clone(&self.transport_dialer),
                );
                let task =
                    tokio::spawn(health::run_observatory(runtime, self.shutdown.subscribe()));
                self.runtime
                    .as_mut()
                    .expect("running core retains runtime state")
                    .tasks
                    .push(task);
            }
        } else if let Some(observatory) = config.burst_observatory.clone() {
            // With both observatories Xray-core's strategies read the classic
            // one, registered first; only without it does the burst one run.
            let selection = outbound_router.selection_handle();
            selection.use_burst_health(outbound::BurstHealthPolicy {
                sampling: observatory.ping.sampling as usize,
                validity: observatory.ping.sample_validity(),
            });
            let nodes = outbound_router
                .graph()
                .leaf_nodes_matching_prefixes(&observatory.subject_selectors);
            if !nodes.is_empty() {
                let runtime = health::BurstObservatoryRuntime::new(
                    observatory.ping,
                    nodes,
                    Arc::clone(&outbound_router),
                    selection,
                    Arc::clone(&runtime_dns_resolvers.destination),
                    Arc::clone(&runtime_dns_resolvers.bootstrap),
                    Arc::clone(&self.transport_dialer),
                );
                let task = tokio::spawn(health::run_burst_observatory(
                    runtime,
                    self.shutdown.subscribe(),
                ));
                self.runtime
                    .as_mut()
                    .expect("running core retains runtime state")
                    .tasks
                    .push(task);
            }
        }

        Ok(())
    }

    pub async fn stop(&mut self) -> Result<(), CoreError> {
        self.startup_probe_shutdown.signal();
        self.probe_shutdown.signal();
        self.shutdown.signal();
        self.outbound_factory().close_sessions();
        // A core that never ran, or has stopped already, has nothing to tell.
        let was_running = self.runtime.is_some();
        if was_running {
            self.runtime_logger
                .debug(|| "Debug core stopping".to_owned());
        }
        if let Some(runtime) = self.runtime.take() {
            for task in runtime.tasks {
                // Runtime owners observe the shutdown signal and join their
                // connection tasks. Aborting the owner here would skip that
                // drain and let stop return while children are still closing.
                let _ = task.await;
            }
            // With nothing left to serve it, the mapper's state is final:
            // leave it to the next core started with this store.
            drop(runtime.fake_ip_carry_over);
        }
        self.outbound_factory().join_sessions().await;
        // The record resolver holds the stopped runtime's DNS transport.
        self.unconfigured_records.set(None);
        self.tun.close();
        self.state = CoreState::Stopped;
        if was_running {
            self.runtime_logger
                .debug(|| "Debug core stopped".to_owned());
        }
        Ok(())
    }

    pub fn tun(&self) -> &TunEndpoint {
        self.tun.as_ref()
    }

    pub fn tun_handle(&self) -> Arc<TunEndpoint> {
        Arc::clone(&self.tun)
    }
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The system resolver behind a cache that `network_changes` empties: an
/// answer of one network, a NAT64 address or a split-horizon name, is wrong
/// on the next.
fn system_dns_resolver(network_changes: &NetworkChanges) -> Arc<dyn DnsResolver> {
    Arc::new(
        CachingDnsResolver::new(Arc::new(SystemDnsResolver))
            .following_network_changes(network_changes),
    )
}

/// The destination cache over `resolver`, behind the global
/// `queryStrategy: "UseSystem"` narrowing when it is set, so cached entries
/// follow the system's routes. `network_changes` empties it, stale answers
/// kept for `serveStale` included.
fn destination_dns_cache_for_config(
    config: &CoreConfig,
    resolver: Arc<dyn DnsResolver>,
    route_probe: Option<&Arc<dyn RouteProbe>>,
    network_changes: &NetworkChanges,
) -> Arc<dyn DnsResolver> {
    let cached: Arc<dyn DnsResolver> = if config.dns.disable_cache {
        resolver
    } else if config.dns.serve_stale {
        Arc::new(
            CachingDnsResolver::with_stale_ttl(
                resolver,
                Duration::from_secs(u64::from(config.dns.serve_expired_ttl)),
            )
            .following_network_changes(network_changes),
        )
    } else {
        Arc::new(CachingDnsResolver::new(resolver).following_network_changes(network_changes))
    };
    match route_probe {
        Some(probe) if config.dns.check_system_routes => {
            Arc::new(SystemRouteDnsResolver::new(cached, Arc::clone(probe)))
        }
        Some(_) | None => cached,
    }
}

#[derive(Debug)]
struct FailClosedDnsResolver;

#[async_trait]
impl DnsResolver for FailClosedDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        Err(TransportError::NoResolvedAddress(domain.to_owned(), port))
    }
}

fn static_only_dns_resolver_for_config(
    config: &CoreConfig,
    static_hosts: Arc<DomainHostIndex<DnsHostTarget>>,
) -> Arc<dyn DnsResolver> {
    host_only_dns_resolver_for_config(
        config,
        Arc::new(FailClosedDnsResolver),
        DnsRules::hosts(static_hosts),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsResolverRole {
    Destination,
    Bootstrap,
}

fn take_name_server_policy_set(config: &mut CoreConfig) -> Arc<CompiledNameServerPolicies> {
    ensure_effective_dns_tag(config);
    let global_dns_tag = config.dns.tag.clone();
    let global_client_ip = config.dns.client_ip;
    // Xray-core numbers policies by their key's first appearance.
    let mut policy_ids: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let name_servers = config
        .dns
        .servers
        .iter_mut()
        .filter_map(|server| {
            let name_server = match server.endpoint() {
                DnsServerEndpoint::Ip(addr) => NameServer::Socket(addr),
                DnsServerEndpoint::Domain { domain, port } => NameServer::Domain {
                    domain: dns::normalize_dns_name(&domain)?,
                    port,
                },
            };
            let skip_fallback = server.skip_fallback();
            let transport = match server.transport() {
                ConfigDnsServerTransport::Classic => NameServerTransport::Classic,
                ConfigDnsServerTransport::TcpRouted => NameServerTransport::TcpRouted,
                ConfigDnsServerTransport::TcpLocal => NameServerTransport::TcpLocal,
                ConfigDnsServerTransport::TlsRouted => NameServerTransport::TlsRouted,
                ConfigDnsServerTransport::HttpsRouted => NameServerTransport::HttpsRouted,
                ConfigDnsServerTransport::HttpsLocal => NameServerTransport::HttpsLocal,
                ConfigDnsServerTransport::H2cRouted => NameServerTransport::H2cRouted,
                ConfigDnsServerTransport::H2cLocal => NameServerTransport::H2cLocal,
                ConfigDnsServerTransport::QuicLocal => NameServerTransport::QuicLocal,
                ConfigDnsServerTransport::System => NameServerTransport::System,
            };
            let query_strategy = transport_dns_query_strategy(server.query_strategy());
            let final_query = server.final_query();
            // A server's own clientIp replaces the global one, as in Xray-core.
            let client_ip = server.client_ip().or(global_client_ip);
            let next_policy_id = u32::try_from(policy_ids.len()).unwrap_or(u32::MAX) + 1;
            let policy_id = *policy_ids
                .entry(server.policy_key().to_owned())
                .or_insert(next_policy_id);
            let timeout = Some(Duration::from_millis(server.timeout_ms()));
            let tag = server.effective_tag(&global_dns_tag).to_owned();
            let (domains, expected_ips, unexpected_ips) = match server {
                DnsServerConfig::Policy(policy) => (
                    std::mem::take(&mut policy.domains),
                    std::mem::take(&mut policy.expected_ips),
                    std::mem::take(&mut policy.unexpected_ips),
                ),
                DnsServerConfig::Ip(_) | DnsServerConfig::Domain { .. } => (
                    DomainMatcherSet::default(),
                    DnsIpFilter::default(),
                    DnsIpFilter::default(),
                ),
            };
            Some(NameServerPolicy {
                server: name_server,
                tag: Some(tag),
                transport,
                https_path: server.https_path().map(str::to_owned),
                domains,
                expected_ips,
                unexpected_ips,
                timeout,
                skip_fallback,
                query_strategy,
                check_system_routes: server.check_system_routes(),
                final_query,
                client_ip,
                policy_id,
            })
        })
        .collect();
    Arc::new(CompiledNameServerPolicies::new(name_servers))
}

fn ensure_effective_dns_tag(config: &mut CoreConfig) {
    if config.dns.tag.is_empty() {
        config.dns.tag = format!("{GENERATED_DNS_TAG_PREFIX}{}", uuid::Uuid::new_v4());
    }
}

/// Converts `dns.hosts` into the transport index once; every resolver built
/// from this config shares it.
#[derive(Clone)]
struct DnsRules {
    name_servers: Option<Arc<CompiledNameServerPolicies>>,
    /// The `fakedns` entries of a split, in place among `name_servers`.
    fake_split: Option<Arc<xray_transport::FakeDnsSplit>>,
    /// Domain matches applied only to the plain first client's pool, never
    /// to the destination resolver.
    fake_overrides: Option<Arc<xray_transport::FakeDnsSplit>>,
    static_hosts: Arc<DomainHostIndex<DnsHostTarget>>,
    /// The dialer's route probe, shared so its cached result is, for
    /// `queryStrategy: "UseSystem"`.
    route_probe: Option<Arc<dyn RouteProbe>>,
}

impl DnsRules {
    fn fake_clients(
        servers: Vec<xray_config::DnsFakeServerConfig>,
        real_count: usize,
    ) -> Arc<xray_transport::FakeDnsSplit> {
        let fakes = servers
            .into_iter()
            .map(|server| {
                let policy = xray_transport::FakeDnsPolicy {
                    domains: server.domains,
                    expected_ips: server.expected_ips,
                    unexpected_ips: server.unexpected_ips,
                    skip_fallback: server.skip_fallback,
                    final_query: server.final_query,
                    query_strategy: transport_dns_query_strategy(server.query_strategy),
                    check_system_routes: server.check_system_routes,
                };
                (server.position, policy)
            })
            .collect();
        Arc::new(xray_transport::FakeDnsSplit::new(fakes, real_count))
    }

    fn fake_overrides(config: &mut CoreConfig) -> Option<Arc<xray_transport::FakeDnsSplit>> {
        let servers = std::mem::take(&mut config.dns.fake_dns_overrides);
        if servers.is_empty()
            || !(config.dns.disable_fallback
                || config.dns.disable_fallback_if_match
                || servers
                    .iter()
                    .any(|entry| entry.final_query && !entry.domains.is_empty()))
        {
            return None;
        }
        // Real servers have no domain matches here and follow the plain
        // first client in fallback, so none can supply an application answer.
        Some(Self::fake_clients(servers, 0))
    }

    fn from_config(config: &mut CoreConfig) -> Self {
        let name_servers = take_name_server_policy_set(config);
        let fake_split = config.dns.fake_dns_split.as_mut().map(|split| {
            Self::fake_clients(std::mem::take(&mut split.servers), name_servers.len())
        });
        Self {
            name_servers: Some(name_servers),
            fake_split,
            fake_overrides: Self::fake_overrides(config),
            static_hosts: Arc::new(std::mem::take(&mut config.dns.hosts)),
            route_probe: None,
        }
    }

    fn injected(config: &mut CoreConfig) -> Self {
        Self {
            name_servers: Some(Arc::default()),
            fake_split: None,
            fake_overrides: Self::fake_overrides(config),
            static_hosts: Arc::new(std::mem::take(&mut config.dns.hosts)),
            route_probe: None,
        }
    }

    fn hosts(static_hosts: Arc<DomainHostIndex<DnsHostTarget>>) -> Self {
        Self {
            name_servers: None,
            fake_split: None,
            fake_overrides: None,
            static_hosts,
            route_probe: None,
        }
    }

    fn hosts_only(&self) -> Self {
        Self {
            route_probe: self.route_probe.clone(),
            ..Self::hosts(Arc::clone(&self.static_hosts))
        }
    }
}

#[cfg(test)]
fn static_host_index(config: &CoreConfig) -> Arc<DomainHostIndex<DnsHostTarget>> {
    Arc::new(config.dns.hosts.clone())
}

fn host_only_dns_resolver_for_config(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    dns_rules: DnsRules,
) -> Arc<dyn DnsResolver> {
    configured_dns_resolver_from_config_with_transport_mode(
        config,
        fallback,
        None,
        dns_rules,
        None,
        TransportDnsQueryStrategy::UseIp,
        DnsResolverRole::Bootstrap,
    )
}

#[cfg(test)]
fn configured_dns_resolver_for_config(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    dns_rules: DnsRules,
) -> Arc<dyn DnsResolver> {
    configured_dns_resolver_for_config_with_socket_protector(config, fallback, dns_rules, None)
}

fn configured_dns_resolver_for_config_with_socket_protector(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    dns_rules: DnsRules,
    socket_protector: Option<Arc<dyn SocketProtector>>,
) -> Arc<dyn DnsResolver> {
    configured_dns_resolver_from_config(
        config,
        fallback,
        socket_protector,
        dns_rules,
        transport_dns_query_strategy(config.dns.query_strategy),
    )
}

fn configured_dns_resolver_from_config(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    socket_protector: Option<Arc<dyn SocketProtector>>,
    dns_rules: DnsRules,
    query_strategy: TransportDnsQueryStrategy,
) -> Arc<dyn DnsResolver> {
    configured_dns_resolver_from_config_with_transport(
        config,
        fallback,
        socket_protector,
        dns_rules,
        None,
        query_strategy,
    )
}

fn configured_dns_resolver_from_config_with_transport(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    socket_protector: Option<Arc<dyn SocketProtector>>,
    dns_rules: DnsRules,
    query_transport: Option<Arc<dyn DnsQueryTransport>>,
    query_strategy: TransportDnsQueryStrategy,
) -> Arc<dyn DnsResolver> {
    configured_dns_resolver_from_config_with_transport_mode(
        config,
        fallback,
        socket_protector,
        dns_rules,
        query_transport,
        query_strategy,
        DnsResolverRole::Destination,
    )
}

fn configured_dns_resolver_from_config_with_transport_mode(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    socket_protector: Option<Arc<dyn SocketProtector>>,
    dns_rules: DnsRules,
    query_transport: Option<Arc<dyn DnsQueryTransport>>,
    query_strategy: TransportDnsQueryStrategy,
    role: DnsResolverRole,
) -> Arc<dyn DnsResolver> {
    // A split `fakedns` shapes the plan of every lookup over `dns.servers`,
    // which then skips it, as Xray-core's internal lookups do.
    let split = dns_rules
        .fake_split
        .clone()
        .filter(|_| dns_rules.name_servers.is_some());
    let resolver = configured_dns_resolver_parts(
        config,
        fallback,
        socket_protector,
        dns_rules,
        query_transport,
        query_strategy,
        role,
    );
    match split {
        Some(split) => Arc::new(xray_transport::FakeSplitDnsResolver::internal(
            resolver, split,
        )),
        None => Arc::new(resolver),
    }
}

fn configured_dns_resolver_parts(
    config: &CoreConfig,
    fallback: Arc<dyn DnsResolver>,
    socket_protector: Option<Arc<dyn SocketProtector>>,
    dns_rules: DnsRules,
    query_transport: Option<Arc<dyn DnsQueryTransport>>,
    query_strategy: TransportDnsQueryStrategy,
    role: DnsResolverRole,
) -> ConfiguredDnsResolver {
    let mut resolver = ConfiguredDnsResolver::new(dns_rules.static_hosts, Vec::new(), fallback);
    if let Some(name_servers) = dns_rules.name_servers {
        resolver = resolver.with_name_server_policy_set(name_servers);
    }
    resolver = resolver
        .with_name_server_fallback_policy(
            config.dns.disable_fallback,
            config.dns.disable_fallback_if_match,
        )
        .with_query_strategy(query_strategy)
        .with_parallel_query(config.dns.enable_parallel_query);
    if let Some(probe) = dns_rules.route_probe {
        // Servers that check their own routes read the probe here. The
        // global `UseSystem` narrows ahead of the destination cache instead,
        // and the bootstrap resolver ignores the global strategy.
        resolver = resolver.with_system_routes(false, probe);
    }
    if role == DnsResolverRole::Bootstrap {
        resolver = resolver.without_system_fallback_timeout();
    }
    if let Some(transport) = query_transport {
        resolver = resolver.with_query_transport(transport);
    } else if let Some(protector) = socket_protector {
        resolver = resolver.with_socket_protector(protector);
    }
    resolver
}

/// The fake pool: `dns.fakeIp`, or that of a split `fakedns`.
fn fake_ip_pool(config: &CoreConfig) -> Option<&xray_config::DnsFakeIpConfig> {
    config.dns.fake_ip.as_ref().or(config
        .dns
        .fake_dns_split
        .as_ref()
        .map(|split| &split.fake_ip))
}

fn transport_dns_query_strategy(
    query_strategy: ConfigDnsQueryStrategy,
) -> TransportDnsQueryStrategy {
    match query_strategy {
        ConfigDnsQueryStrategy::UseIp => TransportDnsQueryStrategy::UseIp,
        ConfigDnsQueryStrategy::UseIpv4 => TransportDnsQueryStrategy::UseIpv4,
        ConfigDnsQueryStrategy::UseIpv6 => TransportDnsQueryStrategy::UseIpv6,
    }
}

/// Refuses, before binding, a listen address outside loopback that the
/// inbound has no `allowUnauthenticatedLan` consent for. A name is checked
/// after binding, against the address it bound.
fn refuse_unconsented_lan_listen(inbound: &xray_config::InboundConfig) -> Result<(), CoreError> {
    if inbound.allow_unauthenticated_lan {
        return Ok(());
    }
    let listen = inbound
        .listen
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(&inbound.listen);
    if listen
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| !address.is_loopback())
    {
        return Err(CoreError::UnauthenticatedLanExposure);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use xray_config::{parse_xray_json, DnsHostTarget, DnsServerConfig, DnsServerEndpoint};
    use xray_transport::{
        DnsLookup, DnsQueryMetadata, DnsQueryTransport, DnsQueryTransportKind, DnsResolver,
        NameServer, NameServerTransport, SocketHandle, SocketProtector, TransportDialer,
        TransportError,
    };

    use super::{
        configured_dns_resolver_for_config, configured_dns_resolver_from_config_with_transport,
        destination_dns_cache_for_config, host_only_dns_resolver_for_config, static_host_index,
        static_only_dns_resolver_for_config, take_name_server_policy_set, Core, DnsBootstrapMode,
        DnsRules, DnsRuntimeLimits, FakeIpStore, NetworkChanges, TransportDnsQueryStrategy,
        TunRuntimeOptions, TunRuntimeProfile,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_waits_for_runtime_shutdown_cleanup() {
        let config = parse_xray_json(r#"{"outbounds":[{"protocol":"freedom"}]}"#)
            .unwrap()
            .config;
        let mut core = Core::new(config).unwrap();
        let mut shutdown = core.shutdown.subscribe();
        let cleaned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = cleaned.clone();
        let owner = tokio::spawn(async move {
            while !*shutdown.borrow_and_update() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            // Model an owner's asynchronous drain after observing shutdown.
            tokio::task::yield_now().await;
            finished.store(true, Ordering::Release);
        });
        core.runtime = Some(super::RuntimeState {
            inbounds: Vec::new(),
            tasks: vec![owner],
            probe_dns: super::ProbeDnsResolvers {
                destination: Arc::new(StaticResolver),
                bootstrap: Arc::new(StaticResolver),
            },
            fake_ip_carry_over: None,
        });
        tokio::time::timeout(Duration::from_secs(1), core.stop())
            .await
            .unwrap()
            .unwrap();
        assert!(cleaned.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn dropping_preflight_core_releases_configured_dns_without_stop() {
        let config = parse_xray_json(
            r#"{"outbounds":[{"protocol":"freedom"}],"dns":{"servers":["192.0.2.53"]}}"#,
        )
        .unwrap()
        .config;
        let core = Core::new(config)
            .unwrap()
            .with_startup_probe(super::StartupProbeOptions {
                url: "http://127.0.0.1/".into(),
                timeout: Duration::from_secs(1),
                outbound_tag: None,
            });
        // Preflight builds the runtime resolvers before polling cancellation.
        // Cancel up front so the test never dials a server.
        core.cancel_outbound_probes();
        assert!(matches!(
            core.preflight_startup_probe().await,
            Err(super::CoreError::StartupProbeCancelled)
        ));
        assert!(core.unconfigured_records.get().is_some());
        let dialer = Arc::downgrade(&core.transport_dialer);
        let router = Arc::downgrade(&core.outbound_router);
        drop(core);
        assert!(dialer.upgrade().is_none());
        assert!(router.upgrade().is_none());
    }

    /// Only a split `fakedns` builds split state: a config without
    /// `fakedns`, or with the every-name one, keeps the destination resolver
    /// as the hijack resolver and its fake IP path as it was.
    #[tokio::test]
    async fn only_a_split_fakedns_builds_split_state() {
        let addr = |resolver: &Arc<dyn DnsResolver>| Arc::as_ptr(resolver).cast::<()>();
        for (servers, split, every_name) in [
            (r#"["192.0.2.53"]"#, false, false),
            (r#"["fakedns","192.0.2.53"]"#, false, true),
            (r#"["192.0.2.53","fakedns"]"#, true, false),
        ] {
            let config = parse_xray_json(&format!(
                r#"{{"outbounds":[{{"protocol":"freedom"}}],"dns":{{"servers":{servers}}}}}"#
            ))
            .unwrap()
            .config;
            assert_eq!(config.dns.fake_dns_split.is_some(), split, "{servers}");
            let core = Core::new(config).unwrap();
            assert_eq!(core.dns_rules.fake_split.is_some(), split, "{servers}");
            let resolvers = core.runtime_dns_resolvers(&core.config, &core.outbound_router, true);
            assert_eq!(
                addr(&resolvers.outbound.hijack_resolver()) == addr(&resolvers.destination),
                !split,
                "{servers}"
            );
            assert_eq!(
                resolvers.outbound.fake_ip_mapper().is_some(),
                every_name,
                "{servers}"
            );
            assert_eq!(
                resolvers.outbound.restore_fake_ip_mapper().is_some(),
                split || every_name,
                "{servers}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_core_started_after_another_stopped_keeps_its_fake_ip_mappings() {
        let config = |dns: &str| {
            parse_xray_json(&format!(
                r#"{{"inbounds":[{{"protocol":"socks","listen":"127.0.0.1","port":0}}],
                     "outbounds":[{{"protocol":"freedom"}}]{dns}}}"#
            ))
            .unwrap()
            .config
        };
        let fake_ip = r#","dns":{"fakeIp":{"enabled":true,"ipv4Pool":"198.18.0.0/16",
                                           "poolSize":4099,"ttl":60}}"#;
        // A store of the test's own: the process-wide one is shared by every
        // core of this binary.
        let store = FakeIpStore::new();
        let core = |dns: &str| {
            Core::new(config(dns))
                .unwrap()
                .with_fake_ip_store(store.clone())
        };
        let carry_over = |core: &Core| -> (Arc<Mutex<crate::fake_dns::FakeIpMapper>>, usize) {
            let carry_over = core
                .runtime
                .as_ref()
                .and_then(|runtime| runtime.fake_ip_carry_over.as_ref())
                .unwrap();
            (Arc::clone(carry_over.mapper()), carry_over.adopted())
        };

        let mut stopped = core(fake_ip);
        stopped.start().await.unwrap();
        let (mapper, adopted) = carry_over(&stopped);
        assert_eq!(adopted, 0);
        let ip = mapper
            .lock()
            .unwrap()
            .allocate_ipv4("carried.example")
            .unwrap();
        stopped.stop().await.unwrap();
        assert_eq!(store.held(), 1);

        let mut started = core(fake_ip);
        started.start().await.unwrap();
        let (mapper, adopted) = carry_over(&started);
        assert_eq!(adopted, 1);
        assert_eq!(store.held(), 0);
        assert_eq!(
            mapper.lock().unwrap().domain_for_ipv4(ip).as_deref(),
            Some("carried.example")
        );
        // A core dropped while running leaves its mappings too.
        drop(started);
        assert_eq!(store.held(), 1);

        // A core started without fake IP drops them.
        let mut plain = core("");
        plain.start().await.unwrap();
        assert_eq!(store.held(), 0);
        plain.stop().await.unwrap();
        assert_eq!(store.held(), 0);
    }

    struct StaticResolver;

    #[async_trait]
    impl DnsResolver for StaticResolver {
        async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            match domain {
                "alias.example" => Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                    port,
                )),
                _ => Err(TransportError::NoResolvedAddress(domain.to_owned(), port)),
            }
        }
    }

    struct PendingResolver;

    struct CountingResolver {
        calls: AtomicUsize,
        address: IpAddr,
    }

    impl CountingResolver {
        fn new(address: IpAddr) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                address,
            }
        }
    }

    #[async_trait]
    impl DnsResolver for CountingResolver {
        async fn resolve(&self, _domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(SocketAddr::new(self.address, port))
        }
    }

    #[tokio::test]
    async fn plain_fakedns_preserves_platform_destination_lookups() {
        for servers in [
            r#"["fakedns"]"#,
            r#"["fakedns",{"address":"fakedns","domains":["domain:filter.test"],"finalQuery":true,"unexpectedIPs":["198.18.0.0/15"]}]"#,
        ] {
            let config = parse_xray_json(&format!(
                r#"{{"outbounds":[{{"protocol":"freedom"}}],"dns":{{"servers":{servers}}}}}"#
            ))
            .unwrap()
            .config;
            let platform = Arc::new(CountingResolver::new(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            let core = Core::with_platform_dns_resolver(config, platform.clone()).unwrap();
            let runtime = core.runtime_dns_resolvers(&core.config, &core.outbound_router, true);
            assert!(core.dns_rules.fake_split.is_none());
            assert!(runtime.outbound.fake_ip_mapper().is_some());
            let address = runtime
                .destination
                .resolve("service.filter.test", 443)
                .await
                .unwrap();
            assert_eq!(address, SocketAddr::new(platform.address, 443), "{servers}");
            assert_eq!(platform.calls.load(Ordering::Relaxed), 1, "{servers}");
        }
    }

    struct NegativeCountingResolver(AtomicUsize);

    #[async_trait]
    impl DnsResolver for NegativeCountingResolver {
        async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(TransportError::DnsNameError(domain.to_owned(), port))
        }
    }

    #[tokio::test]
    async fn destination_dns_disable_cache_controls_core_owned_negative_cache() {
        let mut config = parse_xray_json(
            r#"{
                "inbounds": [],
                "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
            }"#,
        )
        .unwrap()
        .config;
        let cached_inner = Arc::new(NegativeCountingResolver(AtomicUsize::new(0)));
        let cached = destination_dns_cache_for_config(
            &config,
            cached_inner.clone() as Arc<dyn DnsResolver>,
            None,
            &NetworkChanges::default(),
        );
        assert!(cached.resolve("missing.example", 443).await.is_err());
        assert!(cached.resolve("missing.example", 443).await.is_err());
        assert_eq!(cached_inner.0.load(Ordering::Relaxed), 1);

        let uncached_inner = Arc::new(NegativeCountingResolver(AtomicUsize::new(0)));
        config.dns.disable_cache = true;
        let uncached = destination_dns_cache_for_config(
            &config,
            uncached_inner.clone() as Arc<dyn DnsResolver>,
            None,
            &NetworkChanges::default(),
        );
        assert!(uncached.resolve("missing.example", 443).await.is_err());
        assert!(uncached.resolve("missing.example", 443).await.is_err());
        assert_eq!(uncached_inner.0.load(Ordering::Relaxed), 2);
    }

    /// The core's destination cache holds the answers of one network: a
    /// reported change empties it, with and without `serveStale`, the name
    /// errors included, and the signal is the one of the dialer the core was
    /// given.
    #[tokio::test]
    async fn destination_dns_cache_is_emptied_by_a_network_change() {
        for serve_stale in [false, true] {
            let mut config = parse_xray_json(
                r#"{
                    "inbounds": [],
                    "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
                }"#,
            )
            .unwrap()
            .config;
            config.dns.serve_stale = serve_stale;
            config.dns.serve_expired_ttl = 60;
            let dialer = Arc::new(TransportDialer::system().unwrap());
            let core = Core::with_runtime_dependencies(
                config.clone(),
                Arc::new(CountingResolver::new(IpAddr::from([192, 0, 2, 1]))),
                Arc::clone(&dialer),
            )
            .unwrap();
            let changes = dialer.network_changes();

            let positive = Arc::new(CountingResolver::new(IpAddr::from([192, 0, 2, 2])));
            let negative = Arc::new(NegativeCountingResolver(AtomicUsize::new(0)));
            let found =
                destination_dns_cache_for_config(&config, positive.clone() as _, None, changes);
            let missing =
                destination_dns_cache_for_config(&config, negative.clone() as _, None, changes);
            for expected in 1..=3 {
                for _ in 0..2 {
                    found.resolve("moved.example", 443).await.unwrap();
                    assert!(missing.resolve("offline.example", 443).await.is_err());
                }
                assert_eq!(
                    positive.calls.load(Ordering::Relaxed),
                    expected,
                    "{serve_stale}"
                );
                assert_eq!(
                    negative.0.load(Ordering::Relaxed),
                    expected,
                    "{serve_stale}"
                );
                assert_eq!(changes.pooled_generation(), expected as u64 - 1);
                // Not started: nothing to move, and the caches still empty.
                assert_eq!(
                    core.network_changed(),
                    super::NetworkChangeReport::default()
                );
            }
        }
    }

    #[test]
    fn dns_runtime_resources_follow_runtime_profiles() {
        for (profile, operations, idle_ttl) in [
            (TunRuntimeProfile::LowMemory, 8, Duration::from_secs(15)),
            (TunRuntimeProfile::Mobile, 16, Duration::from_secs(30)),
            (TunRuntimeProfile::MobilePlus, 32, Duration::from_secs(45)),
            (TunRuntimeProfile::Desktop, 32, Duration::from_secs(60)),
            (TunRuntimeProfile::Throughput, 64, Duration::from_secs(60)),
        ] {
            assert_eq!(
                DnsRuntimeLimits::for_profile(profile),
                DnsRuntimeLimits {
                    max_concurrent_operations: operations,
                    idle_ttl_cap: idle_ttl,
                }
            );
        }
        assert_eq!(
            DnsRuntimeLimits::for_profile(TunRuntimeProfile::Default),
            DnsRuntimeLimits::for_profile(super::DEFAULT_DNS_RUNTIME_PROFILE)
        );
    }

    #[test]
    fn transport_memory_follows_the_device_class_a_profile_names() {
        use xray_transport::MemoryClass;

        for (profile, class) in [
            (TunRuntimeProfile::Default, None),
            (TunRuntimeProfile::LowMemory, Some(MemoryClass::Constrained)),
            (TunRuntimeProfile::Mobile, Some(MemoryClass::Constrained)),
            (
                TunRuntimeProfile::MobilePlus,
                Some(MemoryClass::Constrained),
            ),
            (TunRuntimeProfile::Desktop, Some(MemoryClass::Standard)),
            (TunRuntimeProfile::Throughput, Some(MemoryClass::Standard)),
        ] {
            assert_eq!(profile.transport_memory_class(), class, "{profile:?}");
        }
    }

    #[test]
    fn tunnel_flow_limits_follow_the_device_class_a_profile_names() {
        use xray_wireguard::FlowLimits;

        for (profile, preset, tcp_and_waiting) in [
            (TunRuntimeProfile::Default, FlowLimits::default(), None),
            (
                TunRuntimeProfile::LowMemory,
                FlowLimits::LOW_MEMORY,
                Some((32, 16)),
            ),
            (
                TunRuntimeProfile::Mobile,
                FlowLimits::MOBILE,
                Some((256, 32)),
            ),
            (
                TunRuntimeProfile::MobilePlus,
                FlowLimits::MOBILE,
                Some((256, 48)),
            ),
            (
                TunRuntimeProfile::Desktop,
                FlowLimits::DESKTOP,
                Some((256, 256)),
            ),
            (
                TunRuntimeProfile::Throughput,
                FlowLimits::DESKTOP,
                Some((256, 512)),
            ),
        ] {
            let limits = profile.tunnel_flow_limits();
            assert_eq!(limits.tcp(), preset.tcp(), "{profile:?}");
            assert_eq!(limits.tcp_buffer(), preset.tcp_buffer(), "{profile:?}");
            // Waiting flows leave half of the TUN's pending opens to other
            // outbounds.
            let pending_opens = crate::tun::tcp_pending_open_limit(profile);
            assert_eq!(limits.tcp_waiting(), pending_opens / 2, "{profile:?}");
            if let Some((tcp, waiting)) = tcp_and_waiting {
                assert_eq!(
                    (limits.tcp(), limits.tcp_waiting()),
                    (tcp, waiting),
                    "{profile:?}"
                );
            }
        }
        // The presets match the TUN profiles of their name.
        for (profile, preset) in [
            (TunRuntimeProfile::Default, FlowLimits::default()),
            (TunRuntimeProfile::LowMemory, FlowLimits::LOW_MEMORY),
            (TunRuntimeProfile::Mobile, FlowLimits::MOBILE),
            (TunRuntimeProfile::Desktop, FlowLimits::DESKTOP),
        ] {
            assert_eq!(profile.tunnel_flow_limits(), preset, "{profile:?}");
        }
    }

    #[async_trait]
    impl DnsResolver for PendingResolver {
        async fn resolve(&self, _domain: &str, _port: u16) -> Result<SocketAddr, TransportError> {
            std::future::pending().await
        }
    }

    struct DualStackResolver;

    #[async_trait]
    impl DnsResolver for DualStackResolver {
        async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            self.resolve_all(domain, port)
                .await?
                .socket_addrs()
                .first()
                .copied()
                .ok_or_else(|| TransportError::NoResolvedAddress(domain.to_owned(), port))
        }

        async fn resolve_all(&self, _domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
            Ok(DnsLookup::from_ips(
                [
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 94)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 94)),
                ],
                port,
                None,
            ))
        }
    }

    #[tokio::test]
    async fn configured_dns_query_strategy_filters_fallback_without_servers_or_hosts() {
        let raw = r#"{
            "dns": { "queryStrategy": "UseIPv6" },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver = configured_dns_resolver_for_config(
            &parsed.config,
            Arc::new(DualStackResolver),
            DnsRules {
                name_servers: Some(Arc::default()),
                fake_split: None,
                fake_overrides: None,
                static_hosts: static_host_index(&parsed.config),
                route_probe: None,
            },
        );

        let lookup = resolver.resolve_all("family.example", 443).await.unwrap();

        assert_eq!(
            lookup.socket_addrs(),
            [SocketAddr::from((
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 94),
                443,
            ))]
        );
    }

    #[test]
    fn phone_record_lookup_only_sends_h2c_directly_with_local_opt_in() {
        let raw = serde_json::json!({
            "dns": {"servers": ["h2c://192.0.2.1/routed", "h2c+local://192.0.2.2:8080/local?q=1"]},
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let mut config = parse_xray_json(&raw.to_string()).unwrap().config;
        let rules = DnsRules::from_config(&mut config);
        let asked = rules.name_servers.unwrap().record_servers();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            asked[0].transport,
            xray_transport::DnsQueryTransportKind::H2c
        );
        assert_eq!(
            asked[0].server,
            xray_transport::NameServer::Socket("192.0.2.2:8080".parse().unwrap())
        );
        assert_eq!(asked[0].https_path.as_deref(), Some("/local?q=1"));
    }

    /// A phone's SRV or TXT lookup asks its servers in turn before every
    /// dial, so of up to 32 `dns.servers` it takes the first eight it can
    /// ask: `localhost` and a DNS-over-TLS server are passed over, not counted.
    #[test]
    fn a_phones_record_lookup_asks_the_first_eight_servers_it_can() {
        let mut servers = vec![
            serde_json::json!("localhost"),
            serde_json::json!("tls://192.0.2.1"),
        ];
        servers.extend((10..20).map(|host| serde_json::json!(format!("192.0.2.{host}"))));
        let raw = serde_json::json!({
            "dns": {"servers": servers},
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let mut config = parse_xray_json(&raw.to_string())
            .expect("twelve DNS servers parse")
            .config;
        let rules = DnsRules::from_config(&mut config);
        let asked = rules.name_servers.unwrap().record_servers();
        let expected = (10..18)
            .map(|host| {
                xray_transport::NameServer::Socket(SocketAddr::from(([192, 0, 2, host], 53)))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            asked
                .iter()
                .map(|server| server.server.clone())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(asked
            .iter()
            .all(|server| server.transport == xray_transport::DnsQueryTransportKind::Udp));
    }

    #[tokio::test]
    async fn localhost_dns_servers_answer_from_the_platform_resolver() {
        let raw = r#"{
            "dns": {
              "servers": [
                "localhost",
                { "address": "LocalHost", "domains": ["domain:corp.example.net"], "queryStrategy": "UseIPv6" },
                "192.0.2.53"
              ]
            },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let mut config = parse_xray_json(raw)
            .expect("localhost DNS servers parse")
            .config;
        let rules = DnsRules::from_config(&mut config);
        let policies = rules.name_servers.clone().unwrap();
        assert_eq!(policies.transport(0), Some(NameServerTransport::System));
        assert_eq!(policies.transport(1), Some(NameServerTransport::System));
        assert_eq!(policies.transport(2), Some(NameServerTransport::Classic));
        let resolver =
            configured_dns_resolver_for_config(&config, Arc::new(DualStackResolver), rules);

        // The first server answers both families; 192.0.2.53 is never asked.
        let lookup = resolver.resolve_all("printer.lan", 443).await.unwrap();
        assert_eq!(
            lookup.socket_addrs(),
            [
                SocketAddr::from(([192, 0, 2, 94], 443)),
                SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 94), 443)),
            ]
        );
        assert!(lookup
            .ttl()
            .is_some_and(|ttl| ttl <= Duration::from_secs(300)));

        // A name its domains match goes to the second, IPv6-only, first.
        // (`git.corp.example` would not: the first already claims every
        // name under `example`, as Xray-core's local rules do.)
        let lookup = resolver
            .resolve_all("git.corp.example.net", 22)
            .await
            .unwrap();
        assert_eq!(
            lookup.socket_addrs(),
            [SocketAddr::from((
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 94),
                22
            ))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn configured_dns_resolver_bounds_no_server_fallback_in_core_wiring() {
        let raw = r#"{
            "dns": {},
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver = configured_dns_resolver_for_config(
            &parsed.config,
            Arc::new(PendingResolver),
            DnsRules {
                name_servers: Some(Arc::default()),
                fake_split: None,
                fake_overrides: None,
                static_hosts: static_host_index(&parsed.config),
                route_probe: None,
            },
        );
        let started_at = tokio::time::Instant::now();

        let error = resolver.resolve("bounded.example", 443).await.unwrap_err();

        assert!(matches!(
            error,
            TransportError::Dns { source, .. }
                if source.kind() == io::ErrorKind::TimedOut
        ));
        assert_eq!(started_at.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_dns_resolver_inherits_its_surrounding_deadline() {
        let raw = r#"{
            "dns": {},
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver = host_only_dns_resolver_for_config(
            &parsed.config,
            Arc::new(PendingResolver),
            DnsRules::hosts(static_host_index(&parsed.config)),
        );
        let started_at = tokio::time::Instant::now();

        let result = tokio::time::timeout(
            Duration::from_secs(6),
            resolver.resolve("bootstrap.example", 53),
        )
        .await;

        assert!(result.is_err());
        assert_eq!(started_at.elapsed(), Duration::from_secs(6));
    }

    #[tokio::test]
    async fn configured_dns_resolver_uses_config_hosts_before_fallback() {
        let raw = r#"{
            "dns": {
              "hosts": {
                "domain:service.example": "alias.example"
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver = configured_dns_resolver_for_config(
            &parsed.config,
            Arc::new(StaticResolver),
            DnsRules {
                name_servers: Some(Arc::default()),
                fake_split: None,
                fake_overrides: None,
                static_hosts: static_host_index(&parsed.config),
                route_probe: None,
            },
        );

        let addr = resolver
            .resolve("storage.service.example", 8443)
            .await
            .unwrap();

        assert_eq!(addr, SocketAddr::from(([198, 51, 100, 9], 8443)));
    }

    #[derive(Default)]
    struct RecordingDnsQueryTransport {
        calls: Mutex<Vec<(NameServer, u16, Option<String>)>>,
    }

    #[async_trait]
    impl DnsQueryTransport for RecordingDnsQueryTransport {
        async fn exchange(
            &self,
            server: &NameServer,
            _transport: DnsQueryTransportKind,
            metadata: DnsQueryMetadata<'_>,
            query: &[u8],
        ) -> io::Result<Vec<u8>> {
            let record_type = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
            self.calls.lock().unwrap().push((
                server.clone(),
                record_type,
                metadata.inbound_tag.map(ToOwned::to_owned),
            ));
            if record_type != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "object policy test expects an A query",
                ));
            }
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
            response.extend_from_slice(&[192, 0, 2, 75]);
            Ok(response)
        }
    }

    #[tokio::test]
    async fn configured_dns_wires_object_policy_into_managed_resolver() {
        let raw = r#"{
            "dns": {
              "tag": "dns-global",
              "queryStrategy": "UseIP",
              "disableFallbackIfMatch": true,
              "servers": [
                {
                  "address": "192.0.2.1",
                  "tag": "dns-policy",
                  "domains": ["domain:internal.test"],
                  "queryStrategy": "UseIPv4"
                },
                "192.0.2.2"
              ]
            },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("object DNS policy should parse");
        let mut config = parsed.config;
        let name_servers = take_name_server_policy_set(&mut config);
        let transport = Arc::new(RecordingDnsQueryTransport::default());
        let resolver = configured_dns_resolver_from_config_with_transport(
            &config,
            Arc::new(StaticResolver),
            None,
            DnsRules {
                name_servers: Some(name_servers),
                fake_split: None,
                fake_overrides: None,
                static_hosts: static_host_index(&config),
                route_probe: None,
            },
            Some(transport.clone()),
            TransportDnsQueryStrategy::UseIp,
        );

        let resolved = resolver
            .resolve("service.internal.test", 443)
            .await
            .unwrap();

        let selected = NameServer::Socket(SocketAddr::from(([192, 0, 2, 1], 53)));
        assert_eq!(resolved, SocketAddr::from(([192, 0, 2, 75], 443)));
        assert_eq!(
            *transport.calls.lock().unwrap(),
            [(selected, 1, Some("dns-policy".to_owned()))]
        );
    }

    #[tokio::test]
    async fn configured_dns_expected_ip_rejection_advances_to_next_server() {
        let raw = r#"{
            "dns": {
              "tag": "dns-global",
              "queryStrategy": "UseIPv4",
              "servers": [
                {
                  "address": "192.0.2.1",
                  "tag": "dns-first",
                  "domains": ["full:filtered.test"],
                  "expectedIPs": ["198.51.100.0/24"]
                },
                "192.0.2.2"
              ]
            },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("expectedIPs policy should parse");
        let mut config = parsed.config;
        let name_servers = take_name_server_policy_set(&mut config);
        let transport = Arc::new(RecordingDnsQueryTransport::default());
        let resolver = configured_dns_resolver_from_config_with_transport(
            &config,
            Arc::new(StaticResolver),
            None,
            DnsRules {
                name_servers: Some(name_servers),
                fake_split: None,
                fake_overrides: None,
                static_hosts: static_host_index(&config),
                route_probe: None,
            },
            Some(transport.clone()),
            TransportDnsQueryStrategy::UseIpv4,
        );

        let resolved = resolver.resolve("filtered.test", 443).await.unwrap();

        assert_eq!(resolved, SocketAddr::from(([192, 0, 2, 75], 443)));
        assert_eq!(
            *transport.calls.lock().unwrap(),
            [
                (
                    NameServer::Socket(SocketAddr::from(([192, 0, 2, 1], 53))),
                    1,
                    Some("dns-first".to_owned()),
                ),
                (
                    NameServer::Socket(SocketAddr::from(([192, 0, 2, 2], 53))),
                    1,
                    Some("dns-global".to_owned()),
                ),
            ]
        );
    }

    #[test]
    fn dns_rules_move_static_hosts_out_of_core_config() {
        let raw = r#"{
            "dns": { "hosts": { "one.example": "192.0.2.1", "domain:two.example": "192.0.2.2" } },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("dns hosts should parse");
        let mut config = parsed.config;
        assert_eq!(config.dns.hosts.len(), 2);

        let rules = DnsRules::from_config(&mut config);

        assert_eq!(rules.static_hosts.len(), 2);
        assert!(config.dns.hosts.is_empty());
        assert_eq!(
            rules.static_hosts.lookup("one.example"),
            Some(&DnsHostTarget::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))))
        );
    }

    #[test]
    fn compiling_dns_policies_moves_large_matchers_out_of_core_config() {
        let raw = r#"{
            "dns": {
              "servers": [{
                "address": "192.0.2.53",
                "domains": ["full:one.example", "domain:two.example"],
                "expectedIPs": ["192.0.2.0/24"],
                "unexpectedIPs": ["10.0.0.0/8"],
                "timeoutMs": 37
              }]
            },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("object DNS policy should parse");
        let mut config = parsed.config;

        let policies = take_name_server_policy_set(&mut config);

        assert_eq!(policies.matcher_count(), 2);
        assert!(policies.pattern_bytes() > 0);
        assert_eq!(policies.timeout(0), Some(Duration::from_millis(37)));
        let DnsServerConfig::Policy(server) = &config.dns.servers[0] else {
            panic!("object DNS server must remain available for raw endpoint planning");
        };
        assert!(server.domains.is_empty());
        assert!(server.expected_ips.is_empty());
        assert!(server.unexpected_ips.is_empty());
        assert_eq!(
            server.endpoint,
            DnsServerEndpoint::Ip(SocketAddr::from(([192, 0, 2, 53], 53)))
        );
    }

    #[test]
    fn compiling_dns_policies_preserves_tcp_dispatch_modes() {
        let raw = r#"{
            "dns": {
              "servers": [
                "192.0.2.53",
                "tcp://resolver.example:5353",
                "tcp+local://[2001:db8::53]",
                "tls://secure-resolver.example",
                "https://doh.example/dns-query",
                "https+local://192.0.2.54:8443/custom?profile=mobile",
                "quic+local://doq.example",
                "h2c://doh.example/dns-query",
                "h2c+local://192.0.2.54:8443/custom?profile=mobile"
              ]
            },
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("mixed DNS transports should parse");
        let mut config = parsed.config;

        let policies = take_name_server_policy_set(&mut config);

        assert_eq!(
            (0..policies.len())
                .map(|index| policies.transport(index).unwrap())
                .collect::<Vec<_>>(),
            [
                NameServerTransport::Classic,
                NameServerTransport::TcpRouted,
                NameServerTransport::TcpLocal,
                NameServerTransport::TlsRouted,
                NameServerTransport::HttpsRouted,
                NameServerTransport::HttpsLocal,
                NameServerTransport::QuicLocal,
                NameServerTransport::H2cRouted,
                NameServerTransport::H2cLocal,
            ]
        );
        assert_eq!(policies.https_path(4), Some("/dns-query"));
        assert_eq!(policies.https_path(5), Some("/custom?profile=mobile"));
        assert_eq!(policies.https_path(6), None);
        assert_eq!(policies.https_path(7), Some("/dns-query"));
        assert_eq!(policies.https_path(8), Some("/custom?profile=mobile"));
    }

    #[test]
    fn missing_dns_tag_is_generated_once_and_compiled_into_clients() {
        let raw = r#"{
            "dns": { "servers": ["192.0.2.53"] },
            "inbounds": [{
              "tag": "tun-in",
              "protocol": "tun"
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }"#;
        let parsed = parse_xray_json(raw).expect("DNS server should parse");
        let mut config = parsed.config;

        let policies = take_name_server_policy_set(&mut config);
        let generated = config.dns.tag.clone();
        let uuid = generated
            .strip_prefix(super::GENERATED_DNS_TAG_PREFIX)
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .expect("generated DNS tag should end in a UUID");

        assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
        assert_ne!(generated, "tun-in");
        assert_eq!(policies.tag(0), Some(generated.as_str()));

        let second = take_name_server_policy_set(&mut config);
        assert_eq!(config.dns.tag, generated);
        assert_eq!(second.tag(0), Some(generated.as_str()));
    }

    #[tokio::test]
    async fn static_only_dns_resolver_uses_hosts_and_rejects_other_names() {
        let raw = r#"{
            "dns": {
              "servers": ["127.0.0.1:9"],
              "hosts": {
                "full:pinned.example": "198.51.100.10"
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver =
            static_only_dns_resolver_for_config(&parsed.config, static_host_index(&parsed.config));

        assert_eq!(
            resolver.resolve("pinned.example", 443).await.unwrap(),
            SocketAddr::from(([198, 51, 100, 10], 443))
        );
        assert!(matches!(
            resolver.resolve("unpinned.example", 443).await,
            Err(TransportError::NoResolvedAddress(domain, 443)) if domain == "unpinned.example"
        ));
    }

    #[tokio::test]
    async fn static_only_dns_resolver_normalizes_host_alias_targets() {
        let raw = r#"{
            "dns": {
              "hosts": {
                "full:resolver.example": "BOOTSTRAP.EXAMPLE.",
                "full:bootstrap.example": "198.51.100.11"
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver =
            static_only_dns_resolver_for_config(&parsed.config, static_host_index(&parsed.config));

        assert_eq!(
            resolver.resolve("resolver.example", 443).await.unwrap(),
            SocketAddr::from(([198, 51, 100, 11], 443))
        );
    }

    #[tokio::test]
    async fn static_only_dns_resolver_preserves_all_host_ip_candidates() {
        let raw = r#"{
            "dns": {
              "queryStrategy": "UseIPv4",
              "hosts": {
                "full:proxy.example": ["2001:db8::10", "198.51.100.12"]
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let resolver =
            static_only_dns_resolver_for_config(&parsed.config, static_host_index(&parsed.config));

        let lookup = resolver
            .resolve_all("proxy.example", 443)
            .await
            .expect("resolve every static host address");

        assert_eq!(
            lookup.socket_addrs(),
            &[
                "[2001:db8::10]:443".parse().expect("static IPv6 address"),
                "198.51.100.12:443".parse().expect("static IPv4 address"),
            ]
        );
    }

    #[tokio::test]
    async fn managed_platform_resolver_survives_runtime_dns_rebuild() {
        let raw = r#"{
            "dns": {
              "hosts": {
                "full:pinned.example": "198.51.100.10"
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let platform = Arc::new(CountingResolver::new(IpAddr::V4(Ipv4Addr::new(
            203, 0, 113, 90,
        ))));
        let core = Core::with_platform_dns_resolver(parsed.config, platform.clone())
            .expect("core should initialize");

        assert_eq!(
            core.dns_bootstrap_resolver
                .as_ref()
                .unwrap()
                .resolve("pinned.example", 443)
                .await
                .unwrap(),
            SocketAddr::from(([198, 51, 100, 10], 443))
        );
        assert_eq!(platform.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            core.dns_resolver
                .resolve("platform-before-start.example", 443)
                .await
                .unwrap(),
            SocketAddr::from(([203, 0, 113, 90], 443))
        );

        let runtime = core.runtime_dns_resolvers(&core.config, &core.outbound_router, false);
        assert_eq!(
            runtime
                .destination
                .resolve("platform-after-start.example", 8443)
                .await
                .unwrap(),
            SocketAddr::from(([203, 0, 113, 90], 8443))
        );
        assert_eq!(
            runtime
                .bootstrap
                .resolve("upstream-bootstrap.example", 853)
                .await
                .unwrap(),
            SocketAddr::from(([203, 0, 113, 90], 853))
        );
        assert_eq!(platform.calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn managed_platform_resolver_keeps_configured_servers_destination_only() {
        let raw = r#"{
            "dns": {
              "servers": ["192.0.2.53"]
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let platform = Arc::new(CountingResolver::new(IpAddr::V4(Ipv4Addr::new(
            203, 0, 113, 91,
        ))));
        let core = Core::with_platform_dns_resolver(parsed.config, platform.clone())
            .expect("core should initialize");

        assert_eq!(core.dns_rules.name_servers.as_ref().unwrap().len(), 1);
        assert_eq!(
            core.dns_bootstrap_resolver
                .as_ref()
                .unwrap()
                .resolve("carrier-bootstrap.example", 53)
                .await
                .unwrap(),
            SocketAddr::from(([203, 0, 113, 91], 53))
        );
        assert_eq!(platform.calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn managed_static_only_dns_ignores_platform_resolver() {
        let raw = r#"{
            "dns": {
              "hosts": {
                "full:pinned.example": "198.51.100.11"
              }
            },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let platform = Arc::new(CountingResolver::new(IpAddr::V4(Ipv4Addr::new(
            203, 0, 113, 92,
        ))));
        let core = Core::with_platform_dns_resolver_and_tun_options(
            parsed.config,
            platform.clone(),
            TunRuntimeOptions {
                dns_bootstrap: DnsBootstrapMode::StaticOnly,
                ..TunRuntimeOptions::default()
            },
        )
        .expect("core should initialize");

        assert_eq!(
            core.dns_resolver
                .resolve("pinned.example", 443)
                .await
                .unwrap(),
            SocketAddr::from(([198, 51, 100, 11], 443))
        );
        assert!(matches!(
            core.dns_bootstrap_resolver
                .as_ref()
                .unwrap()
                .resolve("unpinned.example", 443)
                .await,
            Err(TransportError::NoResolvedAddress(domain, 443))
                if domain == "unpinned.example"
        ));

        let runtime = core.runtime_dns_resolvers(&core.config, &core.outbound_router, false);
        assert!(runtime
            .destination
            .resolve("still-unpinned.example", 443)
            .await
            .is_err());
        assert_eq!(platform.calls.load(Ordering::Relaxed), 0);
    }

    #[derive(Default)]
    struct RejectingProtector {
        calls: AtomicUsize,
    }

    impl SocketProtector for RejectingProtector {
        fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test socket rejected",
            ))
        }
    }

    #[tokio::test]
    async fn transport_dialer_constructor_protects_configured_dns_sockets() {
        let raw = r#"{
            "dns": { "servers": ["127.0.0.1:9"] },
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let parsed = parse_xray_json(raw).expect("config should parse");
        let protector = Arc::new(RejectingProtector::default());
        let dialer = Arc::new(
            TransportDialer::system_with_socket_protector(Some(protector.clone()))
                .expect("system dialer should initialize"),
        );
        let core = Core::with_transport_dialer_and_tun_options(
            parsed.config,
            dialer,
            TunRuntimeOptions::default(),
        )
        .expect("core should initialize");

        let error = core
            .dns_resolver
            .resolve("localhost", 8443)
            .await
            .expect_err("configured DNS exhaustion must not use the system resolver");

        assert!(matches!(
            error,
            TransportError::Dns { source, .. }
                if source.kind() == io::ErrorKind::NotConnected
        ));
        assert_eq!(protector.calls.load(Ordering::Relaxed), 2);
    }

    /// Every socket the core opens takes Xray-core's default options, TCP
    /// keepalive among them, unless the dialer given sets its own.
    #[test]
    fn the_core_dials_with_xray_cores_default_socket_options() {
        let raw = r#"{ "outbounds": [ { "tag": "direct", "protocol": "freedom" } ] }"#;
        let core = Core::with_transport_dialer_and_tun_options(
            parse_xray_json(raw).unwrap().config,
            Arc::new(TransportDialer::system().unwrap()),
            TunRuntimeOptions::default(),
        )
        .unwrap();
        assert_eq!(
            core.transport_dialer
                .socket_options()
                .map(|options| options.as_ref()),
            Some(&xray_transport::SocketOptions::default())
        );
        let own = Arc::new(xray_transport::SocketOptions {
            mark: 3,
            ..Default::default()
        });
        let core = Core::with_transport_dialer_and_tun_options(
            parse_xray_json(raw).unwrap().config,
            Arc::new(
                TransportDialer::system()
                    .unwrap()
                    .with_socket_options(own.clone()),
            ),
            TunRuntimeOptions::default(),
        )
        .unwrap();
        assert_eq!(core.transport_dialer.socket_options(), Some(&own));
    }
}
