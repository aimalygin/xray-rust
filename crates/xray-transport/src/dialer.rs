use std::{fmt, io, net::SocketAddr, sync::Arc};

use tokio::io::AsyncWriteExt;

use crate::happy_eyeballs::{
    connect_tcp_dual_stack_with_peer, connect_tcp_happy_eyeballs_with_peer,
};
use crate::stream::{connect_httpupgrade, connect_websocket, TransportLayer};
use crate::utls_tls::TlsAlpnPolicy;
use crate::{
    canonicalize_socket_addr, connect_tcp_stream, connect_tcp_target, BoxedTransportStream,
    ConnectorConfig, HappyEyeballsConfig, RealityRuntimeEngine, RealityTlsEngine, RecordResolver,
    ResolvedTcpConnector, RouteProbe, RustlsRealityTlsSessionProvider, SocketOptions,
    SocketOptionsProtector, SocketOptionsReport, SocketProtector, SystemRecordResolver,
    SystemRouteProbe, TlsClientConfig, TlsConnector, TransportError,
};
use xray_routing::{Target, TargetAddr};

/// The PROXY protocol header go-proxyproto writes for a TCP connection from
/// `source` to `destination`, using v1 or v2.
fn tcp_proxy_protocol_header(version: u8, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    fn ipv4(ip: std::net::IpAddr) -> Option<std::net::Ipv4Addr> {
        match ip {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped(),
        }
    }
    fn ipv6(ip: std::net::IpAddr) -> std::net::Ipv6Addr {
        match ip {
            std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            std::net::IpAddr::V6(ip) => ip,
        }
    }
    match version {
        1 => match (ipv4(source.ip()), ipv4(destination.ip())) {
            (Some(src), Some(dst)) => format!(
                "PROXY TCP4 {src} {dst} {} {}\r\n",
                source.port(),
                destination.port()
            )
            .into_bytes(),
            _ => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                ipv6(source.ip()),
                ipv6(destination.ip()),
                source.port(),
                destination.port()
            )
            .into_bytes(),
        },
        2 => {
            let mut header = Vec::with_capacity(52);
            header.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            header.push(0x21);
            match (ipv4(source.ip()), ipv4(destination.ip())) {
                (Some(src), Some(dst)) => {
                    header.push(0x11);
                    header.extend_from_slice(&12_u16.to_be_bytes());
                    header.extend_from_slice(&src.octets());
                    header.extend_from_slice(&dst.octets());
                }
                _ => {
                    header.push(0x21);
                    header.extend_from_slice(&36_u16.to_be_bytes());
                    header.extend_from_slice(&ipv6(source.ip()).octets());
                    header.extend_from_slice(&ipv6(destination.ip()).octets());
                }
            }
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&destination.port().to_be_bytes());
            header
        }
        _ => Vec::new(),
    }
}

#[derive(Clone)]
pub struct TransportDialer {
    tls: TlsConnector,
    reality: Option<Arc<dyn RealityTlsEngine>>,
    /// The protector every socket this dialer opens goes through: the
    /// platform's, wrapped with `socket_options` when there are some.
    socket_protector: Option<Arc<dyn SocketProtector>>,
    /// The platform's own protector, which socket options wrap.
    platform_protector: Option<Arc<dyn SocketProtector>>,
    socket_options: Option<Arc<SocketOptions>>,
    socket_options_report: Option<SocketOptionsReport>,
    resolved_tcp_connector: Option<Arc<dyn ResolvedTcpConnector>>,
    tcp_fragment: Option<Arc<crate::TcpFragmentConfig>>,
    /// `finalmask.tcp` proxy-protocol version (1 or 2), written on the raw
    /// TCP carrier before the other masks.
    tcp_proxy_protocol: Option<u8>,
    /// What most dialers leave unset, behind one pointer: every open future
    /// holds dialers.
    replaced: Option<Arc<Replaced>>,
    network_changes: crate::NetworkChanges,
}

/// What [`TransportDialer::with_route_probe`],
/// [`TransportDialer::with_record_resolver`],
/// [`TransportDialer::with_tcp_header_custom`],
/// [`TransportDialer::with_tcp_sudoku`] and [`TransportDialer::with_tcp_xmc`]
/// set.
#[derive(Clone, Default)]
struct Replaced {
    route_probe: Option<Arc<dyn RouteProbe>>,
    record_resolver: Option<Arc<dyn RecordResolver>>,
    unconfigured_records: Option<Arc<crate::RecordResolverSlot>>,
    resolver_configuration: Option<(std::path::PathBuf, bool)>,
    tcp_header_custom: Option<Arc<crate::header_custom::HeaderCustomTcpConfig>>,
    tcp_sudoku: Option<Arc<crate::sudoku::SudokuConfig>>,
    tcp_xmc: Option<Arc<crate::xmc::XmcConfig>>,
    realm_resolver: Option<Arc<dyn crate::DnsResolver>>,
    datagram_hop: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

#[derive(Clone)]
pub(crate) struct H3DialMaterial {
    pub(crate) server_name: String,
    pub(crate) tls_config: Arc<rustls::ClientConfig>,
    pub(crate) socket_protector: Option<Arc<dyn SocketProtector>>,
    pub(crate) network_changes: crate::NetworkChanges,
}

impl fmt::Debug for TransportDialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportDialer")
            .field("tls", &self.tls)
            .field("reality_engine", &self.reality.is_some())
            .field("socket_protector", &self.socket_protector.is_some())
            .field("socket_options", &self.socket_options)
            .field(
                "resolved_tcp_connector",
                &self.resolved_tcp_connector.is_some(),
            )
            .field(
                "route_probe",
                &self
                    .replaced
                    .as_ref()
                    .and_then(|replaced| replaced.route_probe.as_ref()),
            )
            .field(
                "record_resolver",
                &self
                    .replaced
                    .as_ref()
                    .is_some_and(|replaced| replaced.record_resolver.is_some()),
            )
            .finish()
    }
}

impl TransportDialer {
    pub fn system() -> Result<Self, TransportError> {
        Self::system_with_socket_protector(None)
    }

    pub fn system_with_socket_protector(
        socket_protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, TransportError> {
        let tls = match socket_protector.clone() {
            Some(protector) => TlsConnector::system()?.with_socket_protector(protector),
            None => TlsConnector::system()?,
        };
        let mut reality =
            RealityRuntimeEngine::new(Arc::new(RustlsRealityTlsSessionProvider::new()));
        if let Some(protector) = socket_protector.clone() {
            reality = reality.with_socket_protector(protector);
        }

        Ok(Self {
            tls,
            reality: Some(Arc::new(reality)),
            socket_protector: socket_protector.clone(),
            platform_protector: socket_protector,
            socket_options: None,
            socket_options_report: None,
            resolved_tcp_connector: None,
            tcp_fragment: None,
            tcp_proxy_protocol: None,
            replaced: None,
            network_changes: crate::NetworkChanges::default(),
        })
    }

    pub fn with_tls_connector(tls: TlsConnector) -> Self {
        let socket_protector = tls.socket_protector_arc();
        Self {
            tls,
            reality: None,
            socket_protector: socket_protector.clone(),
            platform_protector: socket_protector,
            socket_options: None,
            socket_options_report: None,
            resolved_tcp_connector: None,
            tcp_fragment: None,
            tcp_proxy_protocol: None,
            replaced: None,
            network_changes: crate::NetworkChanges::default(),
        }
    }

    /// Answers the SRV and TXT lookups of `addressPortStrategy` in place of
    /// Go's resolver.
    pub fn with_record_resolver(mut self, resolver: Arc<dyn RecordResolver>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).record_resolver =
            Some(resolver);
        self
    }

    /// Where Go's resolver has no configuration on a phone, asks the resolver
    /// `slot` holds for `addressPortStrategy` lookups instead of skipping
    /// them.
    pub fn with_unconfigured_record_resolver(
        mut self,
        slot: Arc<crate::RecordResolverSlot>,
    ) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).unconfigured_records =
            Some(slot);
        self
    }

    /// The resolver for `addressPortStrategy` lookups: the one set with
    /// [`Self::with_record_resolver`], else Go's behind this dialer's
    /// protector, the outbound's `sockopt` included: a `mark` or an
    /// `interface` that keeps the outbound out of a tunnel keeps its lookup
    /// out of it too.
    pub fn record_resolver(&self) -> Arc<dyn RecordResolver> {
        match self
            .replaced
            .as_ref()
            .and_then(|replaced| replaced.record_resolver.as_ref())
        {
            Some(resolver) => Arc::clone(resolver),
            None => {
                let replaced = self.replaced.as_ref();
                let protector = self.socket_protector.clone();
                let system = match replaced.and_then(|r| r.resolver_configuration.as_ref()) {
                    Some((config, phone)) => SystemRecordResolver::with_config(config, protector)
                        .skipping_without_config(*phone),
                    None => SystemRecordResolver::new(protector),
                };
                Arc::new(system.with_unconfigured_resolver(
                    replaced.and_then(|replaced| replaced.unconfigured_records.clone()),
                ))
            }
        }
    }

    /// Reads the resolver configuration for `addressPortStrategy` lookups
    /// from `config` instead of `/etc/resolv.conf` and, with `phone`, takes a
    /// missing file as Android, iOS and tvOS do, whatever the target. It lets
    /// a test on a desktop run the lookup as a phone runs it.
    #[doc(hidden)]
    pub fn with_resolver_configuration(
        mut self,
        config: impl Into<std::path::PathBuf>,
        phone: bool,
    ) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).resolver_configuration =
            Some((config.into(), phone));
        self
    }

    /// Resolves the STUN servers' and rendezvous's names of a `realm`
    /// mask, as the outbound's server name is resolved.
    pub fn with_realm_resolver(mut self, resolver: Arc<dyn crate::DnsResolver>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).realm_resolver =
            Some(resolver);
        self
    }

    /// What a `realm` mask's introduction takes from this dialer: the
    /// resolver set with [`Self::with_realm_resolver`], else the platform's,
    /// and this dialer's socket protection, the outbound's `sockopt`
    /// included, which its connection to the rendezvous goes through as the
    /// punched socket does.
    pub fn realm_env(&self) -> crate::realm::RealmEnv {
        crate::realm::RealmEnv {
            resolver: self
                .replaced
                .as_ref()
                .and_then(|replaced| replaced.realm_resolver.clone())
                .unwrap_or_else(|| Arc::new(crate::SystemDnsResolver)),
            tls: self.tls.clone(),
            protector: self.socket_protector.clone(),
        }
    }

    /// The signal this dialer's QUIC connections follow to a fresh socket
    /// when the OS network changes. Every dialer made from this one shares
    /// it, so one [`crate::NetworkChanges::notify`] reaches them all.
    pub fn network_changes(&self) -> &crate::NetworkChanges {
        &self.network_changes
    }

    pub fn with_reality_engine(mut self, reality: Arc<dyn RealityTlsEngine>) -> Self {
        self.reality = Some(reality);
        self
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.platform_protector = Some(protector);
        self.rewrap_socket_protector()
    }

    /// Applies `options` to every socket this dialer opens, after the
    /// platform's protection and in place of any options set before.
    pub fn with_socket_options(mut self, options: Arc<SocketOptions>) -> Self {
        self.socket_options = Some(options);
        self.rewrap_socket_protector()
    }

    /// Receives each socket option that failed without failing its dial.
    pub fn with_socket_options_report(mut self, report: SocketOptionsReport) -> Self {
        self.socket_options_report = Some(report);
        self.rewrap_socket_protector()
    }

    /// The options set with [`Self::with_socket_options`].
    pub fn socket_options(&self) -> Option<&Arc<SocketOptions>> {
        self.socket_options.as_ref()
    }

    fn rewrap_socket_protector(mut self) -> Self {
        let protector = match &self.socket_options {
            Some(options) => Some(Arc::new(SocketOptionsProtector::new(
                self.platform_protector.clone(),
                Arc::clone(options),
                self.socket_options_report.clone(),
            )) as Arc<dyn SocketProtector>),
            None => self.platform_protector.clone(),
        };
        if let Some(protector) = &protector {
            self.tls = self.tls.with_socket_protector(Arc::clone(protector));
        }
        self.socket_protector = protector;
        self
    }

    pub fn with_resolved_tcp_connector(mut self, connector: Arc<dyn ResolvedTcpConnector>) -> Self {
        self.resolved_tcp_connector = Some(connector);
        self
    }

    pub fn with_tcp_fragment(mut self, config: Arc<crate::TcpFragmentConfig>) -> Self {
        self.tcp_fragment = Some(config);
        self
    }

    /// Writes a PROXY protocol v1 or v2 header on every TCP carrier before
    /// any other mask.
    pub fn with_tcp_proxy_protocol(mut self, version: u8) -> Self {
        self.tcp_proxy_protocol = Some(version);
        self
    }

    /// Runs this `header-custom` handshake on every TCP carrier as soon as it
    /// connects, before the fragment mask, TLS or REALITY.
    pub fn with_tcp_header_custom(
        mut self,
        config: Arc<crate::header_custom::HeaderCustomTcpConfig>,
    ) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_header_custom =
            Some(config);
        self
    }

    fn tcp_header_custom(&self) -> Option<&crate::header_custom::HeaderCustomTcpConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_header_custom.as_deref())
    }

    /// Wraps every TCP carrier in the `sudoku` mask as soon as it connects,
    /// outside the `header-custom` handshake, the fragment mask, TLS and
    /// REALITY.
    pub fn with_tcp_sudoku(mut self, config: Arc<crate::sudoku::SudokuConfig>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_sudoku = Some(config);
        self
    }

    fn tcp_sudoku(&self) -> Option<&crate::sudoku::SudokuConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_sudoku.as_deref())
    }

    /// Logs every TCP carrier in through the `xmc` mask as soon as it
    /// connects, outside the `header-custom` handshake, the fragment mask,
    /// TLS and REALITY.
    pub fn with_tcp_xmc(mut self, config: Arc<crate::xmc::XmcConfig>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_xmc = Some(config);
        self
    }

    fn tcp_xmc(&self) -> Option<&crate::xmc::XmcConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_xmc.as_deref())
    }

    /// Whether a mask that transforms every byte, `sudoku` or `xmc`, sits
    /// outermost on the wire.
    fn has_wire_mask(&self) -> bool {
        self.tcp_sudoku().is_some() || self.tcp_xmc().is_some()
    }

    /// A connected carrier, whose remote end is `remote`, in the mask the
    /// TCP mask list puts outside the `header-custom` handshake: `sudoku` or
    /// `xmc`, when one is set.
    async fn wire_carrier(
        &self,
        stream: BoxedTransportStream,
        remote: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        if let Some(config) = self.tcp_sudoku() {
            return Ok(Box::new(
                crate::sudoku::SudokuStream::new(stream, config).map_err(TransportError::Tcp)?,
            ));
        }
        if let Some(config) = self.tcp_xmc() {
            return Ok(Box::new(
                crate::xmc::connect(stream, config, remote)
                    .await
                    .map_err(TransportError::Tcp)?,
            ));
        }
        Ok(stream)
    }

    /// This dialer with its own sockets instead of the outbound that
    /// [`Self::with_resolved_tcp_connector`] carried TCP through.
    pub fn without_resolved_tcp_connector(mut self) -> Self {
        self.resolved_tcp_connector = None;
        self
    }

    pub fn socket_protector(&self) -> Option<&dyn SocketProtector> {
        self.socket_protector.as_deref()
    }

    /// Replaces the system's route probe, as a test or a platform that knows
    /// its routes better may.
    pub fn with_route_probe(mut self, probe: Arc<dyn RouteProbe>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).route_probe = Some(probe);
        self
    }

    /// The probe that reports which address families the system has a route
    /// for: the one set with [`Self::with_route_probe`], or a new
    /// [`SystemRouteProbe`] whose sockets this dialer protects. Keep the
    /// returned probe; its result is cached.
    pub fn route_probe(&self) -> Arc<dyn RouteProbe> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.route_probe.clone())
            .unwrap_or_else(|| {
                Arc::new(SystemRouteProbe::new(self.socket_protector.clone()))
                    as Arc<dyn RouteProbe>
            })
    }

    /// Whether TCP carriers go through another outbound (`dialerProxy`)
    /// instead of a direct socket.
    pub fn carries_tcp_through_outbound(&self) -> bool {
        self.resolved_tcp_connector.is_some()
    }

    /// Attaches what carries datagrams that would otherwise leave on a
    /// socket of their own, beside the outbound that carries TCP. The core
    /// owns its type; this dialer only hands it back.
    pub fn with_datagram_hop(mut self, hop: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).datagram_hop = Some(hop);
        self
    }

    /// What [`Self::with_datagram_hop`] attached.
    pub fn datagram_hop(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        self.replaced.as_ref()?.datagram_hop.as_deref()
    }

    /// The addresses a dial through the outbound that carries TCP takes for
    /// the server named `domain`, as that outbound looks it up; `None` when
    /// there is no such outbound or it leaves the lookup to the caller.
    pub async fn lookup_chained_server(
        &self,
        domain: &str,
        port: u16,
        resolver: &dyn crate::DnsResolver,
    ) -> Option<Result<Vec<SocketAddr>, TransportError>> {
        self.resolved_tcp_connector
            .as_ref()?
            .lookup_server(domain, port, resolver)
            .await
    }

    /// The same trust policy and socket protector used by this dialer.
    pub fn tls_connector(&self) -> &TlsConnector {
        &self.tls
    }

    pub fn socket_protector_arc(&self) -> Option<Arc<dyn SocketProtector>> {
        self.socket_protector.clone()
    }

    /// The TLS material of an HTTP/3 dial, with Xray's ChromeParrot
    /// ClientHello when `chrome_parrot` is set.
    pub(crate) fn h3_dial_material(
        &self,
        config: &ConnectorConfig,
        chrome_parrot: bool,
    ) -> Result<H3DialMaterial, TransportError> {
        if self.tcp_fragment.is_some() {
            return Err(TransportError::UnsupportedConnectorConfig(
                "TCP fragmentation over QUIC",
            ));
        }
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport("XHTTP HTTP/3"));
        }
        match config {
            ConnectorConfig::Tls(tls) => Ok(H3DialMaterial {
                server_name: tls.server_name.clone(),
                tls_config: self.tls.h3_client_config_for(tls, b"h3", chrome_parrot)?,
                socket_protector: self.socket_protector.clone(),
                network_changes: self.network_changes.clone(),
            }),
            ConnectorConfig::Tcp => Err(TransportError::UnsupportedHttp3Security("TCP")),
            ConnectorConfig::Reality(_) => Err(TransportError::UnsupportedHttp3Security("REALITY")),
        }
    }

    pub async fn connect(
        &self,
        config: &ConnectorConfig,
        target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        if self.tcp_fragment.is_some() {
            let address = match &target.addr {
                TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
                TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
            };
            return self
                .connect_resolved(config, target, &[address], None)
                .await;
        }
        match config {
            ConnectorConfig::Tcp => Ok(Box::new(
                connect_tcp_target(target, self.socket_protector.as_deref()).await?,
            )),
            ConnectorConfig::Tls(tls_config) => self.tls.connect(target, tls_config).await,
            ConnectorConfig::Reality(reality_config) => match &self.reality {
                Some(reality) => reality.connect(reality_config, target).await,
                None => Err(TransportError::UnsupportedConnectorConfig("reality")),
            },
        }
    }

    /// Dials through the security layer, then applies the stream transport.
    ///
    /// The candidate race and the REALITY preconnect stay entirely inside
    /// [`connect_resolved`](Self::connect_resolved), which is why every arm
    /// below reaches it rather than opening a socket of its own — a socket
    /// opened anywhere else misses Android's `VpnService.protect(fd)`.
    ///
    /// gRPC and XHTTP are the arms that do not dial *first*. Their flows may
    /// share an HTTP connection, so whether this call needs a socket at all is
    /// a question only their pools can answer. Both receive this dialer and
    /// ask through `connect_resolved_with_alpn_policy` when they need one.
    pub async fn connect_stream(
        &self,
        config: &ConnectorConfig,
        transport: &TransportLayer,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        match transport {
            TransportLayer::Raw => {
                self.connect_resolved_with_alpn_policy(
                    config,
                    original_target,
                    candidates,
                    happy_eyeballs,
                    TlsAlpnPolicy::Raw,
                )
                .await
            }
            TransportLayer::RawHttpHeader(header) => {
                let stream = self
                    .connect_resolved_with_alpn_policy(
                        config,
                        original_target,
                        candidates,
                        happy_eyeballs,
                        TlsAlpnPolicy::Raw,
                    )
                    .await?;
                Ok(Box::new(crate::stream::RawHttpHeaderStream::client(
                    stream, header,
                )))
            }
            TransportLayer::WebSocket(websocket) => {
                connect_websocket(
                    self.connect_resolved_with_alpn_policy(
                        config,
                        original_target,
                        candidates,
                        happy_eyeballs,
                        TlsAlpnPolicy::Http1Upgrade,
                    )
                    .await?,
                    websocket,
                )
                .await
            }
            TransportLayer::HttpUpgrade(upgrade) => {
                connect_httpupgrade(
                    self.connect_resolved_with_alpn_policy(
                        config,
                        original_target,
                        candidates,
                        happy_eyeballs,
                        TlsAlpnPolicy::Http1Upgrade,
                    )
                    .await?,
                    upgrade,
                )
                .await
            }
            TransportLayer::Grpc(grpc) => {
                grpc.open_stream(self, config, original_target, candidates, happy_eyeballs)
                    .await
            }
            TransportLayer::Xhttp(xhttp) => xhttp
                .open_stream(self, config, original_target, candidates, happy_eyeballs)
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string())),
            TransportLayer::Kcp(kcp) => {
                self.connect_kcp(config, kcp, original_target, candidates)
                    .await
            }
            TransportLayer::Xdrive(xdrive) => xdrive.open_stream(self).await,
        }
    }

    /// An mKCP stream to the first candidate, with TLS on it as Xray-core's
    /// `DialKCP` puts it: the TLS of the raw transport. REALITY never rides
    /// on mKCP, and a chain cannot carry its UDP.
    async fn connect_kcp(
        &self,
        config: &ConnectorConfig,
        kcp: &crate::kcp::KcpConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
    ) -> Result<BoxedTransportStream, TransportError> {
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport("mKCP"));
        }
        let prepared = match config {
            ConnectorConfig::Tcp => None,
            ConnectorConfig::Tls(tls) => Some(self.tls.prepare_stream(tls, TlsAlpnPolicy::Raw)?),
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig(
                    "reality over mKCP",
                ))
            }
        };
        if candidates.is_empty() {
            return Err(no_resolved_candidates_error(original_target));
        }
        let realm = kcp.realm.as_ref().map(|_| self.realm_env());
        let stream: BoxedTransportStream = Box::new(
            crate::kcp::connect(
                candidates,
                self.socket_protector.clone(),
                kcp,
                realm.as_ref(),
                Some(&self.network_changes),
            )
            .await?,
        );
        match prepared {
            None => Ok(stream),
            Some(prepared) => {
                self.tls
                    .connect_prepared_penetrating_stream(stream, prepared)
                    .await
            }
        }
    }

    /// Connects a transport to an already resolved list of TCP candidates.
    ///
    /// Happy Eyeballs is enabled only when the policy has a non-zero delay and
    /// at least two candidates, matching Xray's feature-off sentinels. Without
    /// it, the first candidate preserves the legacy deterministic behavior.
    pub async fn connect_resolved(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.connect_resolved_with_alpn_policy(
            config,
            original_target,
            candidates,
            happy_eyeballs,
            TlsAlpnPolicy::Raw,
        )
        .await
    }

    /// Opens a direct raw TCP/TLS carrier and returns the actual TCP peer.
    ///
    /// Protocols such as SOCKS UDP need the winner of the candidate race when
    /// the server advertises an unspecified relay IP. A chained stream cannot
    /// supply that direct-peer guarantee and is rejected before dialing.
    pub async fn connect_raw_stream_with_peer(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<(BoxedTransportStream, SocketAddr), TransportError> {
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport(
                "UDP association",
            ));
        }
        // Validate TLS before opening the protected socket, as connect_stream does.
        let prepared = match config {
            ConnectorConfig::Tcp => None,
            ConnectorConfig::Tls(tls) => Some(self.tls.prepare_stream(tls, TlsAlpnPolicy::Raw)?),
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig(
                    "UDP association REALITY",
                ));
            }
        };
        let (tcp, peer) = self
            .connect_direct_tcp(original_target, candidates, happy_eyeballs)
            .await?;
        let stream = self.masked_direct_carrier(tcp, peer).await?;
        let stream = self.mask_tcp_carrier(stream);
        let stream = match prepared {
            Some(prepared) => {
                self.tls
                    .connect_prepared_penetrating_stream(stream, prepared)
                    .await?
            }
            None => stream,
        };
        Ok((stream, peer))
    }

    /// Opens a raw TCP carrier as [`Self::connect_resolved`] does with
    /// [`ConnectorConfig::Tcp`], first writing `preamble(peer)` on the bare
    /// carrier, beneath any fragment mask.
    ///
    /// `peer` is the direct TCP peer, or `None` when a resolved connector
    /// carries the stream through another outbound.
    pub async fn connect_tcp_with_preamble(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        preamble: impl FnOnce(Option<SocketAddr>) -> Vec<u8> + Send,
    ) -> Result<BoxedTransportStream, TransportError> {
        let (mut stream, peer): (BoxedTransportStream, _) = match &self.resolved_tcp_connector {
            Some(connector) => (
                connector
                    .connect_resolved(original_target, candidates, happy_eyeballs)
                    .await?,
                None,
            ),
            None => {
                let (tcp, peer) = self
                    .connect_direct_tcp(original_target, candidates, happy_eyeballs)
                    .await?;
                (Box::new(tcp), Some(peer))
            }
        };
        let preamble = preamble(peer);
        stream
            .write_all(&preamble)
            .await
            .map_err(TransportError::Tcp)?;
        stream.flush().await.map_err(TransportError::Tcp)?;
        Ok(self.mask_tcp_carrier(stream))
    }

    pub(crate) async fn connect_resolved_with_alpn_policy(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<BoxedTransportStream, TransportError> {
        match config {
            ConnectorConfig::Tcp => {
                self.connect_tcp_carrier(original_target, candidates, happy_eyeballs)
                    .await
            }
            ConnectorConfig::Tls(tls_config) => {
                // Validate the complete TLS shape before the proxy or the
                // platform socket performs any I/O.
                let prepared = self.tls.prepare_stream(tls_config, alpn_policy)?;
                let stream = self
                    .connect_tcp_carrier(original_target, candidates, happy_eyeballs)
                    .await?;
                match alpn_policy {
                    // The raw transport hands this TLS session to VLESS
                    // itself, so it is the session Vision unwraps into direct
                    // mode, as REALITY's is.
                    TlsAlpnPolicy::Raw => {
                        self.tls
                            .connect_prepared_penetrating_stream(stream, prepared)
                            .await
                    }
                    // HTTP framing sits between this session and VLESS, so
                    // Vision never reaches it: there Vision requires VLESS
                    // encryption, and Direct strips only that layer.
                    TlsAlpnPolicy::HttpClient
                    | TlsAlpnPolicy::Http1Upgrade
                    | TlsAlpnPolicy::Http2 => {
                        self.tls.connect_prepared_stream(stream, prepared).await
                    }
                }
            }
            ConnectorConfig::Reality(reality_config) => {
                let Some(reality) = &self.reality else {
                    return Err(TransportError::UnsupportedConnectorConfig("reality"));
                };
                if self.resolved_tcp_connector.is_some() {
                    // Xray-core runs `reality.UClient` over whatever its
                    // `dialerProxy` returns. Validate before the chain does
                    // any I/O; an engine that dials its own socket would
                    // leave the chain, so it fails instead.
                    let prepared = reality
                        .prepare_preconnected(reality_config, original_target)?
                        .ok_or(TransportError::UnsupportedChainedTransport("REALITY"))?;
                    // The chained carrier with its masks and fragment, each
                    // applied once, as under chained TLS.
                    let stream = self
                        .connect_tcp_carrier(original_target, candidates, happy_eyeballs)
                        .await?;
                    return prepared.complete_over_stream(stream).await;
                }

                let first = candidates
                    .first()
                    .copied()
                    .ok_or_else(|| no_resolved_candidates_error(original_target))?;
                let race_config = happy_eyeballs
                    .filter(|config| !config.try_delay.is_zero() && candidates.len() >= 2);

                if let Some(fragment) = &self.tcp_fragment {
                    let prepared = reality
                        .prepare_preconnected(reality_config, original_target)?
                        .ok_or(TransportError::UnsupportedConnectorConfig(
                            "REALITY tlshello fragmentation",
                        ))?;
                    let (stream, peer) = self
                        .connect_candidates(candidates, first, race_config)
                        .await?;
                    if self.has_wire_mask() {
                        let stream = self.masked_direct_carrier(stream, peer).await?;
                        let stream = crate::fragment::FragmentStream::new(stream, fragment.clone());
                        return prepared.complete_over_stream(Box::new(stream)).await;
                    }
                    let mut stream = stream;
                    self.direct_header_custom_handshake(&mut stream, peer)
                        .await?;
                    return prepared.complete_fragmented(stream, fragment.clone()).await;
                }

                // The socket is this dialer's, so it carries this dialer's
                // protection and socket options.
                let Some(prepared) =
                    reality.prepare_preconnected(reality_config, original_target)?
                else {
                    // A legacy engine dials its own socket, which this
                    // dialer cannot run the handshake on or mask.
                    if self.tcp_header_custom().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig(
                            "REALITY header-custom",
                        ));
                    }
                    if self.tcp_sudoku().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig("REALITY sudoku"));
                    }
                    if self.tcp_xmc().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig("REALITY xmc"));
                    }
                    // Legacy engines remain usable. They may override
                    // `connect_socket_addr` to preserve scoped IPv6 metadata.
                    return reality
                        .connect_socket_addr(reality_config, original_target, first)
                        .await;
                };
                let (stream, peer) = self
                    .connect_candidates(candidates, first, race_config)
                    .await?;
                if self.has_wire_mask() {
                    let stream = self.masked_direct_carrier(stream, peer).await?;
                    return prepared.complete_over_stream(stream).await;
                }
                let mut stream = stream;
                self.direct_header_custom_handshake(&mut stream, peer)
                    .await?;

                prepared.complete(stream).await
            }
        }
    }

    /// A connection to an HTTP service, such as an XDRIVE storage: TCP to
    /// `candidates`, through this dialer's masks, chain and protection, then
    /// with `tls` a session offering the HTTP client's ALPN, as Xray-core's
    /// service client dials one. Returns the protocol the server picked.
    pub(crate) async fn connect_http_service(
        &self,
        tls: Option<&TlsClientConfig>,
        original_target: &Target,
        candidates: &[SocketAddr],
    ) -> Result<(BoxedTransportStream, Option<Vec<u8>>), TransportError> {
        let Some(tls) = tls else {
            let stream = self
                .connect_tcp_carrier(original_target, candidates, None)
                .await?;
            return Ok((stream, None));
        };
        let prepared = self.tls.prepare_stream(tls, TlsAlpnPolicy::HttpClient)?;
        let stream = self
            .connect_tcp_carrier(original_target, candidates, None)
            .await?;
        self.tls
            .connect_prepared_stream_with_alpn(stream, prepared)
            .await
    }

    /// Whether this dialer reaches its servers through another outbound,
    /// which resolves their names at its far end.
    pub(crate) fn is_chained(&self) -> bool {
        self.resolved_tcp_connector.is_some()
    }

    /// The resolver names a dial needs beyond the outbound's server go
    /// through: the core's, as a `realm` rendezvous uses, else the
    /// platform's.
    pub(crate) fn service_resolver(&self) -> Arc<dyn crate::DnsResolver> {
        self.realm_env().resolver
    }

    async fn connect_tcp_carrier(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let stream = self
            .connect_tcp_carrier_unmasked(original_target, candidates, happy_eyeballs)
            .await?;
        Ok(self.mask_tcp_carrier(stream))
    }

    fn mask_tcp_carrier(&self, stream: BoxedTransportStream) -> BoxedTransportStream {
        match &self.tcp_fragment {
            Some(config) => Box::new(crate::fragment::FragmentStream::new(stream, config.clone())),
            None => stream,
        }
    }

    async fn connect_tcp_carrier_unmasked(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        if let Some(connector) = &self.resolved_tcp_connector {
            let mut stream = connector
                .connect_resolved(original_target, candidates, happy_eyeballs)
                .await?;
            // Xray's chained connection says 0.0.0.0:0 for both of its ends.
            let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
            self.write_tcp_proxy_protocol(&mut stream, unspecified, unspecified)
                .await?;
            let mut stream = self.wire_carrier(stream, unspecified).await?;
            self.header_custom_handshake(&mut stream, unspecified, unspecified)
                .await?;
            return Ok(stream);
        }

        let (stream, peer) = self
            .connect_direct_tcp(original_target, candidates, happy_eyeballs)
            .await?;
        self.masked_direct_carrier(stream, peer).await
    }

    async fn write_tcp_proxy_protocol<S>(
        &self,
        stream: &mut S,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<(), TransportError>
    where
        S: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        let Some(version) = self.tcp_proxy_protocol else {
            return Ok(());
        };
        let header = tcp_proxy_protocol_header(version, source, destination);
        stream
            .write_all(&header)
            .await
            .map_err(TransportError::Tcp)?;
        stream.flush().await.map_err(TransportError::Tcp)
    }

    /// A direct carrier in `sudoku` or `xmc`, then past the `header-custom`
    /// handshake, which reads the socket's own addresses.
    async fn masked_direct_carrier(
        &self,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        let local = stream.local_addr().map_err(TransportError::Tcp)?;
        self.write_tcp_proxy_protocol(&mut stream, local, peer)
            .await?;
        if !self.has_wire_mask() {
            self.direct_header_custom_handshake(&mut stream, peer)
                .await?;
            return Ok(Box::new(stream));
        }
        let mut stream = self.wire_carrier(Box::new(stream), peer).await?;
        self.header_custom_handshake(&mut stream, local, peer)
            .await?;
        Ok(stream)
    }

    /// The `header-custom` handshake over a direct socket connected to `peer`.
    async fn direct_header_custom_handshake(
        &self,
        stream: &mut tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> Result<(), TransportError> {
        if self.tcp_header_custom().is_none() {
            return Ok(());
        }
        let local = stream.local_addr().map_err(TransportError::Tcp)?;
        self.header_custom_handshake(stream, local, peer).await
    }

    async fn header_custom_handshake<S>(
        &self,
        stream: &mut S,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<(), TransportError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        let Some(config) = self.tcp_header_custom() else {
            return Ok(());
        };
        crate::header_custom::client_handshake(stream, config, Some(local), Some(remote))
            .await
            .map_err(TransportError::Tcp)
    }

    /// Connects a direct TCP socket and returns it with the address it
    /// connected to.
    async fn connect_direct_tcp(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<(tokio::net::TcpStream, SocketAddr), TransportError> {
        let first = candidates
            .first()
            .copied()
            .ok_or_else(|| no_resolved_candidates_error(original_target))?;
        let race_config =
            happy_eyeballs.filter(|config| !config.try_delay.is_zero() && candidates.len() >= 2);
        self.connect_candidates(candidates, first, race_config)
            .await
    }

    /// Races configured `happyEyeballs`; otherwise dials like Go's
    /// `net.Dialer`, which Xray-core uses, so a dual-stack host whose first
    /// address is unreachable still connects through another.
    ///
    /// Returns the address the socket connected to, which Go's
    /// `Conn.RemoteAddr` reports even when Linux TCP Fast Open has deferred
    /// the handshake and the kernel has no peer to report yet.
    async fn connect_candidates(
        &self,
        candidates: &[SocketAddr],
        first: SocketAddr,
        race_config: Option<&HappyEyeballsConfig>,
    ) -> Result<(tokio::net::TcpStream, SocketAddr), TransportError> {
        let protector = self.socket_protector.as_deref();
        match race_config {
            Some(race) => connect_tcp_happy_eyeballs_with_peer(candidates, protector, race).await,
            None if candidates.len() >= 2 => {
                connect_tcp_dual_stack_with_peer(candidates, protector).await
            }
            None => {
                let peer = canonicalize_socket_addr(first);
                Ok((connect_tcp_stream(peer, protector).await?, peer))
            }
        }
    }
}

fn no_resolved_candidates_error(target: &Target) -> TransportError {
    match &target.addr {
        TargetAddr::Domain(domain) => {
            TransportError::NoResolvedAddress(domain.clone(), target.port)
        }
        TargetAddr::Ip(ip) => TransportError::Tcp(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no resolved TCP candidates for {ip}:{}", target.port),
        )),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The socket of a `realm` mask's rendezvous takes the outbound's
    /// `sockopt`, as the socket it dials over does: here an interface that
    /// cannot be bound fails it. The record lookups take the same protector.
    #[test]
    fn a_realm_rendezvous_takes_the_outbounds_socket_options() {
        let plain = TransportDialer::system().unwrap();
        assert!(plain.realm_env().protector.is_none());

        let options = SocketOptions {
            interface: "xray-missing0".to_owned(),
            ..SocketOptions::default()
        };
        let dialer = plain.with_socket_options(Arc::new(options));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let protector = dialer.realm_env().protector;
        let error = crate::protect_std_udp_socket(&socket, protector.as_deref()).unwrap_err();
        assert!(
            error.to_string().contains("failed to bind to interface"),
            "{error}"
        );
    }

    struct NoHop;
    #[async_trait::async_trait]
    impl crate::ResolvedTcpConnector for NoHop {
        async fn connect_resolved(
            &self,
            _: &Target,
            _: &[SocketAddr],
            _: Option<&HappyEyeballsConfig>,
        ) -> Result<BoxedTransportStream, TransportError> {
            panic!("a refused carrier dials nothing")
        }
    }

    /// The carriers a chain cannot carry fail with their exact text before
    /// anything is dialed: their own UDP, or a direct peer.
    #[tokio::test]
    async fn chained_carriers_that_need_their_own_socket_keep_their_text() {
        let dialer = TransportDialer::system()
            .unwrap()
            .with_resolved_tcp_connector(Arc::new(NoHop));
        let target = Target::new(
            TargetAddr::Domain("server.test".to_owned()),
            443,
            xray_routing::Network::Tcp,
        );
        let kcp = crate::kcp::KcpConfig {
            mtu: 1350,
            tti: 20,
            uplink_capacity: 5,
            downlink_capacity: 20,
            cwnd_multiplier: 1,
            max_sending_window: 2 * 1024 * 1024,
            masks: Vec::new(),
            noise: None,
            xdns: None,
            realm: None,
            xicmp: None,
        };
        let tls = ConnectorConfig::Tls(crate::TlsClientConfig {
            server_name: "server.test".into(),
            allow_insecure: false,
            pinned_peer_cert_sha256: vec![],
            verify_peer_cert_by_name: vec![],
            alpn: vec!["h3".into()],
            fingerprint: None,
        });
        let mkcp = dialer
            .connect_kcp(&ConnectorConfig::Tcp, &kcp, &target, &[])
            .await
            .err()
            .unwrap();
        let h3 = dialer.h3_dial_material(&tls, false).err().unwrap();
        let association = dialer
            .connect_raw_stream_with_peer(&ConnectorConfig::Tcp, &target, &[], None)
            .await
            .err()
            .unwrap();
        assert_eq!(mkcp.to_string(), "mKCP cannot use a chained TCP carrier");
        assert_eq!(
            h3.to_string(),
            "XHTTP HTTP/3 cannot use a chained TCP carrier"
        );
        assert_eq!(
            association.to_string(),
            "UDP association cannot use a chained TCP carrier"
        );
    }
}

#[cfg(test)]
mod proxy_protocol_header_tests {
    use super::*;

    #[test]
    fn writes_v1_and_v2_tcp_headers() {
        let src: SocketAddr = "198.51.100.7:12345".parse().unwrap();
        let dst: SocketAddr = "203.0.113.9:443".parse().unwrap();
        assert_eq!(
            tcp_proxy_protocol_header(1, src, dst),
            b"PROXY TCP4 198.51.100.7 203.0.113.9 12345 443\r\n"
        );
        let v2 = tcp_proxy_protocol_header(2, src, dst);
        assert_eq!(&v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(&v2[14..16], &12_u16.to_be_bytes());
        assert_eq!(&v2[16..20], &[198, 51, 100, 7]);
        assert_eq!(&v2[20..24], &[203, 0, 113, 9]);
        assert_eq!(&v2[24..26], &12345_u16.to_be_bytes());
        assert_eq!(&v2[26..28], &443_u16.to_be_bytes());
    }

    #[tokio::test]
    async fn resolved_tcp_carrier_writes_the_proxy_protocol_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = vec![0u8; 28];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut header)
                .await
                .unwrap();
            header
        });
        let dialer = TransportDialer::system()
            .unwrap()
            .with_tcp_proxy_protocol(2);
        let target = Target::new(
            TargetAddr::Ip(addr.ip()),
            addr.port(),
            xray_routing::Network::Tcp,
        );
        let _ = dialer
            .connect_resolved(&ConnectorConfig::Tcp, &target, &[addr], None)
            .await
            .unwrap();
        let header = server.await.unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(header[12], 0x21);
        assert_eq!(header[13], 0x11);
        assert_eq!(&header[16..20], &[127, 0, 0, 1]);
        assert_eq!(&header[20..24], &[127, 0, 0, 1]);
    }
}
