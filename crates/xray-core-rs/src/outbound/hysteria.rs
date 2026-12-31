//! Runtime ownership of one authenticated connection per configured Hysteria outbound.
use super::*;
use std::sync::atomic::AtomicBool;
use tokio::sync::Mutex as AsyncMutex;
use xray_transport::hysteria::{
    GeckoPacketSize, HysteriaClient, HysteriaConfig, HysteriaError, HysteriaUdpSession,
};

/// One dial's whole deadline: admission, the server's lookup and every
/// connect attempt. It is the default policy `handshake`, which also bounds
/// each open that waits on a dial.
const DIAL_DEADLINE: Duration = Duration::from_secs(10);
/// A connect attempt's share while other server addresses are still to be
/// tried, so a dead address leaves time for the next.
const CANDIDATE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// The last address's attempt, which is the only one for a server with one
/// address. Quinn's first probe timeout is a second, from its 333 ms initial
/// RTT, against quic-go's 300 ms, so three seconds carried two Initials
/// where Xray-core's client sends four or five, and a lossy path failed.
const LAST_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(8);

/// How long the connect attempt with `remaining` addresses left, itself
/// included, may take when `left` remains of the dial's deadline: three
/// seconds while others wait, up to eight for the last, and never past the
/// deadline.
fn attempt_timeout(remaining: usize, left: Duration) -> Duration {
    let share = if remaining > 1 {
        CANDIDATE_ATTEMPT_TIMEOUT
    } else {
        LAST_ATTEMPT_TIMEOUT
    };
    share.min(left)
}

#[derive(Clone, Debug)]
pub struct HysteriaOutbound {
    inner: Arc<SessionOwner>,
}

#[derive(Debug)]
struct SessionOwner {
    limits: xray_transport::hysteria::HysteriaLimits,
    carrier: xray_transport::hysteria::HysteriaCarrierConfig,
    quic: H3QuicConfig,
    receive_bytes_per_second: u64,
    server: Target,
    tls: TlsClientConfig,
    auth: xray_config::HysteriaSettings,
    /// `sockopt`, for the QUIC socket.
    socket_options: Option<Arc<xray_transport::SocketOptions>>,
    /// `sockopt.addressPortStrategy`, for the server's address and port.
    address_port: xray_config::AddressPortStrategy,
    /// `sockopt.domainStrategy`, for the address a domain server resolves to.
    domain_strategy: xray_config::DomainStrategy,
    /// The dialer given and the one made from it with `socket_options`,
    /// kept so its protector, which a cached session is matched by, stays
    /// the same.
    socket_dialer: Mutex<Option<(TransportDialer, TransportDialer)>>,
    // Synchronous ownership permits deterministic close even while a dial is pending.
    session: Mutex<Option<CachedSession>>,
    connecting: AsyncMutex<()>,
    closed: AtomicBool,
    /// The changes [`HysteriaOutbound::rebind`] was told of, for a dial they
    /// meet: the session is told itself.
    network_changes: xray_transport::NetworkChanges,
    shutdown: tokio::sync::watch::Sender<bool>,
}

#[derive(Debug)]
struct CachedSession {
    client: HysteriaClient,
    connector: xray_transport::TlsConnector,
    /// A session another takes the place of while it carries flows: it ends
    /// with the last of them, or once its own idle timer finds it dead. No
    /// later rebind moves it.
    left_to_its_flows: bool,
}

impl Drop for CachedSession {
    fn drop(&mut self) {
        if !self.left_to_its_flows {
            self.client.close();
        }
    }
}

impl HysteriaOutbound {
    pub(crate) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        Self::with_stream_limits(config, crate::HysteriaStreamLimits::default())
    }

    pub(crate) fn with_stream_limits(
        config: &OutboundConfig,
        limits: crate::HysteriaStreamLimits,
    ) -> Result<Self, CoreError> {
        let (
            OutboundSettings::Hysteria(server),
            StreamTransport::Hysteria(auth),
            StreamSecurity::Tls(tls),
        ) = (
            &config.settings,
            &config.stream.transport,
            &config.stream.security,
        )
        else {
            return Err(CoreError::UnsupportedOutboundSecurity);
        };
        if config.stream.tcp_fragment.is_some()
            || config.stream.network != Network::Udp
            || config.proxy_settings.is_some()
            || tls.allow_insecure
            || tls.fingerprint.is_some()
            || (!tls.alpn.is_empty() && tls.alpn != ["h3"])
            || server.port == 0
            || auth.auth.is_empty()
            || auth.auth.len() > 4096
            || auth.auth.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        let gecko = auth
            .gecko_packet_size
            .map(|size| {
                let bound = |value: u32| u16::try_from(value).ok();
                bound(size.from)
                    .zip(bound(size.to))
                    .and_then(|(min, max)| GeckoPacketSize::new(min, max))
                    .filter(|_| auth.salamander_password.is_some())
                    .ok_or(CoreError::UnsupportedOutboundNetwork)
            })
            .transpose()?;
        let mut carrier = xray_transport::hysteria::HysteriaCarrierConfig {
            salamander_password: auth.salamander_password.clone().map(Arc::new),
            gecko,
            noise: config
                .stream
                .udp_noise
                .as_ref()
                .map(super::xhttp::udp_noise_config)
                .transpose()?,
            header_custom: config
                .stream
                .udp_header_custom
                .as_ref()
                .map(super::carrier::quic_header_custom),
            sudoku: config
                .stream
                .udp_sudoku
                .as_ref()
                .map(super::carrier::quic_sudoku),
            xdns: config
                .stream
                .udp_xdns
                .as_ref()
                .map(super::carrier::xdns_config),
            realm: config
                .stream
                .udp_realm
                .as_ref()
                .map(super::carrier::realm_config),
            xicmp: config
                .stream
                .udp_xicmp
                .as_ref()
                .map(super::carrier::xicmp_config),
            ..Default::default()
        };
        let (quic, receive_bytes_per_second) =
            hysteria_quic_config(config.stream.quic_params.as_ref())?;
        if let Some(quic) = &config.stream.quic_params {
            let hop = &quic.udp_hop;
            let interval = |value: i32| -> Result<Duration, CoreError> {
                if value == 0 {
                    Ok(Duration::from_secs(30))
                } else if value >= 5 {
                    Ok(Duration::from_secs(value as u64))
                } else {
                    Err(CoreError::UnsupportedOutboundNetwork)
                }
            };
            carrier.udp_hop = super::xhttp::udp_hop_config(
                hop,
                interval(hop.interval.from)?,
                interval(hop.interval.to)?,
            );
            if carrier.udp_hop.ports.len() > 65_535
                || carrier.udp_hop.ports.contains(&0)
                || carrier.udp_hop.interval_max < carrier.udp_hop.interval_min
            {
                return Err(CoreError::UnsupportedOutboundNetwork);
            }
        }
        if carrier
            .salamander_password
            .as_ref()
            .is_some_and(|p| !(4..=4096).contains(&p.len()))
        {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        super::carrier::check_xicmp_server(&config.stream, &server.server)?;
        let server_name = tls
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| match &server.server {
                TargetAddr::Domain(domain) => domain.clone(),
                TargetAddr::Ip(ip) => ip.to_string(),
            });
        xray_transport::validate_tls_server_name(&server_name)
            .map_err(|_| CoreError::UnsupportedOutboundSecurity)?;
        Ok(Self {
            inner: Arc::new(SessionOwner {
                socket_options: socket_options::compile(&config.stream),
                address_port: super::carrier::address_port_strategy(&config.stream),
                domain_strategy: super::carrier::domain_strategy(&config.stream),
                socket_dialer: Mutex::new(None),
                limits: limits.transport_limits(),
                carrier,
                quic,
                receive_bytes_per_second,
                server: Target::new(
                    match &server.server {
                        TargetAddr::Domain(domain) => RoutingTargetAddr::Domain(domain.clone()),
                        TargetAddr::Ip(ip) => RoutingTargetAddr::Ip(*ip),
                    },
                    server.port,
                    RoutingNetwork::Udp,
                ),
                tls: TlsClientConfig {
                    server_name,
                    allow_insecure: false,
                    pinned_peer_cert_sha256: tls.pinned_peer_cert_sha256.clone(),
                    verify_peer_cert_by_name: tls.verify_peer_cert_by_name.clone(),
                    alpn: vec!["h3".into()],
                    fingerprint: None,
                },
                auth: auth.clone(),
                session: Mutex::new(None),
                connecting: AsyncMutex::new(()),
                closed: AtomicBool::new(false),
                network_changes: xray_transport::NetworkChanges::default(),
                shutdown: tokio::sync::watch::channel(false).0,
            }),
        })
    }

    pub(super) fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.shutdown.send_replace(true);
        if let Some(client) = self
            .inner
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            client.client.close();
        }
    }

    pub(super) fn rebind(&self) -> bool {
        let cached = self.inner.session.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.network_changes.notify();
        cached
            .as_ref()
            .is_some_and(|session| session.client.rebind())
    }

    async fn client(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<HysteriaClient, CoreError> {
        let mut shutdown = self.inner.shutdown.subscribe();
        if *shutdown.borrow() {
            return Err(HysteriaError::Closed.into());
        }
        let dialer = self.socket_dialer(dialer);
        // One total deadline includes contention, endpoint DNS and candidate
        // attempts, and a realm introduction before them.
        let deadline = tokio::time::Instant::now() + DIAL_DEADLINE + self.realm_budget();
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(HysteriaError::Closed.into()),
            result = tokio::time::timeout_at(deadline, self.client_inner(resolver, &dialer, deadline)) => result.map_err(|_| HysteriaError::Timeout)?,
        }
    }

    /// How long a realm introduction may add to a dial.
    fn realm_budget(&self) -> Duration {
        if self.inner.carrier.realm.is_some() {
            xray_transport::realm::ESTABLISH_BUDGET
        } else {
            Duration::ZERO
        }
    }

    /// `dialer` with this outbound's socket options: the same dialer each
    /// time `dialer` is the same, so a cached session still matches it.
    pub(super) fn socket_dialer<'a>(
        &self,
        dialer: &'a TransportDialer,
    ) -> std::borrow::Cow<'a, TransportDialer> {
        let Some(options) = &self.inner.socket_options else {
            return std::borrow::Cow::Borrowed(dialer);
        };
        let mut cached = self
            .inner
            .socket_dialer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((given, derived)) = cached.as_ref() {
            if given
                .tls_connector()
                .shares_session_context(dialer.tls_connector())
            {
                return std::borrow::Cow::Owned(derived.clone());
            }
        }
        let derived = dialer.clone().with_socket_options(Arc::clone(options));
        *cached = Some((dialer.clone(), derived.clone()));
        std::borrow::Cow::Owned(derived)
    }

    async fn client_inner(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
        deadline: tokio::time::Instant,
    ) -> Result<HysteriaClient, CoreError> {
        let _admission = self.inner.connecting.lock().await;
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(HysteriaError::Closed.into());
        }
        {
            let mut cached = self.inner.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = cached.as_ref().filter(|s| s.client.takes_new_flows()) {
                if !session
                    .connector
                    .shares_session_context(dialer.tls_connector())
                {
                    return Err(HysteriaError::Configuration.into());
                }
                return Ok(session.client.clone());
            }
            if let Some(mut stale) = cached.take() {
                // Live, but the server may have forgotten it in an outage.
                stale.left_to_its_flows = stale.client.is_live();
            }
        }
        let resolver = super::domain_strategy::DomainStrategyResolver::new(
            resolver,
            self.inner.domain_strategy,
        );
        let candidates = super::address_port::resolve_server(
            &self.inner.server,
            self.inner.address_port,
            &resolver,
            dialer,
        )
        .await?;
        let mut last = HysteriaError::Connect;
        // A realm socket goes to the punched peer whatever the address, so one
        // introduction is all a dial makes.
        let realm = self
            .inner
            .carrier
            .realm
            .as_ref()
            .map(|_| dialer.realm_env());
        // Nor does an xicmp client, which sends to its own addresses or to
        // the one literal address it needs.
        let attempts = if realm.is_some() || self.inner.carrier.xicmp.is_some() {
            1
        } else {
            8
        };
        let attempts = candidates.len().min(attempts);
        let realm_budget = self.realm_budget();
        for (index, candidate) in candidates.into_iter().take(attempts).enumerate() {
            let config = || {
                let mut config =
                    HysteriaConfig::new(candidate, self.inner.tls.clone(), String::new());
                config.auth = self.inner.auth.auth.clone();
                config.limits = self.inner.limits;
                config.carrier = self.inner.carrier.clone();
                config.quic = self.inner.quic.clone();
                config.receive_bytes_per_second = self.inner.receive_bytes_per_second;
                config.realm = realm.clone();
                config
            };
            // Give later DNS candidates a chance within the total operation
            // deadline, and the last one what is left of it. A change of the
            // network starts the attempt afresh within the same time.
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let attempt = tokio::time::timeout(
                attempt_timeout(attempts - index, left.saturating_sub(realm_budget)) + realm_budget,
                self.inner.network_changes.redial(|| {
                    let network = self.inner.network_changes.observe();
                    let client = HysteriaClient::connect(config(), dialer.tls_connector());
                    async move { Ok((client.await?, network)) }
                }),
            )
            .await;
            match attempt.unwrap_or(Err(HysteriaError::Timeout)) {
                Ok((client, network)) => {
                    let mut cached = self.inner.session.lock().unwrap_or_else(|e| e.into_inner());
                    if self.inner.closed.load(Ordering::Acquire) {
                        client.close();
                        return Err(HysteriaError::Closed.into());
                    }
                    // A change that met the end of the dial must also reach a
                    // client that was not cached at that instant.
                    if network.has_changed().unwrap_or(false) {
                        client.rebind();
                    }
                    *cached = Some(CachedSession {
                        client: client.clone(),
                        connector: dialer.tls_connector().clone(),
                        left_to_its_flows: false,
                    });
                    return Ok(client);
                }
                Err(
                    error @ (HysteriaError::SocketProtection
                    | HysteriaError::Authentication
                    | HysteriaError::AuthenticationHeaders
                    | HysteriaError::Configuration
                    | HysteriaError::TlsConfiguration),
                ) => return Err(error.into()),
                Err(error) => last = error,
            }
        }
        Err(last.into())
    }

    pub(crate) async fn open_tcp(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        Ok(Box::new(
            self.client(resolver, dialer)
                .await?
                .open_tcp(target)
                .await?,
        ))
    }

    pub(crate) async fn open_udp(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<HysteriaUdpSession, CoreError> {
        Ok(self.client(resolver, dialer).await?.open_udp()?)
    }
}

/// Xray's Hysteria dialer settings from `finalmask.quicParams`, and the
/// receive rate (`brutalDown`) announced in `Hysteria-CC-RX`.
///
/// They differ from XHTTP's: a 30-second idle timeout, no incoming-stream
/// limit of its own, and Brutal at the lower of `brutalUp` and the server's
/// announced rate once both are nonzero, otherwise BBR. quic-go grows a
/// connection's receive windows from the initial value to the maximum, while
/// quinn keeps a Hysteria connection's windows fixed, so the larger of the two
/// is the window. UDP hop travels in the Hysteria carrier instead.
pub(super) fn hysteria_quic_config(
    settings: Option<&QuicParamsSettings>,
) -> Result<(H3QuicConfig, u64), CoreError> {
    let mut quic = super::xhttp::xhttp_h3_quic_config(settings)
        .map_err(|_| CoreError::UnsupportedOutboundNetwork)?;
    let defaults = H3QuicConfig::default();
    let receive_bytes_per_second = settings.map_or(0, |s| s.brutal_down_bytes_per_sec);
    if settings.is_none_or(|s| s.max_idle_timeout_secs == 0) {
        quic.max_idle_timeout = Duration::from_secs(30);
    }
    quic.max_incoming_bidirectional_streams = defaults.max_incoming_bidirectional_streams;
    quic.initial_stream_receive_window = quic
        .initial_stream_receive_window
        .max(quic.max_stream_receive_window.take().unwrap_or(0));
    quic.initial_connection_receive_window = quic
        .initial_connection_receive_window
        .max(quic.max_connection_receive_window.take().unwrap_or(0));
    quic.udp_hop = H3UdpHopConfig::default();
    if let Some(settings) = settings {
        let negotiates = matches!(
            settings.congestion,
            xray_config::QuicCongestion::Default | xray_config::QuicCongestion::Brutal
        );
        if negotiates {
            quic.congestion = if settings.brutal_up_bytes_per_sec > 0 {
                H3Congestion::Brutal {
                    up_bytes_per_second: settings.brutal_up_bytes_per_sec,
                    bbr_profile: super::xhttp::h3_bbr_profile(settings.bbr_profile),
                }
            } else {
                // Without its own rate the client never uses Brutal: BBR.
                super::xhttp::bbr_congestion(settings.bbr_profile)
            };
        }
    }
    quic.diagnostics()
        .map_err(|_| CoreError::UnsupportedOutboundNetwork)?;
    Ok((quic, receive_bytes_per_second))
}

#[cfg(test)]
mod tests;
