//! SOCKS5 client lifecycle over the shared protected stream carrier.
//!
//! TCP uses CONNECT. UDP uses UDP ASSOCIATE: the control connection goes
//! through the carrier, so every transport and its TLS or REALITY apply to
//! it, while datagrams use a plain, protected UDP socket connected to the
//! relay, as in Xray-core. There is no Mux path.
use super::server_udp::DatagramPath;
use super::*;
use std::sync::atomic::AtomicBool;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex as AsyncMutex;
use xray_proxy::inbound::SocksAccount;
use xray_proxy::outbound::{
    decode_socks5_udp_reply, encode_socks5_udp_request, socks5_connect, socks5_udp_associate,
    socks5_udp_request_header_len, validate_connect_target, MAX_SOCKS_UDP_DATAGRAM_LENGTH,
};
use xray_wireguard::UdpSendOutcome;

/// Large enough for any UDP datagram, so a relay reply is never truncated.
const UDP_RECEIVE_BUFFER_LENGTH: usize = 65_536;

#[derive(Debug, Clone)]
pub struct SocksOutbound(Arc<Payload>);

#[derive(Debug)]
struct Payload {
    carrier: StreamCarrier,
    account: Option<SocksAccount>,
    level: u32,
}

impl SocksOutbound {
    pub(super) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        let OutboundSettings::Socks(settings) = &config.settings else {
            return Err(CoreError::NoSupportedOutbound);
        };
        if settings.port == 0
            || matches!(&settings.server, TargetAddr::Domain(d) if d.is_empty() || d.len() > 255 || d.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(CoreError::UnsupportedOutboundServerAddress);
        }
        if settings.level > 255 {
            return Err(CoreError::NoSupportedOutbound);
        }
        // The parser refuses `allowInsecure`; keep that for programmatically
        // built configs.
        if matches!(&config.stream.security, StreamSecurity::Tls(tls) if tls.allow_insecure) {
            return Err(CoreError::UnsupportedOutboundSecurity);
        }
        Ok(Self(Arc::new(Payload {
            // A plaintext public server is accepted for SOCKS, so an XHTTP
            // download leg to one is too.
            carrier: StreamCarrier::new(
                &config.stream,
                &settings.server,
                settings.port,
                false,
                carrier::TROJAN_PATHS,
            )?,
            account: settings.account.clone(),
            level: settings.level,
        })))
    }

    pub fn server(&self) -> &Target {
        &self.0.carrier.server
    }
    pub(super) fn carrier(&self) -> &super::carrier::StreamCarrier {
        &self.0.carrier
    }
    pub fn level(&self) -> u32 {
        self.0.level
    }

    pub(super) async fn open(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        // Validate before DNS or dialing, including programmatically built targets.
        validate_connect_target(target)?;
        let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
        let download = self.0.carrier.resolve_download(resolver, dialer).await?;
        self.open_resolved(target, &candidates, &download, dialer)
            .await
    }

    pub(super) async fn open_resolved(
        &self,
        target: &Target,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        validate_connect_target(target)?;
        let mut stream = self.0.carrier.open(candidates, download, dialer).await?;
        stream.release_record_alignment();
        socks5_connect(&mut stream, self.0.account.as_ref(), target).await?;
        Ok(stream)
    }

    /// Opens one UDP association for `target`.
    ///
    /// The relay socket is bound before the request so that its real port is
    /// declared, which servers that pin the association to the declared
    /// endpoint require. Its IP stays unspecified, so such servers pair the
    /// port with the control connection's source IP, as Xray-core's own server
    /// does; the control connection and the socket therefore use the same
    /// address family, trying the server's families in resolver order. A
    /// relay of the other family moves on to the next one: a transport that
    /// shares one connection between flows may carry the control connection
    /// over the other family whatever the candidates say.
    pub(super) async fn open_udp(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
        global_id: [u8; 8],
    ) -> Result<UdpSession, CoreError> {
        if target.network != RoutingNetwork::Udp {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        // Validate before DNS or dialing, including programmatically built targets.
        encode_socks5_udp_request(target, &[])?;
        // The relay socket takes this outbound's socket options too. Under
        // `dialerProxy` the hop carries the relay datagrams, or the flow is
        // refused before any I/O.
        let relay_dialer = socket_options::dialer(dialer, self.0.carrier.socket_options.as_ref());
        let relay_udp = super::server_udp::ServerUdp::new(&relay_dialer, "SOCKS UDP")?;
        if let super::server_udp::ServerUdp::Hop(hop) = relay_udp {
            return self
                .open_udp_through(hop, resolver, dialer, global_id)
                .await;
        }
        // DNS lookups already canonicalize mapped IPv6, but literal endpoints
        // bypass DNS. Use the same normalization before selecting a UDP family.
        let candidates = xray_transport::DnsLookup::new(
            self.0.carrier.resolve_server(resolver, dialer).await?,
            None,
        );
        let download = self.0.carrier.resolve_download(resolver, dialer).await?;
        let mut families = Vec::with_capacity(2);
        for candidate in candidates.socket_addrs() {
            if !families.contains(&candidate.is_ipv4()) {
                families.push(candidate.is_ipv4());
            }
        }

        let mut last_error = None;
        for ipv4 in families {
            let family: Vec<SocketAddr> = candidates
                .socket_addrs()
                .iter()
                .copied()
                .filter(|candidate| candidate.is_ipv4() == ipv4)
                .collect();
            // A host without this family (e.g. no IPv6) falls through to the next one.
            let socket = match relay_udp.bind(ipv4) {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error.into());
                    continue;
                }
            };
            let (mut control, server) = match self.open_control(&family, &download, dialer).await {
                Ok(connected) => connected,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            control.release_record_alignment();
            let relay = socks5_udp_associate(
                &mut control,
                self.0.account.as_ref(),
                socket.local_addr()?,
                server,
            )
            .await?;
            if relay.is_ipv4() != ipv4 {
                last_error = Some(
                    io::Error::other(
                        "SOCKS UDP relay address family differs from the control connection",
                    )
                    .into(),
                );
                continue;
            }
            socket.connect(relay).await?;
            return Ok(UdpSession {
                path: DatagramPath::Socket(socket),
                relay,
                closed: AtomicBool::new(false),
                reader: AsyncMutex::new(Reader { control }),
            });
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("no SOCKS server address").into()))
    }

    /// The association through a `dialerProxy` chain, as Xray-core makes
    /// it there: the control connection through the chain, `0.0.0.0:0`
    /// declared since the hop's exit is unknown here, a relay of
    /// `0.0.0.0` or `::` read as the configured server, name included, and
    /// the relay datagrams carried by the hop.
    async fn open_udp_through(
        &self,
        hop: &super::server_udp::DatagramHop,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
        global_id: [u8; 8],
    ) -> Result<UdpSession, CoreError> {
        let mut control = self
            .0
            .carrier
            .open(&[], &ResolvedDownload::default(), dialer)
            .await?;
        control.release_record_alignment();
        let unspecified = IpAddr::from([0, 0, 0, 0]);
        let relay = socks5_udp_associate(
            &mut control,
            self.0.account.as_ref(),
            SocketAddr::new(unspecified, 0),
            unspecified,
        )
        .await?;
        let address = if relay.ip().is_unspecified() {
            self.server().addr.clone()
        } else {
            RoutingTargetAddr::Ip(relay.ip())
        };
        let relay_target = Target::new(address, relay.port(), RoutingNetwork::Udp);
        let datagrams = hop.open(&relay_target, resolver, global_id).await?;
        Ok(UdpSession {
            path: DatagramPath::Hop(Box::new(datagrams)),
            // The hop checks the source before decoding the relay datagram.
            relay: SocketAddr::new(unspecified, 0),
            closed: AtomicBool::new(false),
            reader: AsyncMutex::new(Reader { control }),
        })
    }

    /// Opens the control connection over `family`, the candidates of one
    /// address family, and returns it with the server address that a relay
    /// address of `0.0.0.0` or `::` names.
    ///
    /// A direct raw carrier knows which candidate answered, so that one is
    /// the server. Other transports may share one connection between flows,
    /// and REALITY dials its own socket, so the family's first candidate
    /// stands in for it, as Xray-core names the configured server address.
    async fn open_control(
        &self,
        family: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<(BoxedTransportStream, IpAddr), CoreError> {
        let carrier = &self.0.carrier;
        if matches!(carrier.transport_layer, TransportLayer::Raw)
            && !matches!(carrier.transport, ConnectorConfig::Reality(_))
        {
            let (control, peer) = carrier
                .dialer(dialer)
                .connect_raw_stream_with_peer(
                    &carrier.transport,
                    self.server(),
                    family,
                    carrier.happy_eyeballs.as_ref(),
                )
                .await?;
            return Ok((control, peer.ip()));
        }
        let server = family
            .first()
            .ok_or_else(|| io::Error::other("no SOCKS server address"))?
            .ip();
        Ok((carrier.open(family, download, dialer).await?, server))
    }
}

/// One UDP association. It ends when the server closes the control
/// connection or the flow drops the session, which closes both sockets; no
/// detached task watches the control connection.
pub(crate) struct UdpSession {
    path: DatagramPath,
    relay: SocketAddr,
    closed: AtomicBool,
    reader: AsyncMutex<Reader>,
}

struct Reader {
    control: BoxedTransportStream,
}

fn control_closed() -> CoreError {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "SOCKS UDP control connection closed",
    )
    .into()
}

impl UdpSession {
    /// The smaller of the relay codec and carrier limits, including the target header.
    pub(super) fn max_payload(&self, target: &Target) -> usize {
        let wire_limit = match &self.path {
            DatagramPath::Socket(_) => MAX_SOCKS_UDP_DATAGRAM_LENGTH,
            DatagramPath::Hop(hop) => MAX_SOCKS_UDP_DATAGRAM_LENGTH.min(hop.max_datagram()),
        };
        // Called for every datagram of a joined destination, so the header
        // length is computed, not encoded.
        socks5_udp_request_header_len(target).map_or(0, |header| wire_limit.saturating_sub(header))
    }

    pub(super) async fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<UdpSendOutcome, CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(control_closed());
        }
        let datagram = encode_socks5_udp_request(target, payload)?;
        let socket = match &self.path {
            DatagramPath::Socket(socket) => socket,
            DatagramPath::Hop(hop) => return hop.send(&datagram).await,
        };
        let sent = socket.send(&datagram).await?;
        if sent != datagram.len() {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "partial SOCKS UDP datagram").into(),
            );
        }
        Ok(UdpSendOutcome::Accepted)
    }

    /// Returns the next well-formed datagram from the relay. Malformed,
    /// fragmented and foreign datagrams are dropped without ending the
    /// association; end of file or an error on the control connection ends it.
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        let mut reader = self.reader.lock().await;
        let Reader { control } = &mut *reader;
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(control_closed());
            }
            // Both reads are cancellation-safe, so the relay loop may drop
            // this future between datagrams without losing one.
            let mut discard = [0; 64];
            tokio::select! {
                biased;
                read = control.read(&mut discard) => {
                    // The server sends nothing after the reply; stray bytes are ignored.
                    if !matches!(read, Ok(read) if read > 0) {
                        self.closed.store(true, Ordering::Release);
                    }
                }
                received = self.recv_relay() => {
                    if let Some(datagram) = received? {
                        return Ok(datagram);
                    }
                }
            }
        }
    }

    /// The next datagram from the relay, or `None` for one dropped as
    /// malformed, fragmented or foreign. From the socket it lands in a
    /// buffer on the stack of one poll, left uninitialized, and is decoded
    /// before the poll returns. The hop checks the reported relay source.
    async fn recv_relay(&self) -> Result<Option<datagram::Datagram>, CoreError> {
        let decode = |source, raw: &[u8]| {
            decode_socks5_udp_reply(self.relay, source, raw)
                .ok()
                .map(|datagram| datagram::Datagram {
                    source: datagram.target,
                    payload: datagram.payload.into(),
                })
        };
        match &self.path {
            DatagramPath::Socket(socket) => {
                std::future::poll_fn(|cx| {
                    let mut storage =
                        [std::mem::MaybeUninit::<u8>::uninit(); UDP_RECEIVE_BUFFER_LENGTH];
                    let mut buffer = tokio::io::ReadBuf::uninit(&mut storage);
                    let source = std::task::ready!(socket.poll_recv_from(cx, &mut buffer))?;
                    std::task::Poll::Ready(Ok(decode(source, buffer.filled())))
                })
                .await
            }
            DatagramPath::Hop(hop) => hop.recv(|raw| decode(self.relay, raw)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::server_udp::tests::{hop, ip, reply};
    use super::*;
    use async_trait::async_trait;
    use serde_json::{json, Value};
    use xray_transport::{HappyEyeballsConfig, ResolvedTcpConnector};

    #[tokio::test]
    async fn socks_udp_malformed_reply_does_not_pin_a_named_relay() {
        let relay = Target::new(
            RoutingTargetAddr::Domain("relay.test".into()),
            1080,
            RoutingNetwork::Udp,
        );
        let (hop, mut peer) = hop(relay);
        let (control, _control_peer) = tokio::io::duplex(128);
        let session = UdpSession {
            path: DatagramPath::Hop(Box::new(hop)),
            relay: SocketAddr::from(([0, 0, 0, 0], 0)),
            closed: AtomicBool::new(false),
            reader: AsyncMutex::new(Reader {
                control: Box::new(control),
            }),
        };
        let source = ip(20, 53);
        let valid = encode_socks5_udp_request(&source, b"reply").unwrap();
        let mut fragmented = valid.clone();
        fragmented[2] = 1;
        reply(&mut peer, ip(66, 1080), &[0, 0, 0]).await;
        reply(&mut peer, ip(66, 1080), &fragmented).await;
        reply(&mut peer, ip(10, 1080), &valid).await;
        drop(peer);

        let packet = session.recv().await.unwrap();
        assert_eq!(packet.source, source);
        assert_eq!(packet.payload, b"reply");
    }

    fn outbound(stream: Value) -> OutboundConfig {
        let raw = json!({"outbounds":[{"protocol":"socks",
            "settings":{"address":"socks.example","port":1080},"streamSettings":stream}]});
        xray_config::parse_xray_json(&raw.to_string())
            .unwrap_or_else(|error| panic!("{raw}: {:?}", error.diagnostics))
            .config
            .outbounds
            .remove(0)
    }

    #[tokio::test]
    async fn socks_udp_max_payload_subtracts_each_address_kind_header() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = socket.local_addr().unwrap();
        let (control, _peer) = tokio::io::duplex(128);
        let session = UdpSession {
            path: DatagramPath::Socket(socket),
            relay,
            closed: AtomicBool::new(false),
            reader: AsyncMutex::new(Reader {
                control: Box::new(control),
            }),
        };
        let udp = |addr, port| Target::new(addr, port, RoutingNetwork::Udp);
        let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        for (target, header) in [
            (udp(RoutingTargetAddr::Ip(relay.ip()), 53), 10),
            (udp(RoutingTargetAddr::Ip(v6), 53), 22),
            (udp(RoutingTargetAddr::Domain("dns.example".into()), 53), 18),
            (udp(RoutingTargetAddr::Domain("d".repeat(255)), 53), 262),
        ] {
            assert_eq!(
                session.max_payload(&target),
                MAX_SOCKS_UDP_DATAGRAM_LENGTH - header
            );
            assert_eq!(
                encode_socks5_udp_request(&target, &[]).unwrap().len(),
                header
            );
        }
        let refused = udp(RoutingTargetAddr::Domain(String::new()), 53);
        assert_eq!(session.max_payload(&refused), 0);
    }

    #[tokio::test]
    async fn socks_udp_oversize_keeps_the_association_open() {
        use bytes::Bytes;
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = server.local_addr().unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(relay).await.unwrap();
        let (control, _peer) = tokio::io::duplex(128);
        let session = datagram::Session::Socks(UdpSession {
            path: DatagramPath::Socket(socket),
            relay,
            closed: AtomicBool::new(false),
            reader: AsyncMutex::new(Reader {
                control: Box::new(control),
            }),
        });
        let target = Target::new(RoutingTargetAddr::Ip(relay.ip()), 53, RoutingNetwork::Udp);
        let max = MAX_SOCKS_UDP_DATAGRAM_LENGTH - 10;
        assert_eq!(session.max_payload(&target), max);
        let (input, ingress) = tokio::sync::mpsc::channel(2);
        input.send(Bytes::from(vec![1; max])).await.unwrap();
        input.send(Bytes::from_static(b"after")).await.unwrap();
        drop(input);
        let mut rejected = Vec::new();
        datagram::relay_udp(
            &session,
            &target,
            ingress.into(),
            Bytes::from(vec![0; max + 1]),
            &crate::connection::ConnectionTraffic::default(),
            std::time::Duration::from_secs(5),
            None,
            false,
            |_, packet, limit| {
                rejected.push((packet.len(), limit));
                async {}
            },
            |_, _, _| async { Ok(()) },
        )
        .await
        .unwrap();
        assert_eq!(rejected, [(max + 1, max)]);
        let mut buf = vec![0; MAX_SOCKS_UDP_DATAGRAM_LENGTH + 1];
        for expected in [vec![1; max], b"after".to_vec()] {
            let count =
                tokio::time::timeout(std::time::Duration::from_secs(5), server.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                &buf[..count],
                encode_socks5_udp_request(&target, &expected).unwrap()
            );
        }
    }

    #[test]
    fn every_transport_and_security_builds() {
        let tls = json!({"serverName":"socks.example"});
        let reality = json!({"serverName":"socks.example","fingerprint":"chrome",
            "publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","shortId":"02030405"});
        for stream in [
            json!({}),
            json!({"security":"tls","tlsSettings":tls}),
            json!({"security":"reality","realitySettings":reality}),
            json!({"network":"ws","security":"tls","tlsSettings":tls}),
            json!({"network":"httpupgrade"}),
            json!({"network":"grpc","security":"reality","realitySettings":reality}),
            json!({"network":"xhttp","security":"reality","realitySettings":reality}),
            json!({"network":"xhttp","xhttpSettings":{"downloadSettings":{
                "address":"198.51.100.20","port":443,"network":"xhttp"}}}),
        ] {
            let config = outbound(stream.clone());
            SocksOutbound::new(&config).unwrap_or_else(|error| panic!("{stream}: {error:?}"));
        }
    }

    struct NoTcp;
    #[async_trait]
    impl ResolvedTcpConnector for NoTcp {
        async fn connect_resolved(
            &self,
            _: &Target,
            _: &[SocketAddr],
            _: Option<&HappyEyeballsConfig>,
        ) -> Result<BoxedTransportStream, TransportError> {
            unreachable!("a chained association opens no control connection")
        }
    }

    struct NoDns;
    #[async_trait]
    impl DnsResolver for NoDns {
        async fn resolve(&self, domain: &str, _: u16) -> Result<SocketAddr, TransportError> {
            unreachable!("a chained association resolves nothing, asked for {domain}")
        }
    }

    /// REALITY dials its own socket, so its control connection goes through
    /// the carrier rather than the direct raw dial that reads the peer.
    #[tokio::test]
    async fn reality_opens_its_control_connection_through_the_carrier() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let raw = json!({"outbounds":[{"protocol":"socks",
            "settings":{"address":"127.0.0.1","port":port},
            "streamSettings":{"security":"reality","realitySettings":{
                "serverName":"socks.example","fingerprint":"chrome",
                "publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","shortId":"02030405"}}}]});
        let config = xray_config::parse_xray_json(&raw.to_string())
            .unwrap()
            .config
            .outbounds
            .remove(0);
        let socks = SocksOutbound::new(&config).unwrap();
        let target = Target::new(
            RoutingTargetAddr::Ip(Ipv4Addr::LOCALHOST.into()),
            53,
            RoutingNetwork::Udp,
        );
        let association = tokio::spawn(async move {
            let dialer = TransportDialer::system().unwrap();
            socks.open_udp(&target, &NoDns, &dialer, [0; 8]).await.err()
        });
        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept()).await;
        let Ok(Ok((mut control, _))) = accepted else {
            panic!("no control connection: {:?}", association.await);
        };
        let mut record = [0; 1];
        control.read_exact(&mut record).await.unwrap();
        assert_eq!(record, [0x16], "a TLS handshake record opens it");
        drop(control);
        assert!(association.await.unwrap().is_some());
    }

    struct NoSocket;
    impl xray_transport::SocketProtector for NoSocket {
        fn protect(&self, _: xray_transport::SocketHandle) -> std::io::Result<()> {
            panic!("a chained association creates no socket")
        }
    }

    /// The datagrams would leave beside the chain, so no transport opens one,
    /// and no socket is created.
    #[tokio::test]
    async fn a_chained_dialer_opens_no_association() {
        let target = Target::new(
            RoutingTargetAddr::Ip(Ipv4Addr::LOCALHOST.into()),
            53,
            RoutingNetwork::Udp,
        );
        let dialer = TransportDialer::system()
            .unwrap()
            .with_socket_protector(Arc::new(NoSocket))
            .with_resolved_tcp_connector(Arc::new(NoTcp));
        for stream in [json!({}), json!({"network":"ws"})] {
            let socks = SocksOutbound::new(&outbound(stream.clone())).unwrap();
            let Err(error) = socks.open_udp(&target, &NoDns, &dialer, [0; 8]).await else {
                panic!("{stream}: a chained association opened");
            };
            assert_eq!(
                error.to_string(),
                "outbound chaining does not support SOCKS UDP",
                "{stream}"
            );
        }
    }
}
