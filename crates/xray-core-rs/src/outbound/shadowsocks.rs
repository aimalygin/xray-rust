use super::server_udp::DatagramPath;
use super::*;
use xray_proxy::shadowsocks::{self as wire, Method};
use xray_wireguard::UdpSendOutcome;

#[derive(Debug, Clone)]
pub struct Shadowsocks2022Outbound(Arc<Payload>);
#[derive(Debug)]
struct Payload {
    carrier: StreamCarrier,
    mux: Option<super::mux::Runtime>,
    method: Method,
    level: u32,
}
impl Shadowsocks2022Outbound {
    pub(super) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        let OutboundSettings::Shadowsocks2022(settings) = &config.settings else {
            return Err(CoreError::NoSupportedOutbound);
        };
        let carrier = StreamCarrier::new(
            &config.stream,
            &settings.server,
            settings.port,
            false,
            carrier::TROJAN_PATHS,
        )?;
        Method::validate_target(&carrier.server)
            .map_err(|_| CoreError::UnsupportedOutboundServerAddress)?;
        if settings.level > 255
            || matches!(&config.stream.security, StreamSecurity::Tls(tls) if tls.allow_insecure)
        {
            return Err(CoreError::NoSupportedOutbound);
        }
        let method = Method::new(&settings.method, &settings.password)
            .map_err(|_| CoreError::UnsupportedOutboundSecurity)?;
        Ok(Self(Arc::new(Payload {
            carrier,
            method,
            level: settings.level,
            mux: super::mux::Runtime::new(&config.mux, &config.stream.transport)?,
        })))
    }
    pub(super) fn close(&self) {
        if let Some(m) = &self.0.mux {
            m.close();
        }
    }
    /// The network changed: Mux.Cool and XUDP connections take no more
    /// flows.
    pub(super) fn network_changed(&self) {
        if let Some(m) = &self.0.mux {
            m.retire();
        }
    }
    pub(super) async fn join(&self) {
        if let Some(m) = &self.0.mux {
            m.join().await;
        }
    }
    /// Whether a UDP flow to `target` may share its session with the
    /// client port's other destinations: every datagram names its own, but
    /// a Mux.Cool child is opened for one.
    pub(crate) fn udp_full_cone(&self, target: &Target) -> bool {
        matches!(self.mux_pool(target), Ok(None))
    }

    fn mux_pool(&self, target: &Target) -> Result<Option<&super::mux::Pool>, CoreError> {
        self.0.mux.as_ref().map_or(Ok(None), |m| m.pool(target))
    }
    /// Whether TCP flows ride pooled Mux.Cool connections.
    pub(super) fn pools_tcp_flows(&self) -> bool {
        self.0.mux.as_ref().is_some_and(|m| m.pools_tcp())
    }
    /// Whether a UDP flow to `target` rides a Mux.Cool connection, or is
    /// refused by the Mux policy.
    pub(super) fn udp_uses_mux(&self, target: &Target) -> bool {
        !matches!(self.mux_pool(target), Ok(None))
    }

    /// Before a SOCKS association supplies the target, only a Shadowsocks
    /// outbound without Mux config is known to send native UDP.
    pub(super) fn udp_is_native(&self, target: Option<&Target>) -> Result<bool, CoreError> {
        match target {
            Some(target) => Ok(self.mux_pool(target)?.is_none()),
            None => Ok(self.0.mux.is_none()),
        }
    }

    pub fn server(&self) -> &Target {
        &self.0.carrier.server
    }
    pub(super) fn udp_server(&self) -> Target {
        let server = self.server();
        Target::new(server.addr.clone(), server.port, RoutingNetwork::Udp)
    }
    pub(super) fn carrier(&self) -> &super::carrier::StreamCarrier {
        &self.0.carrier
    }
    pub fn level(&self) -> u32 {
        self.0.level
    }
    /// Debug-log protocol label for the configured method family.
    pub(crate) fn label(&self) -> &'static str {
        if self.0.method.is_2022() {
            "shadowsocks-2022"
        } else {
            "shadowsocks"
        }
    }
    pub(super) async fn open(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        Method::validate_target(target)?;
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
        if target.network == RoutingNetwork::Tcp {
            if let Some(pool) = self.mux_pool(target)? {
                return Ok(Box::new(
                    pool.open(target, self.open_parent(candidates, download, dialer))
                        .await?,
                ));
            }
        }
        self.open_direct(target, candidates, download, dialer).await
    }
    async fn open_parent(
        &self,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        self.open_direct(&super::mux::target(), candidates, download, dialer)
            .await
    }
    async fn open_direct(
        &self,
        target: &Target,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        Method::validate_target(target)?;
        let mut inner = self.0.carrier.open(candidates, download, dialer).await?;
        inner.release_record_alignment();
        let carrier: BoxedTransportStream = Box::new(HeldHeader::first_write(inner));
        let stream = wire::ClientStream::new(carrier, &self.0.method, target)?;
        // Like Xray-core, the request header waits for the first payload so
        // both share one write; the deadline sends it alone when none arrives.
        // Unlike Xray-core's 2022 outbound, the payload stays in its own
        // chunk behind the padded header rather than inside it.
        let wait = if self.0.method.is_2022() {
            SHADOWSOCKS_2022_FIRST_PAYLOAD_WAIT
        } else {
            SHADOWSOCKS_FIRST_PAYLOAD_WAIT
        };
        Ok(Box::new(FirstPayloadDeadline::new(
            protocol_stream::ProtocolStream(stream),
            wait,
            flush_header_alone,
        )))
    }
    pub(super) async fn open_udp(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
        flow_id: [u8; 8],
    ) -> Result<UdpSession, CoreError> {
        if target.network != RoutingNetwork::Udp {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        if let Some(pool) = self.mux_pool(target)? {
            let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
            let download = self.0.carrier.resolve_download(resolver, dialer).await?;
            let child = pool
                .open_datagram(
                    target,
                    flow_id,
                    self.open_parent(&candidates, &download, dialer),
                )
                .await?;
            return Ok(UdpSession::Mux(Box::new(super::mux::UdpSession::new(
                child,
                target.clone(),
            ))));
        }

        Method::validate_target(target)?;
        let socket_dialer = socket_options::dialer(dialer, self.0.carrier.socket_options.as_ref());
        let udp = super::server_udp::ServerUdp::new(&socket_dialer, "Shadowsocks UDP")?;
        if let super::server_udp::ServerUdp::Hop(hop) = udp {
            // Under `dialerProxy` the hop carries the datagrams to the server,
            // whose name it looks up itself.
            let server = self.udp_server();
            let hop = hop.open(&server, resolver, flow_id).await?;
            return Ok(UdpSession::Native(Box::new(NativeUdpSession {
                path: DatagramPath::Hop(Box::new(hop)),
                codec: Mutex::new(wire::UdpSession::new(&self.0.method)?),
            })));
        }
        let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
        let mut last = None;
        for address in candidates {
            let result = match udp.bind(address.is_ipv4()) {
                Ok(socket) => socket.connect(address).await.map(|()| socket),
                Err(error) => Err(error),
            };
            match result {
                Ok(socket) => {
                    return Ok(UdpSession::Native(Box::new(NativeUdpSession {
                        path: DatagramPath::Socket(socket),
                        codec: Mutex::new(wire::UdpSession::new(&self.0.method)?),
                    })))
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last
            .unwrap_or_else(|| io::Error::other("no Shadowsocks server address"))
            .into())
    }
}
/// Xray receives native UDP in an 8192-byte buffer, including the
/// Shadowsocks framing of either family. Oversized ciphertext would be
/// silently truncated (and Xray's own AEAD-2017 encoder cannot build it).
const PEER_UDP_BUFFER: usize = 8192;
pub(crate) struct NativeUdpSession {
    path: DatagramPath,
    codec: Mutex<wire::UdpSession>,
}
impl NativeUdpSession {
    /// The largest payload whose datagram to `target` fits the peer's
    /// buffer under this method's salt or headers and tag.
    fn max_payload(&self, target: &Target) -> usize {
        self.codec
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .overhead(target)
            .map_or(usize::MAX, |overhead| {
                let limit = match &self.path {
                    DatagramPath::Socket(_) => PEER_UDP_BUFFER,
                    // What the peer takes and the hop carries whole.
                    DatagramPath::Hop(hop) => PEER_UDP_BUFFER.min(hop.max_datagram()),
                };
                limit.saturating_sub(overhead)
            })
    }
    pub(super) async fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<UdpSendOutcome, CoreError> {
        let bytes = self
            .codec
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .encode(target, payload)?;
        if bytes.len() > PEER_UDP_BUFFER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks packet exceeds pinned peer UDP limit",
            )
            .into());
        }
        let socket = match &self.path {
            DatagramPath::Socket(socket) => socket,
            DatagramPath::Hop(hop) => return hop.send(&bytes).await,
        };
        let sent = socket.send(&bytes).await?;
        if sent != bytes.len() {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "partial Shadowsocks datagram").into(),
            );
        }
        Ok(UdpSendOutcome::Accepted)
    }
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        let socket = match &self.path {
            DatagramPath::Socket(socket) => socket,
            DatagramPath::Hop(hop) => loop {
                if let Some((source, payload)) = hop.recv(|raw| self.decode(raw).ok()).await? {
                    return Ok(datagram::Datagram { source, payload });
                }
                // Foreign, forged and replayed packets leave the association open.
                tokio::task::yield_now().await;
            },
        };
        // The datagram lands in a buffer on the stack of this poll alone,
        // left uninitialized as `FreedomUdpSocket::recv_datagram` leaves it,
        // and is decoded before the poll returns: no buffer outlives a poll.
        std::future::poll_fn(|cx| {
            let mut storage =
                [std::mem::MaybeUninit::<u8>::uninit(); wire::MAX_UDP_WIRE_LENGTH + 1];
            let mut buffer = tokio::io::ReadBuf::uninit(&mut storage);
            std::task::ready!(socket.poll_recv(cx, &mut buffer))?;
            match self.decode(buffer.filled()) {
                Ok((source, payload)) => {
                    std::task::Poll::Ready(Ok(datagram::Datagram { source, payload }))
                }
                // Forged/replayed packets cannot tear down an authenticated
                // association: yield, then read the next.
                Err(_) => {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }
        })
        .await
    }
    fn decode(&self, datagram: &[u8]) -> Result<(Target, Vec<u8>), CoreError> {
        Ok(self
            .codec
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .decode(datagram)?)
    }
}

pub(crate) enum UdpSession {
    Native(Box<NativeUdpSession>),
    Mux(Box<super::mux::UdpSession>),
}
impl UdpSession {
    pub(super) fn max_payload(&self, target: &Target) -> usize {
        match self {
            Self::Native(s) => s.max_payload(target),
            Self::Mux(_) => xray_proxy::mux::MAX_PAYLOAD,
        }
    }
    pub(super) async fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<UdpSendOutcome, CoreError> {
        match self {
            Self::Native(s) => s.send(target, payload).await,
            Self::Mux(s) => s
                .send(target, payload)
                .await
                .map(|()| UdpSendOutcome::Accepted),
        }
    }
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        match self {
            Self::Native(s) => s.recv().await,
            Self::Mux(s) => s.recv().await,
        }
    }
    /// A datagram of its own on the wire, where Mux carries it in a stream.
    pub(super) fn loses_datagrams(&self) -> bool {
        matches!(self, Self::Native(_))
    }
}

#[cfg(test)]
mod tests {
    use super::super::server_udp::tests::{hop, ip, reply};
    use super::*;
    use bytes::Bytes;

    #[tokio::test]
    async fn shadowsocks_udp_failed_authentication_does_not_pin_a_named_server() {
        let server = Target::new(
            RoutingTargetAddr::Domain("server.test".into()),
            8388,
            RoutingNetwork::Udp,
        );
        let (hop, mut peer) = hop(server);
        let method = Method::new("aes-128-gcm", "synthetic").unwrap();
        let mut codec = wire::UdpSession::new(&method).unwrap();
        let source = ip(20, 53);
        let valid = codec.encode(&source, b"reply").unwrap();
        let mut invalid = valid.clone();
        *invalid.last_mut().unwrap() ^= 1;

        let session = NativeUdpSession {
            path: DatagramPath::Hop(Box::new(hop)),
            codec: Mutex::new(codec),
        };
        reply(&mut peer, ip(66, 8388), &invalid).await;
        reply(&mut peer, ip(10, 8388), &valid).await;
        drop(peer);

        let packet = session.recv().await.unwrap();
        assert_eq!(packet.source, source);
        assert_eq!(packet.payload, b"reply");
    }

    #[tokio::test]
    async fn oversize_native_datagram_is_dropped_and_the_flow_keeps_relaying() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let method = Method::new("aes-128-gcm", "synthetic").unwrap();
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(server.local_addr().unwrap()).await.unwrap();
            let session = datagram::Session::Shadowsocks2022(Box::new(UdpSession::Native(
                Box::new(NativeUdpSession {
                    path: DatagramPath::Socket(socket),
                    codec: Mutex::new(wire::UdpSession::new(&method).unwrap()),
                }),
            )));
            let target = Target::new(
                RoutingTargetAddr::Domain("example.test".into()),
                443,
                RoutingNetwork::Udp,
            );
            let mut peer = wire::UdpSession::new(&method).unwrap();
            let max = PEER_UDP_BUFFER - peer.overhead(&target).unwrap();
            assert_eq!(session.max_payload(&target), max);

            let (input, ingress) = tokio::sync::mpsc::channel(4);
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
                std::time::Duration::from_secs(1),
                None,
                false,
                |_, payload: Bytes, max_payload| {
                    rejected.push((payload.len(), max_payload));
                    async {}
                },
                |_, _, _| async { Ok(()) },
            )
            .await
            .unwrap();
            assert_eq!(rejected, [(max + 1, max)]);

            let mut buffer = vec![0; wire::MAX_UDP_WIRE_LENGTH + 1];
            let len = server.recv(&mut buffer).await.unwrap();
            assert_eq!(
                len, PEER_UDP_BUFFER,
                "the largest payload fills Xray's buffer"
            );
            assert_eq!(
                peer.decode(&buffer[..len]).unwrap(),
                (target.clone(), vec![1; max])
            );
            let len = server.recv(&mut buffer).await.unwrap();
            assert_eq!(
                peer.decode(&buffer[..len]).unwrap(),
                (target.clone(), b"after".to_vec())
            );
            assert!(server.try_recv(&mut buffer).is_err());
        })
        .await
        .unwrap();
    }
}
