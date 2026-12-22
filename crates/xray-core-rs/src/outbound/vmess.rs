use super::*;
use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use xray_proxy::vmess::{Account, Cipher, ClientStream};
#[derive(Debug, Clone)]
pub struct VmessOutbound(Arc<Payload>);
#[derive(Debug)]
struct Payload {
    carrier: StreamCarrier,
    mux: Option<super::mux::Runtime>,
    account: Account,
    parallel_duplex: bool,
    flow_ids: xray_proxy::mux::FlowIds,
    level: u32,
}
impl VmessOutbound {
    pub(super) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        let OutboundSettings::Vmess(settings) = &config.settings else {
            return Err(CoreError::NoSupportedOutbound);
        };
        if matches!(&config.stream.security, StreamSecurity::Tls(tls) if tls.allow_insecure) {
            return Err(CoreError::UnsupportedOutboundSecurity);
        }
        let carrier = StreamCarrier::new(
            &config.stream,
            &settings.server,
            settings.port,
            false,
            carrier::VLESS_PATHS,
        )?;
        Account::validate_target(&carrier.server)
            .map_err(|_| CoreError::UnsupportedOutboundServerAddress)?;
        let cipher = Cipher::parse(&settings.security)
            .map_err(|_| CoreError::UnsupportedOutboundSecurity)?;
        let account = Account::new(&settings.user_id, cipher, settings.options);
        Ok(Self(Arc::new(Payload {
            carrier,
            account,
            parallel_duplex: cipher == Cipher::ChaCha20Poly1305,
            flow_ids: xray_proxy::mux::FlowIds::default(),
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
    /// client port's other destinations: on its own XUDP stream, whose
    /// frames name each datagram's address, and not on a Mux.Cool child or
    /// native UDP, which have one destination.
    pub(crate) fn udp_full_cone(&self, target: &Target) -> bool {
        match self.mux_pool(target) {
            Ok(Some(_)) => false,
            Ok(None) => !matches!(target.port, 53 | 443),
            Err(_) => false,
        }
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
        Account::validate_target(target)?;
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
        let mut inner = self.0.carrier.open(candidates, download, dialer).await?;
        inner.release_record_alignment();
        Ok(held(ClientStream::new_mux(
            holding(inner),
            &self.0.account,
        )?))
    }
    async fn open_direct(
        &self,
        target: &Target,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        Account::validate_target(target)?;
        let mut inner = self.0.carrier.open(candidates, download, dialer).await?;
        inner.release_record_alignment();
        // Independent tasks reduce measured ChaCha CPU cost. Keep AES on the
        // combined relay: its parallel variant used more CPU for the same load.
        if self.0.parallel_duplex
            && target.network == RoutingNetwork::Tcp
            && matches!(self.0.carrier.transport_layer, TransportLayer::Raw)
            && matches!(self.0.carrier.transport, ConnectorConfig::Tcp)
        {
            // The split halves have no read side to drive the deadline, so
            // this plain-TCP path still sends its header eagerly.
            let mut stream = ClientStream::new(inner, &self.0.account, target)?;
            stream.flush().await?;
            return Ok(Box::new(ParallelStream(Some(stream))));
        }
        Ok(held(ClientStream::new(
            holding(inner),
            &self.0.account,
            target,
        )?))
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
            return Ok(UdpSession::Mux(super::mux::UdpSession::new(
                child,
                target.clone(),
            )));
        }

        // Match the pinned VMess cone-mode path; DNS and QUIC retain native
        // command 2. Association IDs are scoped to this owned UDP flow.
        if !matches!(target.port, 53 | 443) {
            let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
            let download = self.0.carrier.resolve_download(resolver, dialer).await?;
            let mut inner = self.0.carrier.open(&candidates, &download, dialer).await?;
            inner.release_record_alignment();
            let stream = ClientStream::new_mux(holding(inner), &self.0.account)?;
            return Ok(UdpSession::Xudp(super::xudp::Session::new(
                held(stream),
                target.clone(),
                self.0.flow_ids.derive(flow_id),
            )));
        }
        let stream = self.open(target, resolver, dialer).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(UdpSession::Native(NativeUdpSession {
            target: target.clone(),
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(Some(writer)),
        }))
    }
}
/// Like Xray-core, the request header the codec writes first waits for the
/// first payload so both share one write; the deadline in [`held`] sends it
/// alone when none arrives.
fn holding(carrier: BoxedTransportStream) -> BoxedTransportStream {
    Box::new(HeldHeader::first_write(carrier))
}
fn held(stream: ClientStream<BoxedTransportStream>) -> BoxedTransportStream {
    Box::new(FirstPayloadDeadline::new(
        protocol_stream::ProtocolStream(stream),
        VMESS_FIRST_PAYLOAD_WAIT,
        flush_header_alone,
    ))
}
pub(crate) enum UdpSession {
    Native(NativeUdpSession),
    Mux(super::mux::UdpSession),
    Xudp(super::xudp::Session),
}
impl UdpSession {
    pub(super) fn max_payload(&self) -> usize {
        match self {
            Self::Native(_) => xray_proxy::vmess::MAX_DATAGRAM_PAYLOAD,
            Self::Mux(_) | Self::Xudp(_) => xray_proxy::mux::MAX_PAYLOAD,
        }
    }
    pub(super) async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), CoreError> {
        match self {
            Self::Native(s) => s.send(target, payload).await,
            Self::Mux(s) => s.send(target, payload).await,
            Self::Xudp(s) => s.send(target, payload).await,
        }
    }
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        match self {
            Self::Native(s) => s.recv().await,
            Self::Mux(s) => s.recv().await,
            Self::Xudp(s) => s.recv().await,
        }
    }
}
pub(crate) struct NativeUdpSession {
    target: Target,
    reader: AsyncMutex<ReadHalf<BoxedTransportStream>>,
    writer: AsyncMutex<Option<WriteHalf<BoxedTransportStream>>>,
}
impl NativeUdpSession {
    pub(super) async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), CoreError> {
        if target != &self.target || payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid VMess datagram target or empty payload",
            )
            .into());
        }
        let mut owner = self.writer.lock().await;
        let mut writer = owner.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "VMess datagram writer closed")
        })?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        *owner = Some(writer);
        Ok(())
    }
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        let mut reader = self.reader.lock().await;
        let mut payload = vec![0; 65535];
        let n = reader.read(&mut payload).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VMess datagram stream closed",
            )
            .into());
        }
        payload.truncate(n);
        Ok(datagram::Datagram {
            source: self.target.clone(),
            payload,
        })
    }
}

struct ParallelStream(Option<ClientStream<BoxedTransportStream>>);
impl AsyncRead for ParallelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(s) => Pin::new(s).poll_read(cx, out),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}
impl AsyncWrite for ParallelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut().0.as_mut() {
            Some(s) => Pin::new(s).poll_write(cx, input),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(s) => Pin::new(s).poll_flush(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(s) => Pin::new(s).poll_shutdown(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}
impl TransportStream for ParallelStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, out)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, input)
    }
    fn take_parallel_halves(
        &mut self,
    ) -> Option<(xray_transport::ParallelRead, xray_transport::ParallelWrite)> {
        let (read, write) = self
            .0
            .take()?
            .into_split_with(|inner| inner.into_io_halves());
        Some((Box::new(read), Box::new(write)))
    }
}
