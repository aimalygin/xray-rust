//! Shared bounded datagram relay for connection-oriented UDP outbounds.
use super::*;
use xray_transport::hysteria::{HysteriaError, HysteriaUdpSession};

pub(crate) enum Session {
    /// Only a pooled XUDP child: VLESS native UDP keeps its own relay.
    VlessMux(super::mux::UdpSession),
    /// VLESS native UDP as a `dialerProxy` hop carries it: XUDP framing.
    VlessXudp(super::xudp::Session),
    /// VLESS native UDP as a `dialerProxy` hop carries it: a length prefix.
    VlessUdp(VlessUdpSession),
    Trojan(trojan::UdpSession),
    Socks(socks::UdpSession),
    Vmess(vmess::UdpSession),
    Shadowsocks2022(Box<shadowsocks::UdpSession>),
    Hysteria(HysteriaUdpSession),
    Wireguard {
        session: xray_wireguard::UdpSession,
        requested: Target,
    },
    Masque {
        session: super::masque::MasqueUdpSession,
        requested: Target,
    },
}
pub(crate) struct Datagram {
    pub(crate) source: Target,
    pub(crate) payload: Vec<u8>,
}
pub(crate) async fn open(
    outbound: &UdpOutbound,
    target: &Target,
    destination: &dyn DnsResolver,
    bootstrap: &dyn DnsResolver,
    dialer: &TransportDialer,
    global_id: [u8; 8],
) -> Result<Session, CoreError> {
    match outbound {
        UdpOutbound::Vless(outbound) => Ok(Session::VlessMux(
            outbound
                .open_mux_udp(target, bootstrap, dialer, global_id)
                .await?,
        )),
        UdpOutbound::Trojan(outbound) => Ok(Session::Trojan(
            outbound
                .open_udp(target, bootstrap, dialer, global_id)
                .await?,
        )),
        UdpOutbound::Socks(outbound) => Ok(Session::Socks(
            outbound
                .open_udp(target, bootstrap, dialer, global_id)
                .await?,
        )),
        UdpOutbound::Vmess(outbound) => Ok(Session::Vmess(
            outbound
                .open_udp(target, bootstrap, dialer, global_id)
                .await?,
        )),
        UdpOutbound::Shadowsocks2022(outbound) => Ok(Session::Shadowsocks2022(Box::new(
            outbound
                .open_udp(target, bootstrap, dialer, global_id)
                .await?,
        ))),
        UdpOutbound::Hysteria(outbound) => Ok(Session::Hysteria(
            outbound.open_udp(bootstrap, dialer).await?,
        )),
        UdpOutbound::Wireguard(outbound) => Ok(Session::Wireguard {
            session: outbound
                .open_udp(target, destination, bootstrap, dialer)
                .await?,
            requested: target.clone(),
        }),
        UdpOutbound::Masque(outbound) => Ok(Session::Masque {
            session: outbound.open_udp(target, bootstrap, dialer).await?,
            requested: target.clone(),
        }),
        _ => Err(CoreError::UnsupportedOutboundNetwork),
    }
}
/// [`open`] under the handshake policy of the outbound's level, the deadline
/// the TCP opens get. Xray-core sets it on its SOCKS client handshake, UDP
/// ASSOCIATE included (`proxy/socks/client.go`). DNS exchanges call [`open`]
/// under their own attempt deadlines instead.
pub(crate) async fn open_within_handshake(
    config: &CoreConfig,
    outbound: &UdpOutbound,
    target: &Target,
    destination: &dyn DnsResolver,
    bootstrap: &dyn DnsResolver,
    dialer: &TransportDialer,
    global_id: [u8; 8],
) -> Result<Session, CoreError> {
    let level = match outbound {
        UdpOutbound::Vless(outbound) => outbound.user().level,
        UdpOutbound::Trojan(outbound) => outbound.level(),
        UdpOutbound::Socks(outbound) => outbound.level(),
        UdpOutbound::Vmess(outbound) => outbound.level(),
        UdpOutbound::Shadowsocks2022(outbound) => outbound.level(),
        UdpOutbound::Hysteria(_) | UdpOutbound::Wireguard(_) | UdpOutbound::Masque(_) => 0,
        // A chain opens through `UdpOutbound::into_flow` first.
        UdpOutbound::Freedom(_) | UdpOutbound::Chained { .. } => {
            return Err(CoreError::UnsupportedOutboundNetwork)
        }
    };
    let mut handshake = effective_policy_for_level(config, Some(level)).handshake;
    if matches!(outbound, UdpOutbound::Masque(_)) {
        handshake = super::masque::open_timeout(handshake);
    }
    // Boxed: the open of the largest outbound is 16 KiB, and inline it would
    // stay in the flow's task for as long as the flow relays. The box is
    // freed once the open is over.
    within_handshake(
        handshake,
        Box::pin(open(
            outbound,
            target,
            destination,
            bootstrap,
            dialer,
            global_id,
        )),
    )
    .await
}
/// Runs a UDP open under `handshake`. Zero means no bound, as for Xray-core's
/// WireGuard client (`proxy/wireguard/client.go`); a zero deadline would fail
/// every open on its first poll.
pub(crate) async fn within_handshake<T>(
    handshake: std::time::Duration,
    open: impl std::future::Future<Output = Result<T, CoreError>>,
) -> Result<T, CoreError> {
    if handshake.is_zero() {
        return open.await;
    }
    tokio::time::timeout(handshake, open)
        .await
        .map_err(|_| open_timed_out())?
}
pub(crate) fn open_timed_out() -> CoreError {
    io::Error::new(io::ErrorKind::TimedOut, "outbound udp open timed out").into()
}
impl Session {
    /// The largest datagram this session's path carries to `target`. A TUN
    /// with a jumbo MTU admits datagrams beyond it, and they must not end
    /// the flow.
    pub(crate) fn max_payload(&self, target: &Target) -> usize {
        match self {
            Self::VlessMux(_) | Self::VlessXudp(_) | Self::VlessUdp(_) => {
                xray_proxy::mux::MAX_PAYLOAD
            }
            Self::Trojan(_) => xray_proxy::trojan::MAX_UDP_PAYLOAD_LENGTH,
            Self::Vmess(session) => session.max_payload(),
            Self::Wireguard { session, .. } => session.max_payload(),
            Self::Masque { session, .. } => session.max_payload(),
            // Shadowsocks of either family: what fits Xray's 8192-byte UDP
            // buffer after this method's framing for `target`, or one Mux frame.
            Self::Shadowsocks2022(session) => session.max_payload(target),
            // SOCKS carries what fits one IP datagram, and Hysteria fragments
            // a datagram across QUIC datagrams.
            Self::Socks(session) => session.max_payload(target),
            Self::Hysteria(_) => usize::MAX,
        }
    }
    /// Whether a datagram of this session can be lost on its way with
    /// nothing under it to send it again: the carrier is UDP itself or QUIC
    /// datagrams. The others ride a stream.
    pub(crate) fn loses_datagrams(&self) -> bool {
        match self {
            Self::VlessMux(_)
            | Self::VlessXudp(_)
            | Self::VlessUdp(_)
            | Self::Trojan(_)
            | Self::Vmess(_) => false,
            Self::Shadowsocks2022(session) => session.loses_datagrams(),
            Self::Socks(_) | Self::Hysteria(_) | Self::Wireguard { .. } | Self::Masque { .. } => {
                true
            }
        }
    }
    pub(crate) async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), CoreError> {
        match self {
            Self::VlessMux(session) => session.send(target, payload).await,
            Self::VlessXudp(session) => session.send(target, payload).await,
            Self::VlessUdp(session) => session.send(payload).await,
            Self::Trojan(session) => session.send(target, payload).await,
            Self::Socks(session) => session.send(target, payload).await,
            Self::Vmess(session) => session.send(target, payload).await,
            Self::Shadowsocks2022(session) => session.send(target, payload).await,
            Self::Hysteria(session) => Ok(session.send(target, payload).await?),
            Self::Wireguard { session, requested } => {
                if target != requested {
                    return Err(xray_wireguard::Error::NoRoute.into());
                }
                Ok(session.send(payload).await?)
            }
            // A connected socket in the stack, as Xray's `tnet.Dial("udp")`.
            Self::Masque { session, requested } => {
                if target != requested {
                    return Err(xray_wireguard::Error::NoRoute.into());
                }
                session.send(payload).await
            }
        }
    }
    pub(crate) async fn recv(&self) -> Result<Datagram, CoreError> {
        match self {
            Self::VlessMux(session) => session.recv().await,
            Self::VlessXudp(session) => session.recv().await,
            Self::VlessUdp(session) => session.recv().await,
            Self::Trojan(session) => session.recv().await,
            Self::Socks(session) => session.recv().await,
            Self::Vmess(session) => session.recv().await,
            Self::Shadowsocks2022(session) => session.recv().await,
            Self::Hysteria(session) => {
                let packet = session.recv().await?;
                Ok(Datagram {
                    source: packet.source,
                    payload: packet.payload,
                })
            }
            Self::Wireguard { session, .. } => {
                let peer = session.peer_addr();
                Ok(Datagram {
                    source: Target::new(
                        RoutingTargetAddr::Ip(peer.ip()),
                        peer.port(),
                        RoutingNetwork::Udp,
                    ),
                    payload: session.recv().await?.to_vec(),
                })
            }
            Self::Masque { session, .. } => {
                let peer = session.peer_addr();
                Ok(Datagram {
                    source: Target::new(
                        RoutingTargetAddr::Ip(peer.ip()),
                        peer.port(),
                        RoutingNetwork::Udp,
                    ),
                    payload: session.recv().await?.to_vec(),
                })
            }
        }
    }
}

/// VLESS UDP in its length-prefixed framing, to the one target the stream
/// was opened for. Reads keep what they took, so a cancelled read loses no
/// datagram.
pub(crate) struct VlessUdpSession {
    target: Target,
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxedTransportStream>, Vec<u8>)>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxedTransportStream>>,
}

impl VlessUdpSession {
    pub(crate) fn new(stream: BoxedTransportStream, target: Target) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            target,
            reader: tokio::sync::Mutex::new((reader, Vec::new())),
            writer: tokio::sync::Mutex::new(writer),
        }
    }

    pub(super) async fn send(&self, payload: &[u8]) -> Result<(), CoreError> {
        let frame = xray_proxy::vless::encode_udp_packet(payload)?;
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    pub(super) async fn recv(&self) -> Result<Datagram, CoreError> {
        use tokio::io::AsyncReadExt;
        let mut guard = self.reader.lock().await;
        let (reader, pending) = &mut *guard;
        loop {
            if let [high, low, rest @ ..] = pending.as_slice() {
                let len = usize::from(u16::from_be_bytes([*high, *low]));
                if rest.len() >= len {
                    let payload = rest[..len].to_vec();
                    pending.drain(..2 + len);
                    return Ok(Datagram {
                        source: self.target.clone(),
                        payload,
                    });
                }
            }
            let mut chunk = [0; 4096];
            let read = reader.read(&mut chunk).await?;
            if read == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "VLESS UDP closed").into(),
                );
            }
            pending.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Logs a datagram dropped because its outbound path cannot carry it.
pub(crate) fn log_oversize_udp_datagram(
    logger: &crate::RuntimeLogger,
    inbound: &str,
    len: usize,
    max_payload: usize,
) {
    logger.debug(|| {
        format!("Debug udpOversizeDatagram inbound={inbound} len={len} pathMax={max_payload}")
    });
}

/// Shared flow loop; the inbound adapter owns shutdown/host-close cancellation.
/// A datagram larger than the session's path is dropped on its own, as a
/// router would, and handed to the adapter's `oversize` handler with the
/// joined destination it was for, if any.
///
/// A TUN full-cone leg's queue also brings the datagrams of the destinations
/// that joined it, each with its address, which it is dialed at: they go out
/// on this session, and `deliver` hears whether any did.
#[expect(
    clippy::too_many_arguments,
    reason = "shared relay carries optional TUN telemetry and inbound delivery"
)]
pub(crate) async fn relay_udp<O, OFut, F, Fut>(
    session: &Session,
    target: &Target,
    mut input: crate::udp_ingress::UdpIngress,
    first: bytes::Bytes,
    traffic: &crate::connection::ConnectionTraffic,
    idle: Duration,
    tun: Option<&xray_tun::TunEndpoint>,
    mut oversize: O,
    mut deliver: F,
) -> Result<(), CoreError>
where
    O: FnMut(Option<std::net::SocketAddr>, bytes::Bytes, usize) -> OFut,
    OFut: Future<Output = ()>,
    F: FnMut(bool, Target, bytes::Bytes) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    use crate::udp_ingress::Ingress;
    let max_payload = session.max_payload(target);
    let send = async |to: &Target,
                      joined: Option<std::net::SocketAddr>,
                      payload: &bytes::Bytes,
                      oversize: &mut O|
           -> Result<(), CoreError> {
        let max_payload = match joined {
            None => max_payload,
            Some(_) => session.max_payload(to),
        };
        if payload.len() > max_payload {
            oversize(joined, payload.clone(), max_payload).await;
            return Ok(());
        }
        session.send(to, payload).await.inspect_err(|_| {
            if let Some(tun) = tun {
                tun.record_udp_remote_write_error();
            }
        })?;
        if let Some(tun) = tun {
            tun.record_udp_remote_written(payload.len());
        }
        traffic.record_uplink(payload.len() as u64);
        Ok(())
    };
    // Whether a destination joined this session, on a TUN full-cone leg.
    let mut several = false;
    send(target, None, &first, &mut oversize).await?;
    let idle_deadline = tokio::time::sleep(idle);
    tokio::pin!(idle_deadline);
    loop {
        tokio::select! {
            _ = &mut idle_deadline => break,
            item = input.recv_tagged() => {
                let Some(item) = item else { break; };
                match item {
                    // A datagram a session refuses whatever carries it, an
                    // empty one, drops on a leg with several destinations;
                    // a flow's session fails on it, as before. Any other
                    // error is the carrier's and ends the leg.
                    Ingress::Own(payload) | Ingress::To(_, payload)
                        if several && payload.is_empty() => continue,
                    Ingress::Own(payload) => send(target, None, &payload, &mut oversize).await?,
                    // A joined destination is dialed at the app's own address.
                    Ingress::To(original, payload) => {
                        several = true;
                        let to = Target::new(
                            RoutingTargetAddr::Ip(original.ip()),
                            original.port(),
                            RoutingNetwork::Udp,
                        );
                        send(&to, Some(original), &payload, &mut oversize).await?;
                    }
                }
                idle_deadline.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            packet = session.recv() => {
                let packet = packet.inspect_err(|error| { if let Some(tun) = tun {
                    if matches!(error, CoreError::Hysteria(HysteriaError::Closed) | CoreError::Wireguard(xray_wireguard::Error::Closed)) { tun.record_udp_remote_closed(); } else { tun.record_udp_remote_read_error(); }
                } })?;
                if let Some(tun) = tun { tun.record_udp_remote_read(packet.payload.len()); }
                traffic.record_downlink(packet.payload.len() as u64);
                deliver(several, packet.source, bytes::Bytes::from(packet.payload)).await?;
                idle_deadline.as_mut().reset(tokio::time::Instant::now() + idle);
            }
        }
    }
    Ok(())
}
