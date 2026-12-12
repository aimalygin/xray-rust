//! Shared bounded datagram relay for connection-oriented UDP outbounds.
use super::*;
use xray_transport::hysteria::{HysteriaError, HysteriaUdpSession};
use xray_wireguard::UdpSendOutcome;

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
            // SOCKS has a relay frame limit. Hysteria fragments across QUIC datagrams.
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
    pub(crate) async fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<UdpSendOutcome, CoreError> {
        match self {
            Self::VlessMux(session) => session.send(target, payload).await,
            Self::VlessXudp(session) => session.send(target, payload).await,
            Self::VlessUdp(session) => session.send(payload).await,
            Self::Trojan(session) => session.send(target, payload).await,
            Self::Socks(session) => return session.send(target, payload).await,
            Self::Vmess(session) => session.send(target, payload).await,
            Self::Shadowsocks2022(session) => return session.send(target, payload).await,
            Self::Hysteria(session) => Ok(session.send(target, payload).await?),
            Self::Wireguard { session, requested } => {
                if target != requested {
                    return Err(xray_wireguard::Error::NoRoute.into());
                }
                return Ok(session.send_with_outcome(payload).await?);
            }
            // A connected socket in the stack, as Xray's `tnet.Dial("udp")`.
            Self::Masque { session, requested } => {
                if target != requested {
                    return Err(xray_wireguard::Error::NoRoute.into());
                }
                return session.send(payload).await;
            }
        }?;
        Ok(UdpSendOutcome::Accepted)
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
    shared_leg: bool,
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
        let outcome = session.send(to, payload).await;
        match &outcome {
            Ok(UdpSendOutcome::Accepted) => {
                if let Some(tun) = tun {
                    tun.record_udp_remote_written(payload.len());
                }
                traffic.record_uplink(payload.len() as u64);
            }
            Ok(UdpSendOutcome::DroppedFull) | Err(_) => {
                if let Some(tun) = tun {
                    tun.record_udp_remote_write_error();
                }
            }
        }
        // A full tunnel queue costs one datagram. Only a transport
        // failure ends the relay.
        outcome.map(|_| ())
    };
    // A destination can already have joined before its first tagged packet
    // reaches this loop. An empty XUDP frame would close the entire session.
    let drop_empty_before_join =
        shared_leg && matches!(session, Session::Vmess(vmess::UdpSession::Xudp(_)));
    let mut several = false;
    if !(drop_empty_before_join && first.is_empty()) {
        send(target, None, &first, &mut oversize).await?;
    }
    let idle_deadline = tokio::time::sleep(idle);
    tokio::pin!(idle_deadline);
    loop {
        tokio::select! {
            _ = &mut idle_deadline => break,
            item = input.recv_tagged() => {
                let Some(item) = item else { break; };
                match item {
                    Ingress::Own(payload) | Ingress::To(_, _, payload)
                        if payload.is_empty() && (several || drop_empty_before_join) =>
                    {
                        continue;
                    },
                    Ingress::Own(payload) => send(target, None, &payload, &mut oversize).await?,
                    // A joined destination is dialed at the app's own address.
                    Ingress::To(original, _, payload) => {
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::sync::mpsc;
    use xray_proxy::mux::{self, Status};
    use xray_routing::{Network, Target, TargetAddr};

    use super::super::{vmess, xudp};
    use super::{relay_udp, Session, VlessUdpSession};
    use crate::connection::ConnectionTraffic;
    use crate::udp_ingress::{Ingress, QueuedBytes, QueuedDatagram, UdpIngress};
    use crate::CoreError;

    fn ingress(items: impl IntoIterator<Item = Ingress>) -> UdpIngress {
        let counted = Arc::new(QueuedBytes::new(Arc::new(AtomicUsize::new(0))));
        let (tx, rx) = mpsc::channel(8);
        for item in items {
            let packet = match item {
                Ingress::Own(payload) => QueuedDatagram::new(payload, counted.clone()),
                Ingress::To(addr, generation, payload) => {
                    QueuedDatagram::to(addr, generation, &payload, counted.clone())
                }
            };
            tx.try_send(packet).unwrap();
        }
        rx.into()
    }

    async fn relay_and_read(
        session: Session,
        mut peer: DuplexStream,
        target: &Target,
        first: Bytes,
        input: UdpIngress,
        shared: bool,
    ) -> (Result<(), CoreError>, Vec<u8>) {
        let result = relay_udp(
            &session,
            target,
            input,
            first,
            &ConnectionTraffic::default(),
            Duration::from_secs(2),
            None,
            shared,
            |_, _, _| async {},
            |_, _, _| async { Ok(()) },
        )
        .await;
        drop(session);
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        (result, wire)
    }

    fn xudp(target: &Target) -> (Session, DuplexStream) {
        let (stream, peer) = tokio::io::duplex(8192);
        (
            Session::Vmess(vmess::UdpSession::Xudp(xudp::Session::new(
                Box::new(stream),
                target.clone(),
                [9; 8],
            ))),
            peer,
        )
    }

    #[tokio::test]
    async fn tunnel_queue_drops_skip_udp_relay_upload_accounting() {
        use std::sync::atomic::Ordering;
        use xray_tun::{TunConfig, TunEndpoint};
        use xray_wireguard::{Netstack, UdpSendOutcome};

        tokio::time::timeout(Duration::from_secs(3), async {
            let (stack, mut packets) =
                Netstack::start(vec!["10.66.0.2".parse().unwrap()], 1280).unwrap();
            let remote: SocketAddr = "192.0.2.10:5353".parse().unwrap();
            let socket = stack.open_udp(remote).await.unwrap();
            let mut queued = 0;
            while socket.send_with_outcome(b"x").await.unwrap() == UdpSendOutcome::Accepted {
                queued += 1;
            }

            let target = Target::new(TargetAddr::Ip(remote.ip()), remote.port(), Network::Udp);
            let session = Session::Wireguard {
                session: socket,
                requested: target.clone(),
            };
            let tun = TunEndpoint::new(TunConfig {
                mtu: 1500,
                queue_depth: 8,
            });
            let traffic = ConnectionTraffic::default();
            let relay = async |first: Bytes, input: UdpIngress, endpoint: Option<&TunEndpoint>| {
                relay_udp(
                    &session,
                    &target,
                    input,
                    first,
                    &traffic,
                    Duration::from_secs(2),
                    endpoint,
                    false,
                    |_, _, _| async {},
                    |_, _, _| async { Ok(()) },
                )
                .await
                .unwrap();
            };

            relay(
                Bytes::from_static(b"first"),
                ingress([Ingress::Own(Bytes::from_static(b"second"))]),
                Some(&tun),
            )
            .await;
            relay(Bytes::from_static(b"socks"), ingress([]), None).await;
            let stats = tun.stats().await;
            assert_eq!(stats.udp_remote_write_errors, 2);
            assert_eq!(stats.udp_remote_written_bytes, 0);
            assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), 0);

            for _ in 0..queued {
                packets.outgoing.recv().await.unwrap();
            }
            relay(Bytes::from_static(b"ok"), ingress([]), Some(&tun)).await;
            let stats = tun.stats().await;
            assert_eq!(stats.udp_remote_write_errors, 2);
            assert_eq!(stats.udp_remote_written_bytes, 2);
            assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), 2);
            stack.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vmess_xudp_shared_empty_datagrams_keep_the_leg() {
        let owner = Target::new(
            TargetAddr::Ip("203.0.113.10".parse().unwrap()),
            2408,
            Network::Udp,
        );
        let joined: SocketAddr = "198.51.100.8:5353".parse().unwrap();
        let (session, peer) = xudp(&owner);
        let input = ingress([
            Ingress::Own(Bytes::new()),
            Ingress::To(joined, 1, Bytes::new()),
            Ingress::To(joined, 1, Bytes::from_static(b"joined")),
            Ingress::Own(Bytes::from_static(b"owner")),
        ]);
        let (result, wire) = relay_and_read(session, peer, &owner, Bytes::new(), input, true).await;
        result.unwrap();
        let mut rest = wire.as_slice();
        let joined_target = Target::new(TargetAddr::Ip(joined.ip()), joined.port(), Network::Udp);
        for (status, target, payload) in [
            (Status::New, joined_target, b"joined".as_slice()),
            (Status::Keep, owner, b"owner".as_slice()),
        ] {
            let (frame, length) = mux::decode(rest).unwrap().unwrap();
            assert_eq!(frame.status, status);
            assert_eq!(frame.target, Some(target));
            assert_eq!(frame.payload, Some(payload));
            rest = &rest[length..];
        }
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn vmess_xudp_independent_empty_and_vless_empty_keep_their_semantics() {
        let owner = Target::new(
            TargetAddr::Ip("203.0.113.10".parse().unwrap()),
            2408,
            Network::Udp,
        );
        let (session, peer) = xudp(&owner);
        let (result, wire) =
            relay_and_read(session, peer, &owner, Bytes::new(), ingress([]), false).await;
        assert!(
            matches!(result, Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput)
        );
        assert!(wire.is_empty());

        let (stream, peer) = tokio::io::duplex(8192);
        let session = Session::VlessUdp(VlessUdpSession::new(Box::new(stream), owner.clone()));
        let (result, wire) =
            relay_and_read(session, peer, &owner, Bytes::new(), ingress([]), true).await;
        result.unwrap();
        assert_eq!(wire, [0, 0]);
    }
}
