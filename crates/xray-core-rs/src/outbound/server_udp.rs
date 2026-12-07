//! The path an outbound sends its server datagrams on, beside its stream:
//! Shadowsocks' native UDP and a SOCKS UDP association's relay. Unchained,
//! a socket of its own; under `dialerProxy`, the hop's UDP to that server.
use std::io;

use tokio::net::UdpSocket;
use xray_transport::TransportDialer;

use super::{datagram, CachedOutboundError, InboundSource, RoutingTargetAddr, Target, UdpOutbound};
use crate::{CoreError, DnsResolver};

/// What [`UdpOutbound::into_flow`] attaches to a chain's dialer when the
/// outbound sends its datagrams beside its stream: the hop's UDP outbound,
/// or why the hop cannot carry them, and the dialer the hop opens with.
pub(super) struct DatagramHop {
    pub(super) hop: Result<UdpOutbound, CachedOutboundError>,
    pub(super) dialer: TransportDialer,
    pub(super) source: Option<InboundSource>,
}

/// The only way to a server datagram path.
pub(super) enum ServerUdp<'a> {
    Socket(&'a TransportDialer),
    Hop(&'a DatagramHop),
}

impl<'a> ServerUdp<'a> {
    /// Before any lookup or socket: a socket's dialer unchained, the hop
    /// under `dialerProxy`, or the refusal of a hop that cannot carry UDP;
    /// `label` names the datagrams a chain without a hop refuses.
    pub(super) fn new(dialer: &'a TransportDialer, label: &'static str) -> Result<Self, CoreError> {
        if !dialer.carries_tcp_through_outbound() {
            return Ok(Self::Socket(dialer));
        }
        match dialer
            .datagram_hop()
            .and_then(|hop| hop.downcast_ref::<DatagramHop>())
        {
            Some(DatagramHop {
                hop: Err(error), ..
            }) => Err(error.clone().into_core_error()),
            Some(hop) => Ok(Self::Hop(hop)),
            None => Err(CoreError::UnsupportedOutboundProxyNetwork(label)),
        }
    }

    /// A socket of the family, unconnected, protected as the dialer's are.
    pub(super) fn bind(&self, ipv4: bool) -> io::Result<UdpSocket> {
        let Self::Socket(dialer) = self else {
            return Err(io::Error::other(
                "a dialerProxy hop carries these datagrams",
            ));
        };
        let socket = std::net::UdpSocket::bind(if ipv4 { "0.0.0.0:0" } else { "[::]:0" })?;
        xray_transport::protect_std_udp_socket(&socket, dialer.socket_protector())
            .map_err(io::Error::other)?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    }
}

impl DatagramHop {
    /// The hop's UDP flow to `server`, opened as a flow of the hop's own
    /// outbound, through its own chain, with the outer flow's XUDP global ID.
    pub(super) async fn open(
        &self,
        server: &Target,
        resolver: &dyn DnsResolver,
        global_id: [u8; 8],
    ) -> Result<HopDatagrams, CoreError> {
        let hop = self
            .hop
            .clone()
            .map_err(CachedOutboundError::into_core_error)?;
        let (hop, chained) = Box::pin(hop.into_flow(resolver, &self.dialer, self.source)).await?;
        let dialer = chained.as_ref().unwrap_or(&self.dialer);
        let session = match &hop {
            // VLESS native UDP has no datagram session of its own elsewhere:
            // the inbound bridges relay it. Its stream, framed, is one.
            UdpOutbound::Vless(vless) if !vless.udp_uses_mux(server) => {
                let (stream, framing) =
                    Box::pin(super::open_vless_udp_stream_with_resolver_and_dialer(
                        vless, server, resolver, dialer,
                    ))
                    .await?;
                match framing {
                    super::VlessUdpFraming::Xudp => datagram::Session::VlessXudp(
                        super::xudp::Session::new(stream, server.clone(), global_id),
                    ),
                    super::VlessUdpFraming::LengthPrefixed => datagram::Session::VlessUdp(
                        datagram::VlessUdpSession::new(stream, server.clone()),
                    ),
                }
            }
            hop => {
                Box::pin(datagram::open(
                    hop, server, resolver, resolver, dialer, global_id,
                ))
                .await?
            }
        };
        Ok(HopDatagrams {
            session,
            server: server.clone(),
            replies_from: std::sync::OnceLock::new(),
        })
    }
}

/// The hop's UDP flow to the outer server. Replies are taken as a socket
/// connected to that server takes them: from the server's address when it
/// is an IP, else from the address the first reply came from, which the hop
/// looked the name up to. A hop that reports no source reports the server.
pub(crate) struct HopDatagrams {
    session: datagram::Session,
    server: Target,
    replies_from: std::sync::OnceLock<(std::net::IpAddr, u16)>,
}

impl HopDatagrams {
    /// A hop that rides a stream is called directly. A Shadowsocks or SOCKS
    /// hop may itself go through a hop, so its call is boxed: the futures
    /// would otherwise contain themselves.
    pub(super) async fn send(&self, datagram: &[u8]) -> Result<(), CoreError> {
        let server = &self.server;
        match &self.session {
            datagram::Session::VlessMux(hop) => hop.send(server, datagram).await,
            datagram::Session::VlessXudp(hop) => hop.send(server, datagram).await,
            datagram::Session::VlessUdp(hop) => hop.send(datagram).await,
            datagram::Session::Trojan(hop) => hop.send(server, datagram).await,
            datagram::Session::Vmess(hop) => hop.send(server, datagram).await,
            hop => Box::pin(hop.send(server, datagram)).await,
        }
    }

    /// The next datagram from the server, in the buffer the hop's session
    /// hands out; replies from anyone else are dropped.
    pub(super) async fn recv(&self) -> Result<Vec<u8>, CoreError> {
        loop {
            let datagram = self.recv_any().await?;
            if self.is_the_servers(&datagram.source) {
                return Ok(datagram.payload);
            }
        }
    }

    async fn recv_any(&self) -> Result<datagram::Datagram, CoreError> {
        match &self.session {
            datagram::Session::VlessMux(hop) => hop.recv().await,
            datagram::Session::VlessXudp(hop) => hop.recv().await,
            datagram::Session::VlessUdp(hop) => hop.recv().await,
            datagram::Session::Trojan(hop) => hop.recv().await,
            datagram::Session::Vmess(hop) => hop.recv().await,
            hop => Box::pin(hop.recv()).await,
        }
    }

    /// Whether a reply from `source` is the server's.
    fn is_the_servers(&self, source: &Target) -> bool {
        let address = |target: &Target| match &target.addr {
            RoutingTargetAddr::Ip(ip) => Some((ip.to_canonical(), target.port)),
            RoutingTargetAddr::Domain(_) => None,
        };
        let expected = match address(&self.server) {
            Some(server) => server,
            // A hop that reports no source echoes the name it was given.
            None if source == &self.server => return true,
            None => match address(source) {
                Some(first) => *self.replies_from.get_or_init(|| first),
                None => return false,
            },
        };
        address(source) == Some(expected)
    }

    /// The largest datagram the hop carries whole.
    pub(super) fn max_datagram(&self) -> usize {
        self.session.max_payload(&self.server)
    }
}

/// Where a server datagram path leads: the outbound's own socket, or the hop.
pub(crate) enum DatagramPath {
    Socket(UdpSocket),
    Hop(Box<HopDatagrams>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use xray_routing::Network;

    fn target(addr: RoutingTargetAddr, port: u16) -> Target {
        Target::new(addr, port, Network::Udp)
    }

    fn ip(last: u8, port: u16) -> Target {
        target(RoutingTargetAddr::Ip([192, 0, 2, last].into()), port)
    }

    /// A Trojan hop's flow to `server`, and the far end that writes its
    /// replies, each with the source the hop server reports.
    fn hop(server: Target) -> (HopDatagrams, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let session = super::super::trojan::UdpSession::Native(
            super::super::trojan::NativeUdpSession::new(Box::new(near)),
        );
        (
            HopDatagrams {
                session: datagram::Session::Trojan(session),
                server,
                replies_from: std::sync::OnceLock::new(),
            },
            far,
        )
    }

    async fn reply(far: &mut tokio::io::DuplexStream, source: Target, payload: &[u8]) {
        let packet = xray_proxy::trojan::encode_udp_packet(&xray_proxy::trojan::UdpPacket {
            target: source,
            payload,
        })
        .unwrap();
        far.write_all(&packet).await.unwrap();
    }

    /// The server is an IP: only replies from that address and port count.
    #[tokio::test]
    async fn replies_to_an_ip_server_come_from_it_alone() {
        let (hop, mut far) = hop(ip(10, 1080));
        reply(&mut far, ip(66, 1080), b"injected").await;
        reply(&mut far, ip(10, 2000), b"other port").await;
        reply(&mut far, ip(10, 1080), b"relay").await;
        assert_eq!(hop.recv().await.unwrap(), b"relay");
    }

    /// The server is a name the hop looks up: the first reply's address is
    /// the server's from then on.
    #[tokio::test]
    async fn replies_to_a_named_server_are_pinned_to_the_first() {
        let named = target(RoutingTargetAddr::Domain("server.test".into()), 8388);
        let (hop, mut far) = hop(named);
        reply(&mut far, ip(10, 8388), b"first").await;
        reply(&mut far, ip(66, 8388), b"injected").await;
        reply(&mut far, ip(10, 8388), b"second").await;
        assert_eq!(hop.recv().await.unwrap(), b"first");
        assert_eq!(hop.recv().await.unwrap(), b"second");
    }
}
