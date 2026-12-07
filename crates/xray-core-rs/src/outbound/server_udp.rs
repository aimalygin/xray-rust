//! The path an outbound sends its server datagrams on, beside its stream:
//! Shadowsocks' native UDP and a SOCKS UDP association's relay. Unchained,
//! a socket of its own; under `dialerProxy`, the hop's UDP to that server.
use std::io;

use tokio::net::UdpSocket;
use xray_transport::TransportDialer;

use super::{datagram, CachedOutboundError, InboundSource, Target, UdpOutbound};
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
        })
    }
}

/// The hop's UDP flow to the outer server. Every datagram on it is the
/// outer outbound's, whatever source the hop reports for it.
pub(crate) struct HopDatagrams {
    session: datagram::Session,
    server: Target,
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

    /// The next datagram, in the buffer the hop's session hands out.
    pub(super) async fn recv(&self) -> Result<Vec<u8>, CoreError> {
        let datagram = match &self.session {
            datagram::Session::VlessMux(hop) => hop.recv().await,
            datagram::Session::VlessXudp(hop) => hop.recv().await,
            datagram::Session::VlessUdp(hop) => hop.recv().await,
            datagram::Session::Trojan(hop) => hop.recv().await,
            datagram::Session::Vmess(hop) => hop.recv().await,
            hop => Box::pin(hop.recv()).await,
        };
        Ok(datagram?.payload)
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
