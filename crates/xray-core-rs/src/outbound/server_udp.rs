//! The sockets an outbound sends its server datagrams on, beside its stream:
//! Shadowsocks' native UDP and a SOCKS UDP association's relay.
use std::io;

use tokio::net::UdpSocket;
use xray_transport::TransportDialer;

use crate::CoreError;

/// The only way to such a socket. Under a `dialerProxy` chain the datagrams
/// would leave beside the hops, so a chained dialer gets none.
pub(super) struct ServerUdp<'a>(&'a TransportDialer);

impl<'a> ServerUdp<'a> {
    /// Fails, before any lookup or socket, when `dialer` reaches servers
    /// through another outbound; `label` names the datagrams refused.
    pub(super) fn new(dialer: &'a TransportDialer, label: &'static str) -> Result<Self, CoreError> {
        if dialer.carries_tcp_through_outbound() {
            return Err(CoreError::UnsupportedOutboundProxyNetwork(label));
        }
        Ok(Self(dialer))
    }

    /// A socket of the family, unconnected, protected as the dialer's are.
    pub(super) fn bind(&self, ipv4: bool) -> io::Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind(if ipv4 { "0.0.0.0:0" } else { "[::]:0" })?;
        xray_transport::protect_std_udp_socket(&socket, self.0.socket_protector())
            .map_err(io::Error::other)?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    }
}
