//! Xray-core's `xicmpConnClient`: each packet goes out in an echo request
//! after the client's id, and echo replies bring the server's packets.
//!
//! Xray-core listens on one unconnected socket per family, bound to the
//! wildcard. Here each server address gets its own socket. On Apple systems
//! it is bound to the wildcard and left unconnected as well, and its reader
//! keeps the replies from its address: a Network Extension defuncts a
//! connected one ([`attach`]). Elsewhere it is connected to its address,
//! and replies come only from there, as Xray-core's Linux server makes them.
//!
//! On Apple systems a socket is also bound to an interface where the system
//! scopes the process's UDP sockets to one, as it does inside a Network
//! Extension, and moves with it; see [`scope`].
mod scope;

use super::{message, XicmpConfig, XicmpError};
use crate::SocketProtector;
use rand::{Rng, RngCore};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};

/// `finalmask.UDPSize`: the largest echo either side writes or reads.
pub(crate) const MAX_PACKET: usize = 4096;
/// What an echo adds before a packet: its header and the client's id.
const OVERHEAD: usize = message::HEADER_LEN + 8;
/// Packets read and not yet taken. Xray hands each over unbuffered, so a
/// reader waits; here it waits once this many are queued.
const RECEIVE_QUEUE: usize = 64;

/// A packet the client read and the address that sent it.
#[derive(Debug)]
pub(crate) struct Packet {
    pub(crate) data: Vec<u8>,
    pub(crate) from: SocketAddr,
}

/// One client: an id the server knows it by, the identifier its echoes
/// carry and a socket per server address. Dropping it stops its readers
/// and closes its sockets.
pub struct XicmpClient {
    shared: Arc<Shared>,
    received: Mutex<mpsc::Receiver<Packet>>,
    tasks: Vec<JoinHandle<()>>,
    /// Hands packets to the client as its readers would.
    #[cfg(test)]
    pub(crate) inject: mpsc::Sender<Packet>,
}

impl std::fmt::Debug for XicmpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XicmpClient")
            .field("addresses", &self.shared.addresses)
            .field("dgram", &self.shared.dgram)
            .finish_non_exhaustive()
    }
}

struct Shared {
    /// The addresses packets are drawn among, duplicates kept, as Xray-core
    /// draws among `ips`.
    addresses: Vec<IpAddr>,
    /// The socket of each distinct address.
    sockets: Vec<Socket>,
    /// Protects the sockets that ask the system where to scope one.
    protector: Option<Arc<dyn SocketProtector>>,
    client_id: [u8; 8],
    id: u16,
    seq: Mutex<u16>,
    dgram: bool,
}

/// One server address's socket, whether it is connected to the address,
/// and the interface it leaves through.
struct Socket {
    address: IpAddr,
    socket: std::net::UdpSocket,
    /// A clone of `socket` registered with Tokio for reads and writable sends.
    io: UdpSocket,
    connected: bool,
    scope: scope::Scope,
}

impl Socket {
    fn send_echo(&self, echo: &[u8], track_pressure: bool) -> io::Result<usize> {
        let send = || {
            if self.connected {
                self.socket.send(echo)
            } else {
                self.socket.send_to(echo, SocketAddr::new(self.address, 0))
            }
        };
        // Try the system first, even before Tokio gets its first writable
        // event. On EAGAIN retry through the registered duplicate so Tokio
        // can clear stale readiness before the carrier waits for space.
        match send() {
            Err(error) if track_pressure && error.kind() == io::ErrorKind::WouldBlock => {
                self.io.try_io(tokio::io::Interest::WRITABLE, send)
            }
            result => result,
        }
    }
}

/// Sends on the drawn socket, and on the others only while it has no room
/// and the caller can wait for some.
///
/// The drawn socket's result is the caller's, as it is when there is one
/// address. A spare is only a way around the wait, so its failure is not
/// reported as the drawn socket's: quinn ends a connection on any send error
/// but `WouldBlock`. The packet is then lost, as every packet that met a full
/// socket was before sends could wait. It cannot wait here: a spare that
/// fails outright stays writable to Tokio, so [`XicmpClient::writable`] would
/// return at once and the carrier would retry without yielding. `WouldBlock`
/// is therefore reported only when every socket reported it.
fn send_on_drawn_or_spare<'a, S: 'a>(
    drawn: &'a S,
    spares: impl Iterator<Item = &'a S>,
    can_wait: bool,
    mut send: impl FnMut(&'a S) -> io::Result<()>,
) -> io::Result<()> {
    match send(drawn) {
        Err(error) if can_wait && error.kind() == io::ErrorKind::WouldBlock => {}
        result => return result,
    }
    let mut every_socket_is_full = true;
    for spare in spares {
        match send(spare) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => every_socket_is_full = false,
        }
    }
    if every_socket_is_full {
        Err(io::ErrorKind::WouldBlock.into())
    } else {
        Ok(())
    }
}

impl XicmpClient {
    /// Opens a socket to every address `config` lists, or to `destination`
    /// when it lists none, each protected before it connects.
    pub async fn connect(
        config: &XicmpConfig,
        destination: IpAddr,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, XicmpError> {
        let addresses: Vec<IpAddr> = if config.ips.is_empty() {
            vec![destination.to_canonical()]
        } else {
            config.ips.iter().map(IpAddr::to_canonical).collect()
        };
        let mut sockets: Vec<Socket> = Vec::new();
        for &address in &addresses {
            if sockets.iter().any(|socket| socket.address == address) {
                continue;
            }
            let (socket, scope, connected) = open(address, config.dgram, protector.as_deref())?;
            let io = socket
                .try_clone()
                .and_then(UdpSocket::from_std)
                .map_err(XicmpError::Socket)?;
            sockets.push(Socket {
                address,
                socket,
                io,
                connected,
                scope,
            });
        }
        let mut client_id = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut client_id);
        let shared = Arc::new(Shared {
            addresses,
            sockets,
            protector,
            client_id,
            id: rand::thread_rng().gen(),
            seq: Mutex::new(1),
            dgram: config.dgram,
        });
        let (sender, received) = mpsc::channel(RECEIVE_QUEUE);
        let tasks = (0..shared.sockets.len())
            .map(|index| tokio::spawn(read(shared.clone(), index, sender.clone())))
            .collect();
        Ok(Self {
            shared,
            received: Mutex::new(received),
            tasks,
            #[cfg(test)]
            inject: sender,
        })
    }

    /// One nonblocking write for mKCP, which handles `WouldBlock` as loss.
    pub(crate) fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.send_packet(packet, false)
    }

    /// The carrier can retry when any socket becomes writable. Only report
    /// backpressure after trying all the alternatives to the drawn address.
    pub(super) fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        self.send_packet(packet, true)
    }

    fn send_packet(&self, packet: &[u8], retry: bool) -> io::Result<()> {
        if packet.len() + OVERHEAD > MAX_PACKET {
            return Ok(());
        }
        let seq = {
            let mut seq = self.shared.seq.lock().unwrap_or_else(|e| e.into_inner());
            let current = *seq;
            *seq = seq.wrapping_add(1);
            current
        };
        let addresses = &self.shared.addresses;
        let address = addresses[rand::thread_rng().gen_range(0..addresses.len())];
        let sockets = &self.shared.sockets;
        let chosen = sockets
            .iter()
            .find(|socket| socket.address == address)
            .expect("an ICMP socket for each configured address");
        let alternatives = sockets.iter().filter(|socket| socket.address != address);
        let mut data = Vec::with_capacity(8 + packet.len());
        data.extend_from_slice(&self.shared.client_id);
        data.extend_from_slice(packet);
        send_on_drawn_or_spare(chosen, alternatives, retry, |socket| {
            socket.scope.refresh(
                &socket.socket,
                socket.address,
                self.shared.protector.as_deref(),
            );
            let kind = if socket.address.is_ipv4() {
                message::ECHO_REQUEST_V4
            } else {
                message::ECHO_REQUEST_V6
            };
            let echo = message::echo(kind, self.shared.id, seq, &data);
            match socket.send_echo(&echo, retry)? {
                sent if sent == echo.len() => Ok(()),
                _ => Err(io::ErrorKind::WriteZero.into()),
            }
        })
    }

    /// Waits on Tokio's per-future registrations so simultaneous pollers
    /// can wait for the same socket without replacing each other's wakers.
    pub(super) async fn writable(&self) -> io::Result<()> {
        let sockets = &self.shared.sockets;
        if sockets.len() == 1 {
            return sockets[0].io.writable().await;
        }
        let waits = sockets.iter().map(|socket| Box::pin(socket.io.writable()));
        futures_util::future::select_ok(waits).await.map(|_| ())
    }

    pub(crate) async fn recv(&self) -> Option<Packet> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    pub(crate) fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Option<Packet>> {
        self.received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .poll_recv(cx)
    }

    pub(crate) fn try_recv(&self) -> Option<Packet> {
        self.received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_recv()
            .ok()
    }
}

impl Drop for XicmpClient {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// A nonblocking ICMP socket for `address`'s family, the interface it
/// leaves through, and whether it is connected to `address` ([`attach`]).
/// On Apple systems an IPv4 datagram socket returns the IP header unless
/// told not to, which Go's `icmp.ListenPacket` does.
fn open(
    address: IpAddr,
    dgram: bool,
    protector: Option<&dyn SocketProtector>,
) -> Result<(std::net::UdpSocket, scope::Scope, bool), XicmpError> {
    use socket2::{Domain, Protocol, Socket, Type};
    let (domain, protocol) = if address.is_ipv4() {
        (Domain::IPV4, Protocol::ICMPV4)
    } else {
        (Domain::IPV6, Protocol::ICMPV6)
    };
    let kind = if dgram { Type::DGRAM } else { Type::RAW };
    let socket = Socket::new(domain, kind, Some(protocol)).map_err(XicmpError::Socket)?;
    #[cfg(target_vendor = "apple")]
    if dgram && address.is_ipv4() {
        strip_header(&socket).map_err(XicmpError::Socket)?;
    }
    let socket: std::net::UdpSocket = socket.into();
    crate::protect_std_udp_socket(&socket, protector).map_err(XicmpError::Protection)?;
    let scope = scope::Scope::open(&socket, address, protector).map_err(XicmpError::Socket)?;
    let connected = attach(&socket, address).map_err(XicmpError::Socket)?;
    socket.set_nonblocking(true).map_err(XicmpError::Socket)?;
    Ok((socket, scope, connected))
}

/// Readies `socket` to reach `address`: bound to the wildcard and left
/// unconnected on Apple systems, connected elsewhere. Returns whether it is
/// connected.
///
/// XNU's `rip_connect` records only the peer of an ICMP socket and leaves
/// its local address empty, where connecting a UDP socket fills it in.
/// Inside a Network Extension a flow with no local address matches the
/// tunnel's policy, and when NECP evaluates a connected socket again and
/// finds a drop or another interface's tunnel, it defuncts the socket
/// (`necp_socket_find_policy_match`): every later send fails with `EPIPE`
/// and every read with `ENOTCONN`. On an iPhone that took each socket
/// dialed while the tunnel came up, the first connection's among them,
/// after one echo request (the 0.10.0 device campaign). NECP never defuncts
/// an unconnected socket so, and checks each of its packets with the source
/// address it leaves from; there both an unconnected socket and one bound
/// to the interface's address kept sending and reading. Binding to the
/// wildcard also has the system scope it, as it scopes UDP sockets when
/// they bind. Where the bind is refused, as Apple's forum once reported
/// inside a Network Extension, the socket is connected as before.
fn attach(socket: &std::net::UdpSocket, address: IpAddr) -> io::Result<bool> {
    #[cfg(target_vendor = "apple")]
    {
        let wildcard = if address.is_ipv4() {
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        };
        if socket2::SockRef::from(socket)
            .bind(&wildcard.into())
            .is_ok()
        {
            return Ok(false);
        }
    }
    socket.connect(SocketAddr::new(address, 0))?;
    Ok(true)
}

/// `IP_STRIPHDR`, Darwin's option to read an ICMP datagram socket without
/// the IP header.
#[cfg(target_vendor = "apple")]
fn strip_header(socket: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    const IP_STRIPHDR: libc::c_int = 0x17;
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is open for the call, and the option value is
    // a live c_int of the length passed.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            IP_STRIPHDR,
            std::ptr::addr_of!(on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `recv4` and `recv6`: echo replies from `address`, with this client's
/// identifier where the socket keeps it, whose data does not start with the
/// client's id, which the server's own system echoes back. An unconnected
/// socket reads every reply the system gets and keeps those from `address`,
/// all a connected one would get; Xray-core's hands on a reply from any
/// address with that address. A read error stops the reader, as it stops
/// Xray-core's.
async fn read(shared: Arc<Shared>, index: usize, sender: mpsc::Sender<Packet>) {
    let Socket {
        address,
        connected,
        io: socket,
        ..
    } = &shared.sockets[index];
    let mut buf = vec![0u8; MAX_PACKET];
    let v6 = address.is_ipv6();
    loop {
        let length = if *connected {
            match socket.recv(&mut buf).await {
                Ok(length) => length,
                Err(_) => return,
            }
        } else {
            match socket.recv_from(&mut buf).await {
                Ok((length, from)) if from.ip().to_canonical() == *address => length,
                Ok(_) => continue,
                Err(_) => return,
            }
        };
        let Some(data) = accept(&buf[..length], v6, &shared) else {
            continue;
        };
        let packet = Packet {
            data: data.to_vec(),
            from: SocketAddr::new(*address, 0),
        };
        if sender.send(packet).await.is_err() {
            return;
        }
    }
}

/// What a reader keeps of a message: the echo reply's data.
fn accept<'a>(message: &'a [u8], v6: bool, shared: &Shared) -> Option<&'a [u8]> {
    accept_echo(
        message,
        v6,
        shared.dgram,
        own_identifier(shared.dgram),
        shared.id,
        &shared.client_id,
    )
}

/// Whether replies to this socket carry the identifier the client wrote,
/// for it to tell them from other sockets'. A raw socket's do. A Linux
/// datagram socket writes its own and gets only the replies with it; an
/// Apple one keeps the client's and gets every reply from its address, so
/// two connections to one server would read each other's, as Xray-core's
/// datagram sockets do there.
fn own_identifier(dgram: bool) -> bool {
    !dgram || cfg!(target_vendor = "apple")
}

pub(super) fn accept_echo<'a>(
    message: &'a [u8],
    v6: bool,
    dgram: bool,
    check_id: bool,
    id: u16,
    client_id: &[u8; 8],
) -> Option<&'a [u8]> {
    // Go strips the header a raw IPv4 socket returns.
    let message = if !v6 && !dgram {
        message::strip_ipv4_header(message)
    } else {
        message
    };
    let echo = message::parse_echo(message, v6)?;
    let reply = if v6 {
        message::ECHO_REPLY_V6
    } else {
        message::ECHO_REPLY_V4
    };
    if echo.kind != reply || (check_id && echo.id != id) {
        return None;
    }
    if echo.data.len() > 8 && echo.data[..8] == client_id[..] {
        return None;
    }
    Some(echo.data)
}

#[cfg(test)]
mod tests;
