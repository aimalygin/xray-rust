use crate::bridge::Bridge;
use crate::{io as transport, stack};
use crate::{Config, FlowLimits};
use bytes::Bytes;
use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot, watch, Mutex, Notify, OwnedSemaphorePermit, Semaphore},
};
use xray_transport::{SocketProtector, TransportStream};

// Match the normal mobile TUN UDP budget. A TUN cannot observe a caller closing
// a UDP socket, so one-shot requests retain slots until the 60-second idle
// timeout. Sixteen slots caused ordinary source-port churn to reject new flows.
// The semaphore allocates no per-slot packet storage: sockets and their bounded
// queues are allocated only on open, and lower TUN profile budgets still apply.
pub(crate) const UDP_LIMIT: usize = 512;
pub(crate) const PACKET_QUEUE: usize = 8;
pub(crate) const IP_PACKET_QUEUE: usize = 32;
pub(crate) const COMMAND_QUEUE: usize = 32;
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a TCP flow waits for a place when every one is taken. It ends
/// well inside the deadlines around an open, the outbound's ten seconds and
/// the inbound's handshake timeout (ten by default), which start earlier: a
/// wait that runs out is `Busy`, not the caller's timeout. It is short
/// because a waiting TUN flow holds one of the TUN's pending-open permits,
/// which every outbound shares. A place held by an idle connection is not
/// taken back, so waiting helps a burst of short flows, not a stack whose
/// places idle connections hold.
pub(crate) const TCP_SLOT_WAIT: Duration = Duration::from_secs(3);
const _: () = assert!(TCP_SLOT_WAIT.as_millis() < OPEN_TIMEOUT.as_millis());
/// How long a stopping client gives its TCP flows' resets at most, from the
/// stop to the last of them on the carrier, before the device stops. Reading
/// the sessions and encrypting and sending one RST per flow takes well under
/// a millisecond for 64 flows on a laptop; the rest is room for a slow phone
/// and a busy runtime. It is short beside the seconds a mobile platform
/// gives a tunnel to stop, and nothing in it waits for the network: a reset
/// that is not out by then is dropped.
pub(crate) const RESET_GRACE: Duration = Duration::from_millis(250);
/// A session older than this may expire before its resets are encrypted, and
/// a packet with no session starts a handshake: WireGuard's keys are good for
/// 180 s (`REJECT_AFTER_TIME`), and ten seconds is the margin.
const RESET_SESSION_AGE: Duration = Duration::from_secs(170);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or unsupported WireGuard configuration")]
    Configuration,
    #[error("WireGuard client is closed")]
    Closed,
    /// No flow slot: every UDP one is taken, or every TCP one is and the
    /// queue for them is full or was waited in for its three seconds.
    #[error("WireGuard flow budget exhausted")]
    Busy,
    #[error("WireGuard destination is outside allowed IPs or has no local address")]
    NoRoute,
    #[error("WireGuard operation timed out")]
    Timeout,
    #[error("WireGuard TCP connection failed")]
    Connect,
    #[error("WireGuard UDP payload exceeds the configured MTU")]
    PacketTooLarge,
    #[error("WireGuard socket protection failed")]
    SocketProtection,
    #[error("WireGuard I/O failed: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub(crate) struct Stop(Arc<StopState>);
struct StopState {
    closed: AtomicBool,
    wake: Notify,
}
impl Stop {
    pub(crate) fn new() -> Self {
        Self(Arc::new(StopState {
            closed: AtomicBool::new(false),
            wake: Notify::new(),
        }))
    }
    pub(crate) fn close(&self) {
        if !self.0.closed.swap(true, Ordering::AcqRel) {
            self.0.wake.notify_waiters();
        }
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }
    pub(crate) async fn cancelled(&self) {
        if self.is_closed() {
            return;
        }
        let notified = self.0.wake.notified();
        tokio::pin!(notified);
        // Register before the second state check: close may race with waiter
        // creation. The monotonic flag also covers all future subscribers.
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }
}

/// Where a stack's flows may go.
pub(crate) enum Routes {
    /// WireGuard's cryptokey routing: the peers' allowed IPs.
    AllowedIps(Vec<xray_proxy::wireguard::AllowedIp>),
    /// Anywhere the stack has a local address of the family for.
    Everywhere,
}

/// The front of a userspace stack, shared by a WireGuard client and a bare
/// [`crate::Netstack`]: route checks, flow slots and opens through the actor.
pub(crate) struct Flows {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) mtu: u16,
    pub(crate) routes: Routes,
    pub(crate) commands: mpsc::Sender<Command>,
    pub(crate) stop: Stop,
    pub(crate) wake: Arc<Notify>,
    /// Places for open TCP flows. Tokio hands a released place to the
    /// longest waiter, and an abandoned wait leaves the queue.
    pub(crate) tcp: Arc<Semaphore>,
    /// Places in the queue for `tcp`, its hard bound.
    pub(crate) tcp_waiting: Arc<Semaphore>,
    pub(crate) tcp_waiting_limit: usize,
    pub(crate) tcp_limit: usize,
    pub(crate) udp: Arc<Semaphore>,
    pub(crate) next: AtomicU64,
}

struct Owner {
    flows: Flows,
    finished: watch::Receiver<bool>,
    rebind: Arc<RebindRequest>,
}

#[derive(Default)]
struct RebindRequest {
    pending: AtomicBool,
    wake: Notify,
}

/// Runs the stack and the device until either fails or the client is
/// stopped. A stop hands the stack back, to reset its flows while the device
/// still runs.
async fn run_client<F: Future<Output = io::Result<()>>>(
    stack: stack::Stack,
    device: impl Future<Output = ()>,
    stop: &Stop,
    requests: &RebindRequest,
    rebind: impl Fn() -> F,
) -> Option<stack::Stack> {
    let mut stack_task = Box::pin(stack.run(stop.clone()));
    tokio::pin!(device);
    // `None` until the stack ends; it hands itself back only on the stop,
    // which it may see before this loop does.
    let ended = loop {
        tokio::select! { biased;
            _ = stop.cancelled() => break None,
            stack = &mut stack_task => break Some(stack),
            _ = &mut device => break Some(None),
            // Opening a masked carrier can wait on the network. Keep polling
            // the same stack and device until the replacement finishes.
            result = async {
                requests.wake.notified().await;
                requests.pending.store(false, Ordering::Release);
                rebind().await
            } => if result.is_err() { break Some(None); },
        }
    };
    stop.close();
    match ended {
        Some(stack) => stack,
        // The stack sees the stop at once.
        None => stack_task.await,
    }
}

/// The peers' allowed IPs, by public key: where cryptokey routing sends an
/// inner packet.
type PeerRoutes = Vec<([u8; 32], Vec<xray_proxy::wireguard::AllowedIp>)>;

/// Whether the peer that cryptokey routing picks for `ip`, the one with the
/// longest prefix that holds it, is among `live`.
fn routed_to_live_peer(routes: &PeerRoutes, live: &[[u8; 32]], ip: IpAddr) -> bool {
    routes
        .iter()
        .flat_map(|(key, allowed)| {
            allowed
                .iter()
                .filter(move |prefix| prefix.contains(ip))
                .map(move |prefix| (prefix.prefix_length(), key))
        })
        .max_by_key(|(length, _)| *length)
        .is_some_and(|(_, key)| live.contains(key))
}

/// Resets the TCP flows of a stopping client through the device, which still
/// runs: one RST each to a peer it has a session with, encrypted and sent
/// within [`RESET_GRACE`] of the stop. A peer without a session gets none, as
/// a packet to it would start a handshake. WireGuard has no close of its
/// own, and without this the remote end of each flow learns nothing.
///
/// The resets queue behind what the stack and the device already hold, so
/// the wait is for the device's whole outgoing path to be empty: the stack
/// goes, which closes its channel, and the wait ends once every packet the
/// device took has left as a datagram, or at the deadline.
async fn reset_flows<T: gotatun::device::DeviceTransports>(
    mut stack: stack::Stack,
    device: &gotatun::device::Device<T>,
    routes: &PeerRoutes,
    outgoing: &transport::Outgoing,
) {
    let deadline = tokio::time::Instant::now() + RESET_GRACE;
    let Ok(peers) =
        tokio::time::timeout_at(deadline, device.read(async |device| device.peers().await)).await
    else {
        return;
    };
    let live: Vec<[u8; 32]> = peers
        .iter()
        .filter(|peer| {
            peer.stats
                .last_handshake
                .is_some_and(|age| age < RESET_SESSION_AGE)
        })
        .map(|peer| *peer.peer.public_key.as_bytes())
        .collect();
    if live.is_empty() {
        return;
    }
    let resets = stack
        .reset_flows(|ip| routed_to_live_peer(routes, &live, ip), deadline)
        .await;
    // The stack holds the only sender of its channel to the device.
    let _incoming = stack.into_incoming();
    if resets != 0 {
        let _ = tokio::time::timeout_at(deadline, outgoing.flushed()).await;
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.flows.stop.close();
    }
}

#[derive(Clone)]
pub struct Client(Arc<Owner>);
impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardClient")
            .field("closed", &self.0.flows.stop.is_closed())
            .finish_non_exhaustive()
    }
}
impl Client {
    pub async fn start(
        config: Config,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        Self::start_with_masks(config, None, protector).await
    }

    /// [`Self::start`] with `finalmask.udp` over the socket. Xray-core's
    /// client dials its masked socket to the first peer's endpoint, so masks
    /// take one peer.
    pub async fn start_with_masks(
        config: Config,
        masks: Option<Arc<xray_transport::hysteria::HysteriaCarrierConfig>>,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        Self::start_with_limits(config, masks, FlowLimits::default(), protector).await
    }

    /// [`Self::start_with_masks`] with the flow limits of a runtime profile.
    pub async fn start_with_limits(
        config: Config,
        masks: Option<Arc<xray_transport::hysteria::HysteriaCarrierConfig>>,
        limits: FlowLimits,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        config.validate()?;
        if let Some(masks) = &masks {
            if config.peers.len() != 1 || xray_transport::MaskedUdpSocket::validate(masks).is_err()
            {
                return Err(Error::Configuration);
            }
        }
        // `stop` ends the client's flows; `wire` its I/O, which outlives
        // `stop` for as long as the flows' resets take.
        let stop = Stop::new();
        let wire = Stop::new();
        let outgoing = Arc::new(transport::Outgoing::default());
        // If creation is cancelled or fails, every injected I/O boundary is cancelled.
        let mut guard = StartGuard(Some(stop.clone()), Some(wire.clone()));
        let wake = Arc::new(Notify::new());
        let (to_engine, ip_rx) = mpsc::channel(IP_PACKET_QUEUE);
        let (ip_tx, from_engine) = mpsc::channel(IP_PACKET_QUEUE);
        let (commands, requests) = mpsc::channel(COMMAND_QUEUE);
        let stack = stack::Stack::new(
            &config.addresses,
            config.mtu,
            limits.tcp_buffer(),
            to_engine,
            from_engine,
            requests,
            wake.clone(),
        );
        let protection_failed = Arc::new(AtomicBool::new(false));
        let peers = config.peers.iter().map(|settings| {
            let mut peer = gotatun::device::Peer::new(x25519_dalek::PublicKey::from(
                *settings.public_key.expose_bytes(),
            ))
            .with_endpoint(settings.endpoint)
            .with_allowed_ips(settings.allowed_ips.iter().map(|p| {
                format!("{}/{}", p.network(), p.prefix_length())
                    .parse()
                    .expect("validated prefix")
            }));
            peer.preshared_key = settings
                .preshared_key
                .as_ref()
                .map(|key| gotatun::PresharedKey::new(key.expose_bytes()));
            peer.keepalive = (settings.keepalive != 0).then_some(settings.keepalive);
            peer
        });
        let carrier = transport::Factory {
            ipv4: config.peers.iter().any(|p| p.endpoint.is_ipv4()),
            ipv6: config.peers.iter().any(|p| p.endpoint.is_ipv6()),
            protector,
            stop: wire.clone(),
            protection_failed: protection_failed.clone(),
            carrier: watch::channel(None).0,
            masks: masks.map(|config_masks| transport::Masks {
                config: config_masks,
                peer: config.peers[0].endpoint,
            }),
            reserved: config.reserved,
            outgoing: outgoing.clone(),
        };
        let mut device_limits = gotatun::device::DeviceLimits::mobile();
        // Keep queue storage bounded while allowing larger batches to cross
        // the TCP/encryption boundary without waking the actor for each 8 KiB.
        // 248 data reservations cover five sixteen-packet engine queues, both
        // 32-packet inner queues, one IP batch, the handshake backlog and I/O.
        device_limits.packet_reservations = 256;
        device_limits.io_queue_packets = 16;
        // Let one peer retain all 16 SYNs, while reserving an equal share for
        // every configured peer. An unreachable peer must not consume the
        // entire global handshake backlog and starve healthy peers' first UDP.
        device_limits.pending_packets_per_peer = device_limits.pending_packets / config.peers.len();
        let mut device = gotatun::device::DeviceBuilder::new()
            .with_limits(device_limits)
            .with_private_key(x25519_dalek::StaticSecret::from(
                *config.secret_key.expose_bytes(),
            ))
            .with_peers(peers)
            .with_udp(carrier.clone())
            .with_ip_pair(
                transport::IpTx {
                    tx: ip_tx,
                    stop: wire.clone(),
                },
                transport::IpRx {
                    batch: Vec::with_capacity(IP_PACKET_QUEUE),
                    rx: ip_rx,
                    mtu: config.mtu,
                    stop: wire.clone(),
                    wake: wake.clone(),
                    outgoing: outgoing.clone(),
                },
            )
            .build()
            .await
            .map_err(|_| {
                if protection_failed.load(Ordering::Acquire) {
                    Error::SocketProtection
                } else {
                    Error::Connect
                }
            })?;
        let (finished, done) = watch::channel(false);
        let task_stop = stop.clone();
        let rebind = Arc::new(RebindRequest::default());
        let rebind_request = rebind.clone();
        let peer_routes: PeerRoutes = config
            .peers
            .iter()
            .map(|peer| (*peer.public_key.expose_bytes(), peer.allowed_ips.clone()))
            .collect();
        tokio::spawn(async move {
            let stopped = run_client(stack, device.wait(), &task_stop, &rebind_request, || {
                carrier.rebind()
            })
            .await;
            if let Some(stack) = stopped {
                reset_flows(stack, &device, &peer_routes, &outgoing).await;
            }
            wire.close();
            device.stop().await;
            finished.send_replace(true);
        });
        // Drop must no longer cancel after the owner has taken responsibility.
        guard.0 = None;
        guard.1 = None;
        let routes = Routes::AllowedIps(
            config
                .peers
                .iter()
                .flat_map(|peer| peer.allowed_ips.iter().cloned())
                .collect(),
        );
        Ok(Self(Arc::new(Owner {
            flows: Flows::new(
                config.addresses,
                config.mtu,
                routes,
                commands,
                stop,
                wake,
                limits,
            ),
            finished: done,
            rebind,
        })))
    }
    pub fn is_live(&self) -> bool {
        self.0.flows.is_live()
    }
    /// Requests fresh protected carrier sockets while retaining WireGuard
    /// sessions, pending packets, the inner stack and its flows. This does not resolve endpoints.
    /// A bind/protection failure closes the client; no old socket is reused.
    /// Returns whether the live client accepted the coalesced request.
    pub fn rebind(&self) -> bool {
        if !self.is_live() {
            return false;
        }
        if !self.0.rebind.pending.swap(true, Ordering::AcqRel) {
            self.0.rebind.wake.notify_one();
        }
        true
    }
    /// Stops the client: open flows fail and new ones are refused. Its TCP
    /// flows send their resets, and its device stops, on its own task;
    /// [`Self::shutdown`] waits for that.
    pub fn close(&self) {
        self.0.flows.stop.close();
    }
    /// [`Self::close`], then waits until the flows' resets are out (within
    /// a quarter of a second of the close) and the device has stopped.
    pub async fn shutdown(&self) {
        self.close();
        let mut done = self.0.finished.clone();
        if !*done.borrow() {
            let _ = done.changed().await;
        }
    }
    pub fn available_tcp_slots(&self) -> usize {
        self.0.flows.tcp.available_permits()
    }
    /// TCP flows waiting for a place.
    pub fn waiting_tcp_flows(&self) -> usize {
        self.0.flows.waiting_tcp_flows()
    }
    pub fn available_udp_slots(&self) -> usize {
        self.0.flows.udp.available_permits()
    }
    /// Flows that hold or wait for a place in the client; zero when idle.
    pub fn open_flows(&self) -> usize {
        self.0.flows.open_flows()
    }
    /// Waits for a place, then opens a TCP flow in it.
    pub async fn connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        self.0.flows.connect(remote).await
    }
    /// Waits for a TCP place, as [`Self::connect`] does, without opening a
    /// flow in it yet: a caller that tries several addresses in turn, each
    /// under its own deadline, waits outside them.
    pub async fn tcp_slot(&self) -> Result<TcpSlot, Error> {
        self.0.flows.tcp_slot().await
    }
    /// Opens a TCP flow in a place [`Self::tcp_slot`] gave. The place is
    /// spent: the flow keeps it while open, a failed open gives it back.
    pub async fn connect_with_slot(
        &self,
        slot: TcpSlot,
        remote: SocketAddr,
    ) -> Result<TcpStream, Error> {
        self.0.flows.connect_with_slot(slot, remote).await
    }
    pub async fn open_udp(&self, remote: SocketAddr) -> Result<UdpSession, Error> {
        self.0.flows.open_udp(remote).await
    }
}

/// A place for one TCP flow, from [`Client::tcp_slot`] or
/// [`crate::Netstack::tcp_slot`]; dropping it gives it back.
#[derive(Debug)]
pub struct TcpSlot(OwnedSemaphorePermit);

impl Flows {
    pub(crate) fn new(
        addresses: Vec<IpAddr>,
        mtu: u16,
        routes: Routes,
        commands: mpsc::Sender<Command>,
        stop: Stop,
        wake: Arc<Notify>,
        limits: FlowLimits,
    ) -> Self {
        Self {
            addresses,
            mtu,
            routes,
            commands,
            stop,
            wake,
            tcp: Arc::new(Semaphore::new(limits.tcp())),
            tcp_waiting: Arc::new(Semaphore::new(limits.tcp_waiting())),
            tcp_waiting_limit: limits.tcp_waiting(),
            tcp_limit: limits.tcp(),
            udp: Arc::new(Semaphore::new(UDP_LIMIT)),
            next: AtomicU64::new(1),
        }
    }
    pub(crate) fn waiting_tcp_flows(&self) -> usize {
        self.tcp_waiting_limit - self.tcp_waiting.available_permits()
    }
    /// Flows holding or waiting for a place: open TCP and UDP flows, a
    /// [`TcpSlot`] not yet spent, and TCP flows queued for a place.
    pub(crate) fn open_flows(&self) -> usize {
        (self.tcp_limit - self.tcp.available_permits())
            + self.waiting_tcp_flows()
            + (UDP_LIMIT - self.udp.available_permits())
    }
    pub(crate) fn is_live(&self) -> bool {
        !self.stop.is_closed()
    }
    /// The local address a flow to `remote` leaves from.
    fn local_for(&self, remote: SocketAddr) -> Result<IpAddr, Error> {
        if remote.port() == 0
            || !crate::config::usable_ip(remote.ip())
            || crate::config::scoped(remote)
            || match &self.routes {
                Routes::AllowedIps(allowed) => !allowed.iter().any(|p| p.contains(remote.ip())),
                Routes::Everywhere => false,
            }
        {
            return Err(Error::NoRoute);
        }
        self.addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == remote.is_ipv4())
            .ok_or(Error::NoRoute)
    }
    fn flow(&self) -> Arc<Flow> {
        Arc::new(Flow {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            closed: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            wake: self.wake.clone(),
        })
    }
    /// A place for a TCP flow: a free one, or the next one freed, waited for
    /// behind earlier waiters for up to [`TCP_SLOT_WAIT`]. A full queue, or
    /// a wait that runs out, is `Busy`.
    pub(crate) async fn tcp_slot(&self) -> Result<TcpSlot, Error> {
        if !self.is_live() {
            return Err(Error::Closed);
        }
        // A freed place goes to the longest waiter, never back to the free
        // count while anyone waits, so this cannot jump the queue.
        if let Ok(permit) = self.tcp.clone().try_acquire_owned() {
            return Ok(TcpSlot(permit));
        }
        // Held for the wait alone; a caller that gives up drops both.
        let _queued = self
            .tcp_waiting
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            permit = tokio::time::timeout(TCP_SLOT_WAIT, self.tcp.clone().acquire_owned()) => match permit {
                Ok(Ok(permit)) => Ok(TcpSlot(permit)),
                Ok(Err(_)) => Err(Error::Closed),
                Err(_) => Err(Error::Busy),
            },
        }
    }
    /// Hands an open to the actor and waits for its reply. The command queue
    /// is shared with UDP sends, so a full queue is waited out within the open
    /// deadline rather than failing as `Busy`, which means an exhausted flow
    /// budget.
    async fn open(
        &self,
        command: Command,
        ready: oneshot::Receiver<Result<(), Error>>,
    ) -> Result<(), Error> {
        let open = async {
            let slot = self.commands.reserve().await.map_err(|_| Error::Closed)?;
            slot.send(command);
            ready.await.map_err(|_| Error::Closed)?
        };
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout(OPEN_TIMEOUT, open) => result.map_err(|_| Error::Timeout)?,
        }
    }
    pub(crate) async fn connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        // An unroutable flow is refused before it takes or waits for a place.
        self.local_for(remote)?;
        let slot = self.tcp_slot().await?;
        self.connect_with_slot(slot, remote).await
    }
    pub(crate) async fn connect_with_slot(
        &self,
        slot: TcpSlot,
        remote: SocketAddr,
    ) -> Result<TcpStream, Error> {
        let TcpSlot(permit) = slot;
        if !Arc::ptr_eq(permit.semaphore(), &self.tcp) {
            return Err(Error::Configuration);
        }
        if !self.is_live() {
            return Err(Error::Closed);
        }
        let local = self.local_for(remote)?;
        let flow = self.flow();
        let guard = FlowGuard(flow.clone());
        let (reply, ready) = oneshot::channel();
        let (stream, bridge) = crate::bridge::bridge();
        self.open(
            Command::Tcp {
                local,
                remote,
                bridge,
                reply,
                flow: flow.clone(),
                permit,
            },
            ready,
        )
        .await?;
        Ok(TcpStream {
            stream,
            _guard: guard,
        })
    }
    pub(crate) async fn open_udp(&self, remote: SocketAddr) -> Result<UdpSession, Error> {
        let local = self.local_for(remote)?;
        if !self.is_live() {
            return Err(Error::Closed);
        }
        let permit = self
            .udp
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let flow = self.flow();
        let guard = FlowGuard(flow.clone());
        let (reply, ready) = oneshot::channel();
        let (incoming, packets) = mpsc::channel(PACKET_QUEUE);
        self.open(
            Command::Udp {
                local,
                remote,
                incoming,
                reply,
                flow: flow.clone(),
                permit,
            },
            ready,
        )
        .await?;
        Ok(UdpSession {
            remote,
            flow,
            _guard: guard,
            commands: self.commands.clone(),
            incoming: Mutex::new(packets),
            stop: self.stop.clone(),
            max_payload: usize::from(self.mtu) - if remote.is_ipv4() { 28 } else { 48 },
        })
    }
}
struct StartGuard(Option<Stop>, Option<Stop>);
impl Drop for StartGuard {
    fn drop(&mut self) {
        for stop in [&self.0, &self.1].into_iter().flatten() {
            stop.close();
        }
    }
}

pub(crate) struct Flow {
    pub(crate) id: u64,
    pub(crate) closed: AtomicBool,
    pub(crate) reset: AtomicBool,
    pub(crate) wake: Arc<Notify>,
}
pub(crate) struct FlowGuard(Arc<Flow>);
impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.wake.notify_one();
    }
}
pub(crate) enum Command {
    Tcp {
        local: IpAddr,
        remote: SocketAddr,
        bridge: Bridge,
        reply: oneshot::Sender<Result<(), Error>>,
        flow: Arc<Flow>,
        permit: OwnedSemaphorePermit,
    },
    Udp {
        local: IpAddr,
        remote: SocketAddr,
        incoming: mpsc::Sender<Bytes>,
        reply: oneshot::Sender<Result<(), Error>>,
        flow: Arc<Flow>,
        permit: OwnedSemaphorePermit,
    },
    Send {
        id: u64,
        payload: Bytes,
        reply: oneshot::Sender<Result<UdpSendOutcome, Error>>,
    },
}

pub struct TcpStream {
    stream: Bridge,
    _guard: FlowGuard,
}
impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let remaining = buf.remaining();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && remaining != 0
            && buf.filled().len() == before
            && self._guard.0.reset.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        result
    }
}
impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self._guard.0.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl TransportStream for TcpStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, buf)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
}

/// What the inner UDP socket did with a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSendOutcome {
    /// Accepted by the socket. Delivery to the peer is still best effort.
    Accepted,
    /// The socket's send queue was full. The datagram will never be sent.
    DroppedFull,
}

pub struct UdpSession {
    remote: SocketAddr,
    flow: Arc<Flow>,
    _guard: FlowGuard,
    commands: mpsc::Sender<Command>,
    incoming: Mutex<mpsc::Receiver<Bytes>>,
    stop: Stop,
    max_payload: usize,
}
impl UdpSession {
    pub fn peer_addr(&self) -> SocketAddr {
        self.remote
    }
    /// The largest payload [`Self::send`] accepts: the tunnel MTU less the
    /// inner IP and UDP headers. Larger datagrams fail with `PacketTooLarge`.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }
    /// Best-effort send. Use [`Self::send_with_outcome`] to account for local queue drops.
    pub async fn send(&self, payload: &[u8]) -> Result<(), Error> {
        self.send_with_outcome(payload).await.map(|_| ())
    }

    /// Like [`Self::send`], but reports a full UDP socket queue separately.
    /// The session remains open and does not wait for the queue to drain.
    pub async fn send_with_outcome(&self, payload: &[u8]) -> Result<UdpSendOutcome, Error> {
        if payload.len() > self.max_payload {
            return Err(Error::PacketTooLarge);
        }
        if self.stop.is_closed() {
            return Err(Error::Closed);
        }
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout(OPEN_TIMEOUT, async {
                let permit = self.commands.reserve().await.map_err(|_| Error::Closed)?;
                let (reply, ready) = oneshot::channel();
                permit.send(Command::Send { id: self.flow.id, payload: Bytes::copy_from_slice(payload), reply });
                ready.await.map_err(|_| Error::Closed)?
            }) => result.map_err(|_| Error::Timeout)?,
        }
    }
    pub async fn recv(&self) -> Result<Bytes, Error> {
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            packet = async { self.incoming.lock().await.recv().await } => packet.ok_or(Error::Closed),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stop_tests {
    use super::*;
    #[test]
    fn resets_go_only_where_cryptokey_routing_finds_a_live_peer() {
        let routes: PeerRoutes = vec![
            ([1; 32], vec!["0.0.0.0/0".parse().unwrap()]),
            ([2; 32], vec!["10.0.0.0/8".parse().unwrap()]),
            ([3; 32], vec!["fd00::/8".parse().unwrap()]),
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // The longest prefix decides, whether or not a broader peer is live.
        assert!(!routed_to_live_peer(&routes, &[[1; 32]], ip("10.1.2.3")));
        assert!(routed_to_live_peer(&routes, &[[1; 32]], ip("192.0.2.1")));
        assert!(routed_to_live_peer(&routes, &[[2; 32]], ip("10.1.2.3")));
        assert!(!routed_to_live_peer(&routes, &[[2; 32]], ip("192.0.2.1")));
        // No peer holds the address, or none is live.
        assert!(!routed_to_live_peer(
            &routes,
            &[[1; 32], [2; 32]],
            ip("2001:db8::1")
        ));
        assert!(!routed_to_live_peer(&routes, &[], ip("fd00::1")));
        assert!(routed_to_live_peer(&routes, &[[3; 32]], ip("fd00::1")));
    }
    #[tokio::test]
    async fn close_wakes_all_live_waiters_and_is_sticky_for_late_waiters() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let stop = Stop::new();
            let mut waiting = tokio::task::JoinSet::new();
            let cancelled = tokio::spawn({
                let stop = stop.clone();
                async move { stop.cancelled().await }
            });
            for _ in 0..64 {
                waiting.spawn({
                    let stop = stop.clone();
                    async move { stop.cancelled().await }
                });
            }
            tokio::task::yield_now().await;
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            stop.close();
            stop.close();
            while let Some(result) = waiting.join_next().await {
                result.unwrap();
            }
            for _ in 0..4 {
                stop.cancelled().await;
            }
            assert!(stop.is_closed());
        })
        .await
        .unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiter_registration_can_race_close_without_losing_wakeup() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..128 {
                let stop = Stop::new();
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let waiter = tokio::spawn({
                    let stop = stop.clone();
                    let barrier = barrier.clone();
                    async move {
                        barrier.wait().await;
                        stop.cancelled().await;
                    }
                });
                barrier.wait().await;
                stop.close();
                waiter.await.unwrap();
                stop.cancelled().await;
            }
        })
        .await
        .unwrap();
    }
}
