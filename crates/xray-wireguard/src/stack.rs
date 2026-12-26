use crate::bridge::Bridge;
use crate::client::{
    Command, Error, Flow, Stop, UdpSendOutcome, IP_PACKET_QUEUE, OPEN_TIMEOUT, PACKET_QUEUE,
};
use crate::ring::RingMemory;
use bytes::{Bytes, BytesMut};
use gotatun::packet::{Ip, Packet};
use smoltcp::{
    iface::{
        Config as InterfaceConfig, Interface, PollIngressSingleResult, PollResult, SocketHandle,
        SocketSet,
    },
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
};
use std::{
    collections::HashMap,
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{atomic::Ordering, Arc, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant as Clock},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit},
};

// Bound receive bursts independently of the send window for delayed paths.
// The receive and send credit every TCP flow of a stack shares (see `drive`).
// Neither is memory: a flow's receive ring is `FlowLimits::tcp_buffer` of
// address space, and its send ring grows to that at most; both are at most
// this size and bound the flow's share. Active windows start smaller.
const TCP_RECEIVE_BUDGET: usize = crate::FlowLimits::MAX_TCP_BUFFER;
const TCP_INITIAL_RECEIVE_WINDOW: usize = 64 * 1024;
const TCP_SEND_BUDGET: usize = crate::FlowLimits::MAX_TCP_BUFFER;
// The send ring a flow is given with the first bytes its application writes,
// and the step its largest size is rounded to. A request fits, and a TLS
// hello with a post-quantum key share, in a block of the allocator's; a ring
// of 16 KiB and more is a mapping (see `RingMemory`).
const TCP_SEND_RING_STEP: usize = 2 * 1024;
// How often the stack looks at what its flows hold: each flow's two rings,
// and the pipes between the flow's application and the stack. A send ring or
// a pipe that held little or nothing since the last look is replaced by a
// smaller one or given up, and a receive ring that is empty and was quiet
// gives its pages back; so the memory of a flow that went quiet is gone after
// this long at least and twice this long at most.
const TCP_BUFFER_REVIEW: Duration = Duration::from_secs(5);
// How long past a round trip the retransmission timer of a CONNECT-IP stack
// waits at least. RFC 6298 says a second; Linux uses this value. It stays
// above the delayed ACK of the common stacks, so a peer that is only slow to
// acknowledge is not resent to.
const TCP_RETRANSMISSION_FLOOR: smoltcp::time::Duration = smoltcp::time::Duration::from_millis(200);

fn tcp_timestamp() -> u32 {
    static EPOCH: OnceLock<Clock> = OnceLock::new();
    // RFC 7323 timestamps use a wrapping monotonic clock, not wall time.
    (EPOCH.get_or_init(Clock::now).elapsed().as_millis() as u32).wrapping_add(1)
}

/// A socket over the two rings given. The receive ring fixes the window
/// scale the SYN offers, so it has its full size from the start; the send
/// ring may be empty and grow later.
fn tcp_socket(
    receive: tcp::SocketBuffer<'static>,
    send: tcp::SocketBuffer<'static>,
    retransmission_floor: Option<smoltcp::time::Duration>,
) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(receive, send);
    assert!(socket.set_receive_window_limit(TCP_INITIAL_RECEIVE_WINDOW));
    socket.set_congestion_control(tcp::CongestionControl::Reno);
    assert!(socket.set_reno_initial_window(10));
    assert!(socket.set_reno_appropriate_byte_counting(true));
    socket.set_nagle_enabled(false);
    // Peers can continue measuring RTT during retransmission, instead of
    // retaining an exponentially backed-off timeout after burst loss.
    socket.set_tsval_generator(Some(tcp_timestamp));
    // The tunnel drops packets in bursts. Resend what the peer's ACKs and
    // SACK blocks show to be missing instead of waiting for a timer per hole.
    socket.set_loss_recovery(true);
    // A flight that is lost whole leaves the peer nothing to answer: only the
    // timer ends that wait.
    socket.set_retransmission_timeout_floor(retransmission_floor);
    // The same bursts leave more holes in what arrives than the assembler
    // records, also with the 32 ranges this crate builds smoltcp with, and
    // what lies beyond them is dropped. The peer resends it, Xray-core's
    // server one segment for each ACK that moves forward: acknowledge those
    // segments at once, or the gap is refilled at one segment per ACK delay.
    socket.set_quick_ack(true);
    socket
}

/// The size a send ring of `capacity` bytes that is full grows to, `limit`
/// at most: twice as much, or the first step.
fn grown_send_ring(capacity: usize, limit: usize) -> usize {
    capacity
        .saturating_mul(2)
        .max(TCP_SEND_RING_STEP)
        .min(limit)
}

/// The send ring for a flow whose ring held `peak` bytes at most since the
/// stack last looked: room for twice that, and none for a flow that sent
/// nothing.
fn fitting_send_ring(peak: usize) -> usize {
    if peak == 0 {
        return 0;
    }
    peak.saturating_mul(2)
        .next_power_of_two()
        .max(TCP_SEND_RING_STEP)
}
/// An IP packet crossing the stack's channels: WireGuard's engine passes its
/// own packet type, a CONNECT-IP tunnel plain bytes.
pub(crate) trait IpPacket: Send + Sized + 'static {
    /// How long past a round trip the TCP retransmission timer of a stack
    /// that carries these packets waits at least; `None` keeps the second of
    /// RFC 6298.
    const TCP_RETRANSMISSION_FLOOR: Option<smoltcp::time::Duration>;
    /// Wraps a packet smoltcp wrote; `None` drops it.
    fn from_ip_bytes(bytes: BytesMut) -> Option<Self>;
    /// Hands the packet's bytes to smoltcp.
    fn with_bytes<R>(self, f: impl FnOnce(&[u8]) -> R) -> R;
}
impl IpPacket for Packet<Ip> {
    // WireGuard keeps the default until the shorter timer is measured on a
    // real network: smoltcp does not undo a timeout that turns out spurious.
    const TCP_RETRANSMISSION_FLOOR: Option<smoltcp::time::Duration> = None;
    fn from_ip_bytes(bytes: BytesMut) -> Option<Self> {
        Packet::from_bytes(bytes).try_into_ip().ok()
    }
    fn with_bytes<R>(self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.into_bytes())
    }
}
impl IpPacket for Bytes {
    const TCP_RETRANSMISSION_FLOOR: Option<smoltcp::time::Duration> =
        Some(TCP_RETRANSMISSION_FLOOR);
    fn from_ip_bytes(bytes: BytesMut) -> Option<Self> {
        Some(bytes.freeze())
    }
    fn with_bytes<R>(self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self)
    }
}

struct TcpFlow {
    handle: SocketHandle,
    flow: Arc<Flow>,
    _permit: OwnedSemaphorePermit,
    port: u16,
    bridge: Bridge,
    reply: Option<oneshot::Sender<Result<(), Error>>>,
    deadline: Clock,
    write_eof: bool,
    read_eof: bool,
    read_bytes: usize,
    last_read: Option<Clock>,
    /// The memory of the socket's receive ring, which the socket holds
    /// until the flow is removed: the socket leaves the set first.
    receive_ring: RingMemory,
    /// Whether data has passed through the receive ring since its pages were
    /// last given back, so that it may hold some.
    receive_ring_used: bool,
    /// Whether data has left the receive ring since the stack last looked.
    receive_ring_busy: bool,
    /// The memory of the socket's send ring, while it has one. The socket
    /// has taken another, or none, before this one is dropped.
    send_ring: Option<RingMemory>,
    /// The most the send ring held at once since the stack last looked.
    send_peak: usize,
    /// The smaller ring that look found enough, zero for none, until the
    /// flow has it.
    send_ring_fit: Option<usize>,
}
impl TcpFlow {
    /// Gives the socket a send ring of `capacity` bytes, more than it has,
    /// with what its ring holds.
    fn grow_send_ring(&mut self, socket: &mut tcp::Socket<'static>, capacity: usize) {
        let mut ring = RingMemory::new(capacity);
        // SAFETY: the socket holds the slice until it is given another ring
        // or leaves the set, and `send_ring` keeps the memory until then.
        if socket.grow_send_buffer(unsafe { ring.lend() }) {
            self.send_ring = Some(ring);
        }
    }
    /// The stack's look at the receive ring: one that data has passed
    /// through, but none since the last look, gives its pages back once it
    /// is empty. The ring keeps its size, which the window scale the flow
    /// offered depends on. Data beyond a gap lies in the ring while its queue
    /// is empty, and keeps the pages too. Returns whether the ring may still
    /// hold pages.
    fn review_receive_ring(&mut self, socket: &tcp::Socket<'static>) -> bool {
        let busy = std::mem::take(&mut self.receive_ring_busy);
        if self.receive_ring_used
            && !busy
            && socket.recv_queue() == 0
            && !socket.has_out_of_order_data()
        {
            // SAFETY: the socket holds the slice, but no byte in it that it
            // will read: it writes each one again first.
            unsafe { self.receive_ring.discard() };
            self.receive_ring_used = false;
        }
        self.receive_ring_used
    }
    /// The stack's look at the send ring: one that held less than it could
    /// since the last look is marked for a ring that fits what it held, or
    /// for none, which `fit_send_ring` gives the flow once the ring is
    /// empty. `queued` is what the ring holds now.
    fn review_send_ring(&mut self, queued: usize) {
        let Some(ring) = &self.send_ring else {
            return;
        };
        let peak = std::mem::replace(&mut self.send_peak, queued);
        let fitting = fitting_send_ring(peak);
        self.send_ring_fit = (fitting < ring.len()).then_some(fitting);
    }
    /// Replaces the send ring by the smaller one the last look found
    /// enough, or by none, at the first moment the peer has acknowledged
    /// every byte in it: a ring is its storage, and a byte's place in it is
    /// its sequence number. A flow that has more queued again than the
    /// smaller ring is for keeps the one it has, and one whose application
    /// has finished gives its ring up without waiting for a look.
    fn fit_send_ring(&mut self, socket: &mut tcp::Socket<'static>, queued: usize) {
        if self.send_ring.is_none() {
            return;
        }
        let fitting = if self.write_eof {
            0
        } else {
            match self.send_ring_fit {
                Some(fitting) if queued <= fitting / 2 => fitting,
                Some(_) => {
                    self.send_ring_fit = None;
                    return;
                }
                None => return,
            }
        };
        if queued != 0 {
            return;
        }
        self.send_ring_fit = None;
        if fitting == 0 {
            if socket.shrink_send_buffer(Vec::new()) {
                self.send_ring = None;
            }
            return;
        }
        let mut smaller = RingMemory::new(fitting);
        // SAFETY: as in `grow_send_ring`.
        if socket.shrink_send_buffer(unsafe { smaller.lend() }) {
            self.send_ring = Some(smaller);
        }
    }
    fn receives_bulk(&self, socket: &tcp::Socket<'_>, now: Clock) -> bool {
        !self.read_eof
            && self.read_bytes.saturating_add(socket.recv_queue()) >= TCP_INITIAL_RECEIVE_WINDOW / 2
            && (socket.recv_queue() != 0
                || self.last_read.is_some_and(|last| {
                    now.saturating_duration_since(last) <= Duration::from_secs(1)
                }))
    }
}
struct UdpFlow {
    handle: SocketHandle,
    flow: Arc<Flow>,
    _permit: OwnedSemaphorePermit,
    port: u16,
    remote: IpEndpoint,
    incoming: mpsc::Sender<Bytes>,
}
enum Entry {
    Tcp(TcpFlow),
    Udp(UdpFlow),
}
impl Entry {
    fn port(&self) -> u16 {
        match self {
            Self::Tcp(f) => f.port,
            Self::Udp(f) => f.port,
        }
    }
    fn handle(&self) -> SocketHandle {
        match self {
            Self::Tcp(f) => f.handle,
            Self::Udp(f) => f.handle,
        }
    }
}

pub(crate) struct Stack<P: IpPacket = Packet<Ip>> {
    interface: Interface,
    device: Packets<P>,
    sockets: SocketSet<'static>,
    flows: HashMap<u64, Entry>,
    commands: mpsc::Receiver<Command>,
    incoming: mpsc::Receiver<P>,
    wake: Arc<Notify>,
    start: Clock,
    port: u16,
    mtu: usize,
    /// Each TCP flow's receive ring, and the most its send ring grows to.
    tcp_buffer: usize,
    /// When the stack next looks at the rings and the pipes its flows
    /// hold; `None` while there are none, and then no timer runs for it.
    buffer_review: Option<Clock>,
    buffer_review_period: Duration,
}
impl<P: IpPacket> Stack<P> {
    pub(crate) fn new(
        addresses: &[IpAddr],
        mtu: u16,
        tcp_buffer: usize,
        tx: mpsc::Sender<P>,
        incoming: mpsc::Receiver<P>,
        commands: mpsc::Receiver<Command>,
        wake: Arc<Notify>,
    ) -> Self {
        let mut device = Packets {
            tx,
            rx: None,
            mtu: usize::from(mtu),
        };
        let mut options = InterfaceConfig::new(HardwareAddress::Ip);
        options.random_seed = rand::random();
        let mut interface = Interface::new(options, &mut device, Instant::ZERO);
        interface.set_round_robin_egress(true);
        interface.set_tcp_egress_burst(32);
        interface.update_ip_addrs(|ips| {
            for address in addresses {
                ips.push(IpCidr::new(
                    (*address).into(),
                    if address.is_ipv4() { 32 } else { 128 },
                ))
                .expect("two configured addresses fit interface");
            }
        });
        // Medium::Ip has no link-layer next-hop resolution; these routes send all
        // destinations to the injected point-to-point device, then cryptokey routing.
        for address in addresses {
            match address {
                IpAddr::V4(ip) => {
                    interface
                        .routes_mut()
                        .add_default_ipv4_route(*ip)
                        .expect("one default per family");
                }
                IpAddr::V6(ip) => {
                    interface
                        .routes_mut()
                        .add_default_ipv6_route(*ip)
                        .expect("one default per family");
                }
            }
        }
        Self {
            interface,
            device,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            commands,
            incoming,
            wake,
            start: Clock::now(),
            port: rand::random::<u16>() | 0xc000,
            mtu: usize::from(mtu),
            tcp_buffer,
            buffer_review: None,
            buffer_review_period: TCP_BUFFER_REVIEW,
        }
    }
    fn now(&self) -> Instant {
        Instant::from_millis(self.start.elapsed().as_millis().min(i64::MAX as u128) as i64)
    }
    fn next_port(&mut self) -> u16 {
        loop {
            self.port = self.port.wrapping_add(1) | 0xc000;
            if !self.flows.values().any(|f| f.port() == self.port) {
                return self.port;
            }
        }
    }
    /// Serves the flows until `stop`, then hands the stack back for
    /// [`Self::reset_flows`]; `None` if its channels closed first.
    pub(crate) async fn run(mut self, stop: Stop) -> Option<Self> {
        let tx = self.device.tx.clone();
        // A flow that went quiet wakes nobody, and what it holds is given up
        // only when the stack looks: this timer brings the loop round for
        // that. It is one timer set once for each look, apart from the wait
        // below, which is made anew on every turn that finds nothing to do.
        let review = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(review);
        let mut review_set = None;
        loop {
            if review_set != self.buffer_review {
                review_set = self.buffer_review;
                if let Some(at) = review_set {
                    review.as_mut().reset(at.into());
                }
            }
            // A full transmit queue stops everything that needs a packet
            // slot: egress, and ingress too, which takes a slot for its
            // reply before it reads. Nothing else then wakes the loop: no
            // timer is set, and a held incoming packet keeps the incoming
            // queue unpolled. So the loop waits for a slot itself instead of
            // counting on whoever drains the queue to say so.
            let full = tx.capacity() == 0;
            let mut delay = if full {
                None
            } else {
                self.interface
                    .poll_delay(self.now(), &self.sockets)
                    .map(|d| Duration::from_millis(d.total_millis().max(1)))
            };
            for flow in self.flows.values() {
                if let Entry::Tcp(TcpFlow {
                    reply: Some(_),
                    deadline,
                    ..
                }) = flow
                {
                    let remaining = deadline.saturating_duration_since(Clock::now());
                    delay = Some(delay.map_or(remaining, |d| d.min(remaining)));
                }
            }
            let wake = self.wake.clone();
            tokio::select! { biased;
                _ = stop.cancelled() => return Some(self),
                // Ahead of `drive`, which could not use a slot this wait holds.
                slot = tx.reserve(), if full => match slot {
                    Ok(slot) => drop(slot),
                    Err(_) => return None,
                },
                result = poll_fn(|cx| self.drive(cx)) => if !result { return None; },
                _ = wake.notified() => {},
                // Due: the next turn looks, and sets or clears the time of
                // the look after it.
                _ = &mut review, if review_set.is_some() => {},
                _ = async { match delay { Some(d) => tokio::time::sleep(d).await, None => std::future::pending().await } } => {},
            }
            tokio::task::yield_now().await;
        }
    }
    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.device.tx.is_closed() {
            return Poll::Ready(false);
        }
        let mut progress = false;
        for _ in 0..32 {
            match self.commands.poll_recv(cx) {
                Poll::Ready(Some(command)) => {
                    self.command(command);
                    progress = true;
                }
                Poll::Ready(None) => return Poll::Ready(false),
                Poll::Pending => break,
            }
        }
        for _ in 0..IP_PACKET_QUEUE {
            if self.device.rx.is_none() {
                match self.incoming.poll_recv(cx) {
                    Poll::Ready(Some(packet)) => {
                        self.device.rx = Some(packet);
                        progress = true;
                    }
                    Poll::Ready(None) => return Poll::Ready(false),
                    Poll::Pending => {}
                }
            }
            let now = self.now();
            // Consume at most the bounded input batch before scanning every
            // socket for output. The final poll below still maintains timers,
            // drains egress and emits abort RSTs before socket removal.
            progress |=
                self.interface
                    .poll_ingress_single(now, &mut self.device, &mut self.sockets)
                    != PollIngressSingleResult::None;
            if self.device.rx.is_some() || self.incoming.is_empty() {
                break;
            }
        }
        // A delayed carrier has one shared capacity budget. Let a single
        // sender fill its high-BDP buffer, and divide pending application data
        // among concurrent senders. Existing queued data drains normally when
        // a new flow opens; EOF is read only after space becomes available.
        let active_senders = self
            .flows
            .values()
            .filter(|entry| match entry {
                Entry::Tcp(flow) => self.sockets.get::<tcp::Socket>(flow.handle).send_queue() != 0,
                Entry::Udp(_) => false,
            })
            .count()
            .max(1);
        let send_budget = TCP_SEND_BUDGET / active_senders;
        // A send ring holds no more than the flow's share of the budget, so
        // it need not grow past it.
        let send_ring_limit = self
            .tcp_buffer
            .min(send_budget.next_multiple_of(TCP_SEND_RING_STEP));
        let activity_now = Clock::now();
        let review = self
            .buffer_review
            .is_some_and(|review| activity_now >= review);
        // Whether bytes crossed a flow's pipes on this turn.
        let mut bridged = false;
        let active_receivers =
            self.flows
                .values()
                .filter(|entry| match entry {
                    Entry::Tcp(flow) => flow
                        .receives_bulk(self.sockets.get::<tcp::Socket>(flow.handle), activity_now),
                    Entry::Udp(_) => false,
                })
                .count()
                .max(1);
        let receive_budget =
            (TCP_RECEIVE_BUDGET / active_receivers).max(TCP_INITIAL_RECEIVE_WINDOW);
        let mut removed = Vec::new();
        for (&id, entry) in &mut self.flows {
            match entry {
                Entry::Tcp(flow) => {
                    let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
                    if flow.flow.closed.load(Ordering::Acquire) {
                        socket.abort();
                        removed.push(id);
                        continue;
                    }
                    if flow.reply.is_some() {
                        if matches!(
                            socket.state(),
                            tcp::State::Established | tcp::State::CloseWait
                        ) {
                            let _ = flow.reply.take().unwrap().send(Ok(()));
                            progress = true;
                        } else if Clock::now() >= flow.deadline
                            || socket.state() == tcp::State::Closed
                        {
                            let _ = flow.reply.take().unwrap().send(Err(
                                if socket.state() == tcp::State::Closed {
                                    Error::Connect
                                } else {
                                    Error::Timeout
                                },
                            ));
                            socket.abort();
                            removed.push(id);
                            continue;
                        } else {
                            continue;
                        }
                    }
                    // Idle keepalive connections do not divide an active flow's
                    // budget. Rebalancing preserves outstanding advertised credit
                    // until it drains, including data sent before a new flow opens.
                    let window = if flow.receives_bulk(socket, activity_now) {
                        receive_budget
                    } else {
                        TCP_INITIAL_RECEIVE_WINDOW
                    };
                    progress |= socket.set_receive_window_limit(window);
                    let allowance = send_budget.saturating_sub(socket.send_queue());
                    if !flow.write_eof && socket.may_send() && allowance != 0 {
                        let mut read = Poll::Pending;
                        let capacity = socket.send_capacity();
                        if !socket.can_send() && capacity < send_ring_limit {
                            // The flow has no send ring, or a full one that may
                            // be larger. It gets the room once the application
                            // is seen to have bytes for it: an open flow that
                            // sends nothing holds no ring, and a ring that is
                            // full because the peer is slow does not grow for
                            // an application that has no more to send.
                            match flow.bridge.poll_readable(cx) {
                                Poll::Ready(true) => flow.grow_send_ring(
                                    socket,
                                    grown_send_ring(capacity, send_ring_limit),
                                ),
                                Poll::Ready(false) => read = Poll::Ready(Ok(0)),
                                Poll::Pending => {}
                            }
                        }
                        if read.is_pending() && socket.can_send() {
                            // Read only available shared budget; a zero-length read
                            // must never be mistaken for the application's EOF.
                            // Pending is also what a read answers once this
                            // task has used up its cooperative budget, even
                            // right after the pipe said it has bytes: they
                            // stay in the pipe, tokio wakes the task itself,
                            // and the next turn reads them.
                            read = socket
                                .send(|bytes| {
                                    let limit = bytes.len().min(allowance);
                                    let mut buf = ReadBuf::new(&mut bytes[..limit]);
                                    let result = Pin::new(&mut flow.bridge).poll_read(cx, &mut buf);
                                    let n = buf.filled().len();
                                    (n, result.map_ok(|()| n))
                                })
                                .expect("send capacity checked");
                        }
                        match read {
                            Poll::Ready(Ok(0)) => {
                                flow.write_eof = true;
                                socket.close();
                                progress = true;
                            }
                            Poll::Ready(Ok(_)) => {
                                progress = true;
                                bridged = true;
                            }
                            Poll::Ready(Err(_)) => {
                                socket.abort();
                                removed.push(id);
                                continue;
                            }
                            Poll::Pending => {}
                        }
                    }
                    // Most flows a turn visits have no send ring: one that
                    // finished sending, or is idle, or waits for its peer.
                    if flow.send_ring.is_some() {
                        let queued = socket.send_queue();
                        flow.send_peak = flow.send_peak.max(queued);
                        flow.fit_send_ring(socket, queued);
                    }
                    let mut failed = false;
                    if socket.can_recv() {
                        let _ = socket.recv(|bytes| {
                            match Pin::new(&mut flow.bridge).poll_write(cx, bytes) {
                                Poll::Ready(Ok(n)) if n != 0 => {
                                    progress = true;
                                    bridged = true;
                                    if flow.last_read.is_some_and(|last| {
                                        activity_now.saturating_duration_since(last)
                                            > Duration::from_secs(1)
                                    }) {
                                        flow.read_bytes = 0;
                                    }
                                    flow.read_bytes = flow.read_bytes.saturating_add(n);
                                    flow.last_read = Some(activity_now);
                                    flow.receive_ring_used = true;
                                    flow.receive_ring_busy = true;
                                    (n, ())
                                }
                                Poll::Ready(_) => {
                                    failed = true;
                                    (0, ())
                                }
                                Poll::Pending => (0, ()),
                            }
                        });
                    }
                    if failed {
                        socket.abort();
                        removed.push(id);
                        continue;
                    }
                    if socket.state() == tcp::State::Closed && !flow.read_eof {
                        flow.flow.reset.store(true, Ordering::Release);
                    }
                    if !flow.read_eof
                        && !socket.may_recv()
                        && Pin::new(&mut flow.bridge).poll_shutdown(cx).is_ready()
                    {
                        flow.read_eof = true;
                        progress = true;
                    }
                    if socket.state() == tcp::State::Closed {
                        removed.push(id);
                    }
                }
                Entry::Udp(flow) => {
                    if flow.flow.closed.load(Ordering::Acquire) {
                        removed.push(id);
                        continue;
                    }
                    let socket = self.sockets.get_mut::<udp::Socket>(flow.handle);
                    while let Ok((payload, meta)) = socket.recv() {
                        if meta.endpoint == flow.remote {
                            // Reserve before copying. A stalled application drops UDP,
                            // leaving bounded storage and other flows able to progress.
                            if let Ok(slot) = flow.incoming.try_reserve() {
                                slot.send(Bytes::copy_from_slice(payload));
                            }
                        }
                        progress = true;
                    }
                }
            }
        }
        if review {
            self.review_buffers(activity_now);
        } else if bridged && self.buffer_review.is_none() {
            // Memory a flow holds came with bytes that crossed its pipes.
            self.buffer_review = Some(activity_now + self.buffer_review_period);
        }
        // Give TCP aborts a chance to emit RST before removing socket storage.
        let now = self.now();
        progress |= self
            .interface
            .poll(now, &mut self.device, &mut self.sockets)
            != PollResult::None;
        progress |= !removed.is_empty();
        for id in removed {
            if let Some(entry) = self.flows.remove(&id) {
                // The socket goes first, and with it the last use of the
                // flow's rings.
                self.sockets.remove(entry.handle());
            }
        }
        if progress {
            Poll::Ready(true)
        } else {
            Poll::Pending
        }
    }
    /// Ends every flow of a stack that stops. A TCP flow that is
    /// synchronized with a remote `live` accepts sends that remote one RST,
    /// as an abort does, and waits for no answer; every other flow goes
    /// without a segment. Waits for room in the transmit queue until
    /// `deadline` at most, and returns the number of resets handed to it.
    pub(crate) async fn reset_flows(
        &mut self,
        live: impl Fn(IpAddr) -> bool,
        deadline: tokio::time::Instant,
    ) -> usize {
        // Nothing that arrives is answered any more.
        self.device.rx = None;
        let mut resetting = Vec::new();
        for (_, entry) in self.flows.drain() {
            match entry {
                Entry::Tcp(flow) => {
                    let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
                    // A SYN-SENT flow has nothing to reset (RFC 9293,
                    // 3.10.7.2), and a closed one nobody to reset.
                    let synchronized = !matches!(
                        socket.state(),
                        tcp::State::Closed
                            | tcp::State::Listen
                            | tcp::State::SynSent
                            | tcp::State::TimeWait
                    );
                    if synchronized
                        && socket
                            .remote_endpoint()
                            .is_some_and(|remote| live(remote.addr.into()))
                    {
                        socket.abort();
                        resetting.push(flow);
                    } else {
                        // The socket goes first, as in `drive`.
                        self.sockets.remove(flow.handle);
                    }
                }
                Entry::Udp(flow) => {
                    self.sockets.remove(flow.handle);
                }
            }
        }
        let total = resetting.len();
        while !resetting.is_empty() {
            let now = self.now();
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
            // An aborted socket forgets its remote once its RST is out.
            resetting.retain(|flow| {
                let sent = self
                    .sockets
                    .get::<tcp::Socket>(flow.handle)
                    .remote_endpoint()
                    .is_none();
                if sent {
                    self.sockets.remove(flow.handle);
                }
                !sent
            });
            if resetting.is_empty() || tokio::time::Instant::now() >= deadline {
                break;
            }
            // The queue is full: wait for a slot, then emit the rest.
            match tokio::time::timeout_at(deadline, self.device.tx.reserve()).await {
                Ok(Ok(slot)) => drop(slot),
                Ok(Err(_)) | Err(_) => break,
            }
            tokio::task::yield_now().await;
        }
        let unsent = resetting.len();
        for flow in resetting {
            self.sockets.remove(flow.handle);
        }
        total - unsent
    }
    /// Gives the stack up but for its receiver of incoming packets, which
    /// closes its channel to the device. The receiver is to be kept while the
    /// device still runs: GotaTun ends its outgoing pump with its incoming one
    /// when a packet finds nowhere to go.
    pub(crate) fn into_incoming(self) -> mpsc::Receiver<P> {
        self.incoming
    }
    /// The look at what the flows hold: each one's send ring and pipes give
    /// back what they no longer use, and the next look is set while any of
    /// them still holds memory. Apart from the turn's visit of every flow,
    /// which then does nothing for the many that hold none.
    fn review_buffers(&mut self, now: Clock) {
        let mut held = false;
        for entry in self.flows.values_mut() {
            let Entry::Tcp(flow) = entry else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            let queued = socket.send_queue();
            flow.review_send_ring(queued);
            flow.fit_send_ring(socket, queued);
            held |=
                flow.review_receive_ring(socket) | flow.bridge.review() | flow.send_ring.is_some();
        }
        self.buffer_review = held.then(|| now + self.buffer_review_period);
    }
    fn command(&mut self, command: Command) {
        match command {
            Command::Tcp {
                local,
                remote,
                bridge,
                reply,
                flow,
                permit,
            } => {
                if flow.closed.load(Ordering::Acquire) || reply.is_closed() {
                    return;
                }
                // The receive ring is address space until data lands in it, and
                // the flow has no send ring until its application writes: an
                // open flow that is idle holds neither. Declared before the
                // socket, which a failed open drops first. A new mapping is
                // zero: no flow starts with bytes another left.
                let mut receive_ring = RingMemory::new(self.tcp_buffer);
                // This TCP crosses a real UDP path; respect congestion instead
                // of sending every flow's entire window into bounded queues.
                let mut socket = tcp_socket(
                    // SAFETY: the flow keeps the memory until its socket has
                    // left the set (see `TcpFlow::receive_ring`).
                    tcp::SocketBuffer::new(unsafe { receive_ring.lend() }),
                    tcp::SocketBuffer::new(Vec::new()),
                    P::TCP_RETRANSMISSION_FLOOR,
                );
                let port = self.next_port();
                if socket
                    .connect(
                        self.interface.context(),
                        endpoint(remote),
                        (IpAddress::from(local), port),
                    )
                    .is_err()
                {
                    let _ = reply.send(Err(Error::NoRoute));
                    return;
                }
                self.flows.insert(
                    flow.id,
                    Entry::Tcp(TcpFlow {
                        handle: self.sockets.add(socket),
                        flow,
                        _permit: permit,
                        port,
                        bridge,
                        reply: Some(reply),
                        deadline: Clock::now() + OPEN_TIMEOUT,
                        write_eof: false,
                        read_eof: false,
                        read_bytes: 0,
                        last_read: None,
                        receive_ring,
                        receive_ring_used: false,
                        receive_ring_busy: false,
                        send_ring: None,
                        send_peak: 0,
                        send_ring_fit: None,
                    }),
                );
            }
            Command::Udp {
                local,
                remote,
                incoming,
                reply,
                flow,
                permit,
            } => {
                if flow.closed.load(Ordering::Acquire) || reply.is_closed() {
                    return;
                }
                let mut socket = udp::Socket::new(
                    udp::PacketBuffer::new(
                        vec![udp::PacketMetadata::EMPTY; PACKET_QUEUE],
                        vec![0; self.mtu * PACKET_QUEUE],
                    ),
                    udp::PacketBuffer::new(
                        vec![udp::PacketMetadata::EMPTY; PACKET_QUEUE],
                        vec![0; self.mtu * PACKET_QUEUE],
                    ),
                );
                let port = self.next_port();
                if socket.bind((IpAddress::from(local), port)).is_err() {
                    let _ = reply.send(Err(Error::NoRoute));
                    return;
                }
                self.flows.insert(
                    flow.id,
                    Entry::Udp(UdpFlow {
                        handle: self.sockets.add(socket),
                        flow,
                        _permit: permit,
                        port,
                        remote: endpoint(remote),
                        incoming,
                    }),
                );
                let _ = reply.send(Ok(()));
            }
            Command::Send { id, payload, reply } => {
                let result = match self.flows.get(&id) {
                    Some(Entry::Udp(flow)) if !flow.flow.closed.load(Ordering::Acquire) => {
                        let socket = self.sockets.get_mut::<udp::Socket>(flow.handle);
                        match socket.send_slice(&payload, flow.remote) {
                            Ok(()) => Ok(UdpSendOutcome::Accepted),
                            Err(udp::SendError::BufferFull) => Ok(UdpSendOutcome::DroppedFull),
                            Err(_) => Err(Error::NoRoute),
                        }
                    }
                    _ => Err(Error::Closed),
                };
                let _ = reply.send(result);
            }
        }
    }
}
fn endpoint(addr: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(addr.ip().into(), addr.port())
}

struct Packets<P: IpPacket = Packet<Ip>> {
    tx: mpsc::Sender<P>,
    rx: Option<P>,
    mtu: usize,
}
struct Receive<P>(P);
struct Transmit<P: IpPacket> {
    permit: mpsc::OwnedPermit<P>,
    mtu: usize,
}
impl<P: IpPacket> Device for Packets<P> {
    type RxToken<'a> = Receive<P>;
    type TxToken<'a> = Transmit<P>;
    fn receive(&mut self, _: Instant) -> Option<(Receive<P>, Transmit<P>)> {
        self.rx.as_ref()?;
        let transmit = self.transmit(Instant::ZERO)?;
        Some((Receive(self.rx.take().unwrap()), transmit))
    }
    fn transmit(&mut self, _: Instant) -> Option<Transmit<P>> {
        Some(Transmit {
            permit: self.tx.clone().try_reserve_owned().ok()?,
            mtu: self.mtu,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // This backpressured packet channel is not a TCP receive window.
        // smoltcp uses max_burst_size to rewrite window fields after the TCP
        // socket has recorded its advertisement, causing the peer and socket
        // to disagree. Let each bounded TCP buffer advertise its real space;
        // transmit permits still enforce IP_PACKET_QUEUE independently.
        caps.max_burst_size = None;
        caps
    }
}
impl<P: IpPacket> RxToken for Receive<P> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        self.0.with_bytes(f)
    }
}
impl<P: IpPacket> TxToken for Transmit<P> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(len <= self.mtu, "smoltcp must respect the configured MTU");
        let mut bytes = BytesMut::zeroed(len);
        let result = f(&mut bytes);
        if let Some(packet) = P::from_ip_bytes(bytes) {
            self.permit.send(packet);
        }
        result
    }
}

#[cfg(test)]
mod ring_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };

    /// The stack's socket with rings of the largest size from the start, for
    /// tests that queue data on it themselves.
    fn test_socket(retransmission_floor: Option<smoltcp::time::Duration>) -> tcp::Socket<'static> {
        tcp_socket(
            tcp::SocketBuffer::new(vec![0; TCP_RECEIVE_BUDGET]),
            tcp::SocketBuffer::new(vec![0; TCP_SEND_BUDGET]),
            retransmission_floor,
        )
    }

    #[test]
    fn tcp_egress_batches_without_starving_a_bounded_device() {
        for (burst, capacity) in [
            (1, 128),
            (8, 128),
            (16, 128),
            (32, 128),
            (8, 1),
            (16, 1),
            (32, 1),
        ] {
            let (tx, mut outgoing) = mpsc::channel(capacity);
            let mut device = Packets::<Packet<Ip>> {
                tx,
                rx: None,
                mtu: 1420,
            };
            let mut interface = Interface::new(
                InterfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                Instant::ZERO,
            );
            interface.set_round_robin_egress(true);
            interface.set_tcp_egress_burst(burst);
            let local = Ipv4Address::new(10, 44, 0, 2);
            let remote = Ipv4Address::new(10, 44, 0, 1);
            interface.update_ip_addrs(|addresses| {
                addresses.push(IpCidr::new(local.into(), 24)).unwrap();
            });
            let mut sockets = SocketSet::new(vec![]);
            let hole = sockets.add(udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 16]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 16]),
            ));
            let mut handles = Vec::new();
            for port in [40000, 40001] {
                let mut socket = test_socket(None);
                socket
                    .connect(interface.context(), (remote, 80), (local, port))
                    .unwrap();
                let handle = sockets.add(socket);
                handles.push(handle);
                interface.poll(Instant::ZERO, &mut device, &mut sockets);
                let syn = outgoing.try_recv().unwrap().into_bytes();
                let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
                let syn = TcpPacket::new_checked(ip.payload()).unwrap();
                assert_eq!(syn.src_port(), port);
                let repr = TcpRepr {
                    src_port: 80,
                    dst_port: port,
                    control: TcpControl::Syn,
                    seq_number: TcpSeqNumber(1000),
                    ack_number: Some(syn.seq_number() + 1),
                    window_len: u16::MAX,
                    window_scale: Some(0),
                    max_seg_size: Some(1380),
                    sack_permitted: true,
                    sack_ranges: [None; 3],
                    timestamp: None,
                    payload: &[],
                };
                let ip_repr = Ipv4Repr {
                    src_addr: remote,
                    dst_addr: local,
                    next_header: IpProtocol::Tcp,
                    payload_len: repr.buffer_len(),
                    hop_limit: 64,
                };
                let mut bytes = BytesMut::zeroed(ip_repr.buffer_len() + repr.buffer_len());
                let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
                ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
                repr.emit(
                    &mut TcpPacket::new_unchecked(ip.payload_mut()),
                    &remote.into(),
                    &local.into(),
                    &ChecksumCapabilities::default(),
                );
                device.rx = Some(Packet::from_bytes(bytes).try_into_ip().unwrap());
                interface.poll(Instant::from_millis(1), &mut device, &mut sockets);
                assert_eq!(
                    sockets.get::<tcp::Socket>(handle).state(),
                    tcp::State::Established
                );
                while outgoing.try_recv().is_ok() {}
            }
            sockets.remove(hole); // Stable socket handles contain an initial gap.
            for handle in handles {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                // Exercise scheduler bounds independently of the initial Reno
                // window; production sockets keep Reno and its congestion cap.
                socket.set_congestion_control(tcp::CongestionControl::None);
                socket.send_slice(&[42; 64 * 1024]).unwrap();
            }
            if capacity == 1 {
                for expected in [40000, 40001, 40000, 40001] {
                    interface.poll_egress(Instant::from_millis(2), &mut device, &mut sockets);
                    let packet = outgoing.try_recv().unwrap().into_bytes();
                    let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(!tcp.payload().is_empty());
                    assert_eq!(
                        tcp.src_port(),
                        expected,
                        "a partial burst must yield to the other socket"
                    );
                    assert!(outgoing.try_recv().is_err());
                }
            } else {
                interface.poll_egress(Instant::from_millis(2), &mut device, &mut sockets);
                let mut ports = Vec::new();
                while let Ok(packet) = outgoing.try_recv() {
                    let bytes = packet.into_bytes();
                    let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(!tcp.payload().is_empty());
                    ports.push(tcp.src_port());
                }
                let expected: Vec<_> = [40000, 40001]
                    .into_iter()
                    .flat_map(|p| std::iter::repeat_n(p, burst))
                    .collect();
                assert_eq!(
                    ports, expected,
                    "one scan must emit only the configured bounded burst per socket"
                );
            }
        }
    }

    #[test]
    fn bounded_device_egress_does_not_starve_later_sockets() {
        for (enabled, expected_ports) in [
            (false, [40000, 40000, 40001, 40001]),
            (true, [40000, 40001, 40000, 40001]),
        ] {
            let (tx, mut outgoing) = mpsc::channel(1);
            let mut device = Packets::<Packet<Ip>> {
                tx,
                rx: None,
                mtu: 1420,
            };
            let mut interface = Interface::new(
                InterfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                Instant::ZERO,
            );
            interface.set_round_robin_egress(enabled);
            let local = Ipv4Address::new(10, 44, 0, 2);
            let remote = Ipv4Address::new(10, 44, 0, 1);
            interface.update_ip_addrs(|addresses| {
                addresses.push(IpCidr::new(local.into(), 24)).unwrap();
            });
            let mut sockets = SocketSet::new(vec![]);
            assert_eq!(
                interface.poll_egress(Instant::ZERO, &mut device, &mut sockets),
                PollResult::None
            );
            let hole = sockets.add(udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 16]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 16]),
            ));
            for port in [40000, 40001] {
                let mut socket = udp::Socket::new(
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 16]),
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 16]),
                );
                socket.bind((IpAddress::from(local), port)).unwrap();
                for _ in 0..2 {
                    socket.send_slice(b"data", (remote, 80)).unwrap();
                }
                sockets.add(socket);
            }
            sockets.remove(hole); // Stable handles can leave holes before the cursor.
            for expected in expected_ports {
                interface.poll_egress(Instant::ZERO, &mut device, &mut sockets);
                let packet = outgoing.try_recv().unwrap().into_bytes();
                let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
                let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
                assert_eq!(
                    udp.src_port(),
                    expected,
                    "a busy first socket must not monopolize a one-packet device"
                );
                assert!(outgoing.try_recv().is_err());
            }
        }
    }

    #[test]
    fn tcp_advertises_receive_window_instead_of_packet_queue_depth() {
        let (tx, mut outgoing) = mpsc::channel(PACKET_QUEUE);
        let mut device = Packets::<Packet<Ip>> {
            tx,
            rx: None,
            mtu: 1420,
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        let local = Ipv4Address::new(10, 44, 0, 2);
        let remote = Ipv4Address::new(10, 44, 0, 1);
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(local.into(), 24)).unwrap();
        });
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RECEIVE_BUDGET]),
            tcp::SocketBuffer::new(vec![0; TCP_SEND_BUDGET]),
        );
        socket
            .connect(interface.context(), (remote, 80), (local, 40000))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        sockets.add(socket);
        interface.poll(Instant::ZERO, &mut device, &mut sockets);
        let packet = outgoing.try_recv().expect("outgoing TCP SYN");
        let bytes = packet.into_bytes();
        let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn());
        // SYN's window is unscaled. The packet adapter must preserve the TCP
        // stack's receive-window advertisement, including its scaling offer.
        // Packet-queue capacity is independently enforced by transmit permits.
        assert_eq!(tcp.window_len(), u16::MAX);
        let repr = TcpRepr::parse(
            &tcp,
            &local.into(),
            &remote.into(),
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        assert!(repr.window_scale.is_some_and(|scale| scale > 0));
    }

    #[test]
    fn tcp_reacknowledges_each_retransmitted_data_packet() {
        reacknowledges_data(false);
        reacknowledges_data(true);
    }

    fn reacknowledges_data(peer_timestamps: bool) {
        let local = Ipv4Address::new(10, 44, 0, 2);
        let remote = Ipv4Address::new(10, 44, 0, 1);
        let (tx, mut outgoing) = mpsc::channel(PACKET_QUEUE);
        let mut device = Packets::<Packet<Ip>> {
            tx,
            rx: None,
            mtu: 1420,
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(local.into(), 24)).unwrap();
        });
        let mut socket = test_socket(None);
        socket
            .connect(interface.context(), (remote, 80), (local, 40000))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        interface.poll(Instant::ZERO, &mut device, &mut sockets);
        let syn = outgoing.try_recv().unwrap().into_bytes();
        let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
        let syn_repr = TcpRepr::parse(
            &TcpPacket::new_checked(ip.payload()).unwrap(),
            &local.into(),
            &remote.into(),
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        assert!(syn_repr.timestamp.is_some());
        let seq = syn_repr.seq_number + 1;
        let packet = |syn: bool| {
            let repr = TcpRepr {
                src_port: 80,
                dst_port: 40000,
                control: if syn {
                    TcpControl::Syn
                } else {
                    TcpControl::Psh
                },
                seq_number: TcpSeqNumber(if syn { 1000 } else { 1001 }),
                ack_number: Some(seq),
                window_len: u16::MAX,
                window_scale: if syn { Some(0) } else { None },
                max_seg_size: if syn { Some(1380) } else { None },
                sack_permitted: syn,
                sack_ranges: [None; 3],
                timestamp: peer_timestamps
                    .then(|| smoltcp::wire::TcpTimestampRepr::new(if syn { 100 } else { 200 }, 0)),
                payload: if syn { &[] } else { &[42] },
            };
            let ip_repr = Ipv4Repr {
                src_addr: remote,
                dst_addr: local,
                next_header: IpProtocol::Tcp,
                payload_len: repr.buffer_len(),
                hop_limit: 64,
            };
            let mut bytes = BytesMut::zeroed(ip_repr.buffer_len() + repr.buffer_len());
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
            repr.emit(
                &mut TcpPacket::new_unchecked(ip.payload_mut()),
                &remote.into(),
                &local.into(),
                &ChecksumCapabilities::default(),
            );
            Packet::from_bytes(bytes).try_into_ip().unwrap()
        };
        device.rx = Some(packet(true));
        interface.poll(Instant::from_millis(1), &mut device, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        while outgoing.try_recv().is_ok() {}
        device.rx = Some(packet(false));
        interface.poll(Instant::from_millis(2), &mut device, &mut sockets);
        let mut byte = [0];
        assert_eq!(
            sockets
                .get_mut::<tcp::Socket>(handle)
                .recv_slice(&mut byte)
                .unwrap(),
            1
        );
        assert_eq!(byte, [42]);
        interface.poll(Instant::from_millis(20), &mut device, &mut sockets);
        while outgoing.try_recv().is_ok() {}
        // Model lost acknowledgements: the peer resends already consumed data.
        // Every retry needs an ACK; challenge-ACK throttling must not suppress
        // ordinary data ACKs and force another retransmission timeout.
        for now in [21, 22] {
            device.rx = Some(packet(false));
            interface.poll(Instant::from_millis(now), &mut device, &mut sockets);
            let bytes = outgoing
                .try_recv()
                .expect("ACK for retransmitted data")
                .into_bytes();
            let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
            let ack = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(ack.ack());
            assert_eq!(ack.ack_number(), TcpSeqNumber(1002));
            assert!(ack.payload().is_empty());
            let ack_repr = TcpRepr::parse(
                &ack,
                &local.into(),
                &remote.into(),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(
                ack_repr.timestamp.map(|t| t.tsecr),
                peer_timestamps.then_some(200)
            );
        }
    }

    #[test]
    fn tcp_acknowledges_at_once_what_refills_a_gap_past_the_assembler() {
        // The out-of-order ranges a socket keeps: `assembler-max-segment-count-32`
        // in this crate's manifest. smoltcp's default is 4.
        const RANGES: usize = smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT;
        assert_eq!(RANGES, 32);
        let local = Ipv4Address::new(10, 44, 0, 2);
        let remote = Ipv4Address::new(10, 44, 0, 1);
        let (tx, mut outgoing) = mpsc::channel(PACKET_QUEUE);
        let mut device = Packets::<Packet<Ip>> {
            tx,
            rx: None,
            mtu: 1420,
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(local.into(), 24)).unwrap();
        });
        let mut socket = test_socket(None);
        assert!(socket.quick_ack());
        assert!(socket.ack_delay().is_some());
        socket
            .connect(interface.context(), (remote, 80), (local, 40000))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        interface.poll(Instant::ZERO, &mut device, &mut sockets);
        let syn = outgoing.try_recv().unwrap().into_bytes();
        let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
        let seq = TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1;
        // The peer's SYN, or one octet of its data at `offset`.
        let packet = |offset: Option<usize>| {
            let repr = TcpRepr {
                src_port: 80,
                dst_port: 40000,
                control: if offset.is_none() {
                    TcpControl::Syn
                } else {
                    TcpControl::None
                },
                seq_number: TcpSeqNumber(1000) + offset.map_or(0, |offset| offset + 1),
                ack_number: Some(seq),
                window_len: u16::MAX,
                window_scale: offset.is_none().then_some(0),
                max_seg_size: offset.is_none().then_some(1380),
                sack_permitted: offset.is_none(),
                sack_ranges: [None; 3],
                timestamp: None,
                payload: if offset.is_none() { &[] } else { &[42] },
            };
            let ip_repr = Ipv4Repr {
                src_addr: remote,
                dst_addr: local,
                next_header: IpProtocol::Tcp,
                payload_len: repr.buffer_len(),
                hop_limit: 64,
            };
            let mut bytes = BytesMut::zeroed(ip_repr.buffer_len() + repr.buffer_len());
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
            repr.emit(
                &mut TcpPacket::new_unchecked(ip.payload_mut()),
                &remote.into(),
                &local.into(),
                &ChecksumCapabilities::default(),
            );
            Packet::from_bytes(bytes).try_into_ip().unwrap()
        };
        // Every packet arrives within the same millisecond, so no ACK below
        // is one the delayed ACK timer released. Returns the ACKs sent in
        // answer to the octet at `offset`, as offsets acknowledged.
        let mut deliver = |offset: Option<usize>| {
            device.rx = Some(packet(offset));
            interface.poll(Instant::from_millis(1), &mut device, &mut sockets);
            let mut acks = Vec::new();
            while let Ok(packet) = outgoing.try_recv() {
                let bytes = packet.into_bytes();
                let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(tcp.ack() && tcp.payload().is_empty());
                acks.push(tcp.ack_number() - TcpSeqNumber(1001));
            }
            acks
        };
        assert_eq!(deliver(None), [0]);
        // Every second octet: each is one more range beyond a hole, until
        // the socket has no room for the last one and drops it.
        for n in 0..=RANGES {
            assert_eq!(deliver(Some(2 * n + 1)), [0]);
        }
        // The octets in between, up to the last range kept.
        for n in 0..RANGES {
            assert_eq!(deliver(Some(2 * n)), [2 * n + 2]);
        }
        // The data in order now ends at 2 * RANGES with nothing held beyond
        // it, and the peer has sent two octets more. It resends them one at
        // a time, as Xray-core's server does, and waits for each ACK.
        assert_eq!(deliver(Some(2 * RANGES)), [2 * RANGES + 1]);
        assert_eq!(deliver(Some(2 * RANGES + 1)), [2 * RANGES + 2]);
        // Nothing is missing any more, and the ACK is delayed again.
        assert!(deliver(Some(2 * RANGES + 2)).is_empty());
        let mut received = [0; 2 * RANGES + 4];
        assert_eq!(
            sockets
                .get_mut::<tcp::Socket>(handle)
                .recv_slice(&mut received)
                .unwrap(),
            2 * RANGES + 3
        );
    }

    #[test]
    fn tcp_initial_window_allows_ten_segments_without_an_ack() {
        let local = Ipv4Address::new(10, 44, 0, 2);
        let remote = Ipv4Address::new(10, 44, 0, 1);
        let (tx, mut outgoing) = mpsc::channel(PACKET_QUEUE);
        let mut device = Packets::<Packet<Ip>> {
            tx,
            rx: None,
            mtu: 1420,
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(local.into(), 24)).unwrap();
        });
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RECEIVE_BUDGET]),
            tcp::SocketBuffer::new(vec![0; TCP_SEND_BUDGET]),
        );
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        assert!(socket.set_reno_initial_window(10));
        socket
            .connect(interface.context(), (remote, 80), (local, 40000))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        interface.poll(Instant::ZERO, &mut device, &mut sockets);
        let syn = outgoing.try_recv().unwrap().into_bytes();
        let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
        let seq = TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1;
        let packet = |syn: bool| {
            let repr = TcpRepr {
                src_port: 80,
                dst_port: 40000,
                control: if syn {
                    TcpControl::Syn
                } else {
                    TcpControl::Psh
                },
                seq_number: TcpSeqNumber(if syn { 1000 } else { 1001 }),
                ack_number: Some(seq),
                window_len: u16::MAX,
                window_scale: if syn { Some(0) } else { None },
                max_seg_size: if syn { Some(1380) } else { None },
                sack_permitted: syn,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: if syn { &[] } else { &[42] },
            };
            let ip_repr = Ipv4Repr {
                src_addr: remote,
                dst_addr: local,
                next_header: IpProtocol::Tcp,
                payload_len: repr.buffer_len(),
                hop_limit: 64,
            };
            let mut bytes = BytesMut::zeroed(ip_repr.buffer_len() + repr.buffer_len());
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
            repr.emit(
                &mut TcpPacket::new_unchecked(ip.payload_mut()),
                &remote.into(),
                &local.into(),
                &ChecksumCapabilities::default(),
            );
            Packet::from_bytes(bytes).try_into_ip().unwrap()
        };
        device.rx = Some(packet(true));
        interface.poll(Instant::from_millis(1), &mut device, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        while outgoing.try_recv().is_ok() {}
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(&[7; 64 * 1024])
            .unwrap();
        let mut payload_bytes = 0;
        loop {
            interface.poll(Instant::from_millis(2), &mut device, &mut sockets);
            let mut packets = 0;
            while let Ok(packet) = outgoing.try_recv() {
                let bytes = packet.into_bytes();
                let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                payload_bytes += tcp.payload().len();
                packets += 1;
            }
            if packets == 0 {
                break;
            }
        }
        // The negotiated MSS is 1380. A bounded IW10 should fill ten segments
        // before another ACK, without disabling congestion or receiver limits.
        assert_eq!(payload_bytes, 10 * 1380);
    }

    #[test]
    fn tcp_repairs_a_burst_loss_without_the_retransmission_timer() {
        // WireGuard's sockets: what only the timer can resend waits the
        // second of RFC 6298.
        assert_eq!(<Packet<Ip> as IpPacket>::TCP_RETRANSMISSION_FLOOR, None);
        burst_loss_is_repaired_and_a_lost_tail_waits_for_the_timer(None, 1000);
    }

    #[test]
    fn connect_ip_tcp_resends_a_lost_tail_after_the_retransmission_floor() {
        let floor = <Bytes as IpPacket>::TCP_RETRANSMISSION_FLOOR;
        assert_eq!(floor, Some(TCP_RETRANSMISSION_FLOOR));
        burst_loss_is_repaired_and_a_lost_tail_waits_for_the_timer(
            floor,
            TCP_RETRANSMISSION_FLOOR.total_millis() as i64,
        );
    }

    // The timer fires `timer` milliseconds past the round trip.
    fn burst_loss_is_repaired_and_a_lost_tail_waits_for_the_timer(
        retransmission_floor: Option<smoltcp::time::Duration>,
        timer: i64,
    ) {
        const MSS: usize = 1380;
        let local = Ipv4Address::new(10, 44, 0, 2);
        let remote = Ipv4Address::new(10, 44, 0, 1);
        let (tx, mut outgoing) = mpsc::channel(PACKET_QUEUE);
        let mut device = Packets::<Packet<Ip>> {
            tx,
            rx: None,
            mtu: 1420,
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(local.into(), 24)).unwrap();
        });
        interface.set_tcp_egress_burst(32);
        let mut socket = test_socket(retransmission_floor);
        socket
            .connect(interface.context(), (remote, 80), (local, 40000))
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        interface.poll(Instant::ZERO, &mut device, &mut sockets);
        let syn = outgoing.try_recv().unwrap().into_bytes();
        let ip = Ipv4Packet::new_checked(&syn[..]).unwrap();
        let start = TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1;
        // What the peer answers: its SYN, or an ACK of `acked` octets that
        // reports the octets `sacked` as held beyond a hole.
        let answer = |acked: Option<usize>, sacked: Option<(usize, usize)>| {
            let repr = TcpRepr {
                src_port: 80,
                dst_port: 40000,
                control: if acked.is_none() {
                    TcpControl::Syn
                } else {
                    TcpControl::None
                },
                seq_number: TcpSeqNumber(if acked.is_none() { 1000 } else { 1001 }),
                ack_number: Some(start + acked.unwrap_or(0)),
                window_len: u16::MAX,
                window_scale: acked.is_none().then_some(0),
                max_seg_size: acked.is_none().then_some(MSS as u16),
                sack_permitted: acked.is_none(),
                sack_ranges: [
                    sacked.map(|(left, right)| ((start + left).0 as u32, (start + right).0 as u32)),
                    None,
                    None,
                ],
                timestamp: None,
                payload: &[],
            };
            let ip_repr = Ipv4Repr {
                src_addr: remote,
                dst_addr: local,
                next_header: IpProtocol::Tcp,
                payload_len: repr.buffer_len(),
                hop_limit: 64,
            };
            let mut bytes = BytesMut::zeroed(ip_repr.buffer_len() + repr.buffer_len());
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip_repr.emit(&mut ip, &ChecksumCapabilities::default());
            repr.emit(
                &mut TcpPacket::new_unchecked(ip.payload_mut()),
                &remote.into(),
                &local.into(),
                &ChecksumCapabilities::default(),
            );
            Packet::from_bytes(bytes).try_into_ip().unwrap()
        };
        // Offsets, from the first octet queued, of the data segments sent.
        let mut sent = |interface: &mut Interface,
                        device: &mut Packets<Packet<Ip>>,
                        sockets: &mut SocketSet<'_>,
                        now: i64| {
            let mut offsets = Vec::new();
            loop {
                interface.poll(Instant::from_millis(now), device, sockets);
                let before = offsets.len();
                while let Ok(packet) = outgoing.try_recv() {
                    let bytes = packet.into_bytes();
                    let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    if !tcp.payload().is_empty() {
                        assert_eq!(tcp.payload().len(), MSS);
                        offsets.push((tcp.seq_number() - start) / MSS);
                    }
                }
                if offsets.len() == before {
                    return offsets;
                }
            }
        };
        device.rx = Some(answer(None, None));
        assert!(sent(&mut interface, &mut device, &mut sockets, 1).is_empty());
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(&[7; 64 * 1024])
            .unwrap();
        assert_eq!(
            sent(&mut interface, &mut device, &mut sockets, 2),
            (0..10).collect::<Vec<_>>()
        );

        // The first three segments are lost with one burst. The peer says
        // what it holds; the hole is resent at once.
        device.rx = Some(answer(Some(0), Some((3 * MSS, 10 * MSS))));
        assert_eq!(sent(&mut interface, &mut device, &mut sockets, 3), [0]);
        // Each ACK that stops short of the flight names the next loss.
        device.rx = Some(answer(Some(MSS), Some((3 * MSS, 10 * MSS))));
        assert_eq!(sent(&mut interface, &mut device, &mut sockets, 4), [1]);
        device.rx = Some(answer(Some(2 * MSS), Some((3 * MSS, 10 * MSS))));
        assert_eq!(sent(&mut interface, &mut device, &mut sockets, 5), [2]);
        // The flight is whole after three round trips, and the halved
        // window takes new data.
        device.rx = Some(answer(Some(10 * MSS), None));
        assert_eq!(
            sent(&mut interface, &mut device, &mut sockets, 6),
            [10, 11, 12, 13, 14]
        );

        // Nothing comes back for those, and only the timer can tell.
        assert!(sent(&mut interface, &mut device, &mut sockets, 6 + timer - 1).is_empty());
        assert_eq!(
            sent(&mut interface, &mut device, &mut sockets, 6 + timer + 50),
            [10]
        );
    }
}
