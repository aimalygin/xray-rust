use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::{mpsc, Mutex, Notify};

const TCP_SLOW_FLOW_EVENT_CAPACITY: usize = 64;
const TCP_FLOW_SUMMARY_EVENT_CAPACITY: usize = 64;
const TCP_REMOTE_WRITE_SLOW_EVENT_CAPACITY: usize = 64;
const TCP_OPEN_ERROR_EVENT_CAPACITY: usize = 64;
const UDP_SLOW_FLOW_EVENT_CAPACITY: usize = 64;
const UDP_RESPONSE_GAP_EVENT_CAPACITY: usize = 64;
const UDP_QUIC_BLOCKED_EVENT_CAPACITY: usize = 256;
/// Bytes each queue slot may hold on average. A queue of `depth` packets
/// holds at most `depth × 1500` bytes, as it did before the MTU could grow
/// beyond 1500, so a jumbo MTU does not multiply its worst-case memory; at an
/// MTU of 1500 or less the packet count binds first and nothing changes.
const QUEUE_BYTES_PER_SLOT: usize = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunConfig {
    pub mtu: usize,
    /// Queue depths of zero are treated as a minimum capacity of one packet.
    pub queue_depth: usize,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunError {
    #[error("packet length {len} exceeds mtu {mtu}")]
    PacketTooLarge { len: usize, mtu: usize },
    #[error("tun queue is full")]
    QueueFull,
    #[error("tun queue is closed")]
    QueueClosed,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunStats {
    pub inbound_packets: u64,
    pub outbound_packets: u64,
    pub dropped_packets: u64,
    pub inbound_dropped_packets: u64,
    pub outbound_dropped_packets: u64,
    pub tcp_stack_to_remote_bytes: u64,
    pub tcp_remote_written_bytes: u64,
    pub tcp_remote_read_bytes: u64,
    pub tcp_backpressure_events: u64,
    pub tcp_stack_to_remote_backpressure_events: u64,
    pub tcp_remote_to_stack_backpressure_events: u64,
    pub tcp_remote_write_batches: u64,
    pub tcp_remote_write_batch_messages: u64,
    pub tcp_remote_write_batch_max_messages: u64,
    pub tcp_remote_write_batch_max_bytes: u64,
    pub tcp_remote_write_wait_events: u64,
    pub tcp_remote_write_wait_ms_total: u64,
    pub tcp_remote_write_wait_ms_max: u64,
    pub tcp_remote_flush_wait_events: u64,
    pub tcp_remote_flush_wait_ms_total: u64,
    pub tcp_remote_flush_wait_ms_max: u64,
    pub tcp_pending_remote_bytes: u64,
    pub tcp_pending_remote_flows: u64,
    pub tcp_pending_remote_max_bytes: u64,
    pub tcp_pending_upload_bytes: u64,
    pub tcp_pending_upload_max_bytes: u64,
    pub tcp_pending_total_bytes: u64,
    pub tcp_remote_buffer_limit_bytes: u64,
    pub tcp_buffer_hard_limit_bytes: u64,
    pub tcp_remote_buffer_pressure_active: bool,
    pub tcp_remote_write_errors: u64,
    pub tcp_remote_closed_events: u64,
    pub tcp_remote_read_errors: u64,
    pub tcp_open_errors: u64,
    pub tcp_open_events: u64,
    pub tcp_open_duration_ms_total: u64,
    pub tcp_open_duration_ms_max: u64,
    pub tcp_first_byte_events: u64,
    pub tcp_first_byte_duration_ms_total: u64,
    pub tcp_first_byte_duration_ms_max: u64,
    pub tcp443_open_events: u64,
    pub tcp443_open_duration_ms_total: u64,
    pub tcp443_open_duration_ms_max: u64,
    pub tcp443_first_byte_events: u64,
    pub tcp443_first_byte_duration_ms_total: u64,
    pub tcp443_first_byte_duration_ms_max: u64,
    pub active_tcp_flows: u64,
    pub active_udp_flows: u64,
    pub udp_flow_limit: u64,
    pub udp_budget_drops: u64,
    /// UDP flows evicted to make room for new ones. A destination joined to
    /// a full-cone leg, which shares the leg's socket or session, counts as
    /// one.
    pub udp_evicted_flows: u64,
    pub udp_channel_dropped_packets: u64,
    pub udp_remote_open_events: u64,
    pub udp_remote_udp443_open_events: u64,
    pub udp_remote_written_bytes: u64,
    pub udp_remote_read_bytes: u64,
    pub udp_open_errors: u64,
    pub udp_vision_udp443_rejections: u64,
    pub udp_remote_write_errors: u64,
    pub udp_remote_read_errors: u64,
    pub udp_remote_closed_events: u64,
    pub udp_quic_blocked_packets: u64,
    pub inbound_queue_depth: u64,
    pub outbound_queue_depth: u64,
    pub inbound_queue_max_packets: u64,
    pub outbound_queue_max_packets: u64,
    pub tun_fd_write_batches: u64,
    pub tun_fd_write_batch_packets: u64,
    pub tun_fd_write_batch_max_packets: u64,
    pub tun_fd_read_loop_exits: u64,
    pub tun_fd_write_loop_exits: u64,
    pub tun_fd_transient_io_errors: u64,
    /// UDP datagrams larger than the outbound path admits, dropped one by
    /// one with an ICMP "packet too big" back to the host; the flow stays up.
    pub udp_oversize_datagrams: u64,
    /// Turns of the TUN runtime loop: one per wakeup of the task that owns the
    /// packet stack. The path counters from here on are always on, start at
    /// zero with the endpoint and wrap modulo 2^64, so the difference of two
    /// snapshots, taken with `wrapping_sub`, is the count in between.
    pub tun_loop_turns: u64,
    /// Passes of the packet stack over its sockets: each `Interface::poll`,
    /// and each ingress-plus-egress drive of the runtime loop.
    pub tun_stack_polls: u64,
    /// `read` calls the fd-backed pump made on the TUN descriptor.
    pub tun_fd_read_calls: u64,
    /// Those of them that returned no packet because none was ready (`EAGAIN`).
    pub tun_fd_read_would_block: u64,
    /// `write`/`writev` calls the fd-backed pump made on the TUN descriptor,
    /// including those that returned `EAGAIN`.
    pub tun_fd_write_calls: u64,
}

/// Counters with one writing task each, kept on their own cache line (128
/// bytes on Apple silicon) so that task's adds do not contend with others.
#[repr(align(128))]
#[derive(Default)]
struct PathCounterLine([AtomicU64; 2]);

impl PathCounterLine {
    fn add(&self, index: usize, count: u64) {
        if count > 0 {
            self.0[index].fetch_add(count, Ordering::Relaxed);
        }
    }

    fn get(&self, index: usize) -> u64 {
        self.0[index].load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunTcpBufferState {
    pub remote_bytes: usize,
    pub remote_flows: usize,
    pub remote_max_bytes: usize,
    pub upload_bytes: usize,
    pub upload_max_bytes: usize,
    pub total_bytes: usize,
    pub per_flow_limit_bytes: usize,
    pub hard_limit_bytes: usize,
    pub pressure_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunTcpSlowFlowKind {
    Open,
    FirstByte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpSlowFlowEvent {
    pub kind: TunTcpSlowFlowKind,
    pub target: String,
    pub open_duration_ms: u64,
    pub first_byte_duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpFlowSummaryEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub closed: bool,
    pub duration_ms: u64,
    pub open_duration_ms: u64,
    pub first_byte_duration_ms: u64,
    pub remote_read_bytes: u64,
    pub ms_to_64kib: u64,
    pub ms_to_128kib: u64,
    pub ms_to_256kib: u64,
    pub ms_to_512kib: u64,
    pub ms_to_1mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpRemoteWriteSlowEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub duration_ms: u64,
    pub bytes: u64,
    pub messages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpOpenErrorEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub error: String,
    /// The cause of `error` in one fixed word. Unlike the text of `error`, it
    /// names no address, so it can go to a log.
    pub category: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpSlowFlowEvent {
    pub target: String,
    pub first_response_duration_ms: u64,
    pub written_bytes: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpResponseGapEvent {
    pub target: String,
    pub response_gap_duration_ms: u64,
    pub written_bytes: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpQuicBlockedEvent {
    pub target: String,
    pub bytes: u64,
}

pub struct TunEndpoint {
    config: TunConfig,
    inbound_tx: mpsc::Sender<Bytes>,
    inbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    outbound_tx: mpsc::Sender<Bytes>,
    outbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    inbound_queued_bytes: AtomicUsize,
    outbound_queued_bytes: AtomicUsize,
    inbound_queue_depth: usize,
    outbound_queue_depth: usize,
    inbound_packets: AtomicU64,
    outbound_packets: AtomicU64,
    dropped_packets: AtomicU64,
    inbound_dropped_packets: AtomicU64,
    outbound_dropped_packets: AtomicU64,
    inbound_queue_max_packets: AtomicU64,
    outbound_queue_max_packets: AtomicU64,
    tun_fd_write_batches: AtomicU64,
    tun_fd_write_batch_packets: AtomicU64,
    tun_fd_write_batch_max_packets: AtomicU64,
    tun_fd_read_loop_exits: AtomicU64,
    tun_fd_write_loop_exits: AtomicU64,
    tun_fd_transient_io_errors: AtomicU64,
    udp_oversize_datagrams: AtomicU64,
    /// Loop turns and stack polls; fd reads and reads that would block; fd
    /// write calls. Each task adds its own counts once per turn.
    loop_counts: PathCounterLine,
    fd_read_counts: PathCounterLine,
    fd_write_counts: PathCounterLine,
    tcp_stack_to_remote_bytes: AtomicU64,
    tcp_remote_written_bytes: AtomicU64,
    tcp_remote_read_bytes: AtomicU64,
    tcp_backpressure_events: AtomicU64,
    tcp_stack_to_remote_backpressure_events: AtomicU64,
    tcp_remote_to_stack_backpressure_events: AtomicU64,
    tcp_remote_write_batches: AtomicU64,
    tcp_remote_write_batch_messages: AtomicU64,
    tcp_remote_write_batch_max_messages: AtomicU64,
    tcp_remote_write_batch_max_bytes: AtomicU64,
    tcp_remote_write_wait_events: AtomicU64,
    tcp_remote_write_wait_ms_total: AtomicU64,
    tcp_remote_write_wait_ms_max: AtomicU64,
    tcp_remote_flush_wait_events: AtomicU64,
    tcp_remote_flush_wait_ms_total: AtomicU64,
    tcp_remote_flush_wait_ms_max: AtomicU64,
    tcp_pending_remote_bytes: AtomicU64,
    tcp_pending_remote_flows: AtomicU64,
    tcp_pending_remote_max_bytes: AtomicU64,
    tcp_pending_upload_bytes: AtomicU64,
    tcp_pending_upload_max_bytes: AtomicU64,
    tcp_pending_total_bytes: AtomicU64,
    tcp_remote_buffer_limit_bytes: AtomicU64,
    tcp_buffer_hard_limit_bytes: AtomicU64,
    tcp_remote_buffer_pressure_active: AtomicBool,
    tcp_remote_write_errors: AtomicU64,
    tcp_remote_closed_events: AtomicU64,
    tcp_remote_read_errors: AtomicU64,
    tcp_open_errors: AtomicU64,
    tcp_open_events: AtomicU64,
    tcp_open_duration_ms_total: AtomicU64,
    tcp_open_duration_ms_max: AtomicU64,
    tcp_first_byte_events: AtomicU64,
    tcp_first_byte_duration_ms_total: AtomicU64,
    tcp_first_byte_duration_ms_max: AtomicU64,
    tcp443_open_events: AtomicU64,
    tcp443_open_duration_ms_total: AtomicU64,
    tcp443_open_duration_ms_max: AtomicU64,
    tcp443_first_byte_events: AtomicU64,
    tcp443_first_byte_duration_ms_total: AtomicU64,
    tcp443_first_byte_duration_ms_max: AtomicU64,
    active_tcp_flows: AtomicU64,
    active_udp_flows: AtomicU64,
    udp_flow_limit: AtomicU64,
    udp_budget_drops: AtomicU64,
    udp_evicted_flows: AtomicU64,
    udp_channel_dropped_packets: AtomicU64,
    udp_remote_open_events: AtomicU64,
    udp_remote_udp443_open_events: AtomicU64,
    udp_remote_written_bytes: AtomicU64,
    udp_remote_read_bytes: AtomicU64,
    udp_open_errors: AtomicU64,
    udp_vision_udp443_rejections: AtomicU64,
    udp_remote_write_errors: AtomicU64,
    udp_remote_read_errors: AtomicU64,
    udp_remote_closed_events: AtomicU64,
    udp_quic_blocked_packets: AtomicU64,
    tcp_slow_flow_events: StdMutex<VecDeque<TunTcpSlowFlowEvent>>,
    tcp_flow_summary_events: StdMutex<VecDeque<TunTcpFlowSummaryEvent>>,
    tcp_remote_write_slow_events: StdMutex<VecDeque<TunTcpRemoteWriteSlowEvent>>,
    tcp_open_error_events: StdMutex<VecDeque<TunTcpOpenErrorEvent>>,
    udp_slow_flow_events: StdMutex<VecDeque<TunUdpSlowFlowEvent>>,
    udp_response_gap_events: StdMutex<VecDeque<TunUdpResponseGapEvent>>,
    udp_quic_blocked_events: StdMutex<VecDeque<TunUdpQuicBlockedEvent>>,
    closed: AtomicBool,
    closed_notify: Notify,
    /// Producers waiting in `push_inbound_waiting` for the inbound queue to
    /// have room, and the notification a dequeue sends them.
    inbound_waiters: AtomicUsize,
    inbound_space: Notify,
}

/// Why a packet was not queued; a full queue hands the packet back.
enum Refused {
    Full(Bytes),
    Other(TunError),
}

/// Counts one producer in `inbound_waiters` for as long as it lives, so a
/// waiting push that is dropped (cancelled) leaves no waiter behind.
struct InboundWaiter<'a>(&'a AtomicUsize);

impl<'a> InboundWaiter<'a> {
    fn register(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::SeqCst);
        Self(waiters)
    }
}

impl Drop for InboundWaiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl TunEndpoint {
    pub fn new(config: TunConfig) -> Self {
        let queue_depth = config.queue_depth.max(1);
        Self::new_with_queue_depths(config, queue_depth, queue_depth)
    }

    pub fn new_with_queue_depths(
        config: TunConfig,
        inbound_queue_depth: usize,
        outbound_queue_depth: usize,
    ) -> Self {
        let inbound_queue_depth = inbound_queue_depth.max(1);
        let outbound_queue_depth = outbound_queue_depth.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(inbound_queue_depth);
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_queue_depth);

        Self {
            config,
            inbound_tx,
            inbound_rx: Mutex::new(inbound_rx),
            outbound_tx,
            outbound_rx: Mutex::new(outbound_rx),
            inbound_queued_bytes: AtomicUsize::new(0),
            outbound_queued_bytes: AtomicUsize::new(0),
            inbound_queue_depth,
            outbound_queue_depth,
            inbound_packets: AtomicU64::new(0),
            outbound_packets: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            inbound_dropped_packets: AtomicU64::new(0),
            outbound_dropped_packets: AtomicU64::new(0),
            inbound_queue_max_packets: AtomicU64::new(0),
            outbound_queue_max_packets: AtomicU64::new(0),
            tun_fd_write_batches: AtomicU64::new(0),
            tun_fd_write_batch_packets: AtomicU64::new(0),
            tun_fd_write_batch_max_packets: AtomicU64::new(0),
            tun_fd_read_loop_exits: AtomicU64::new(0),
            tun_fd_write_loop_exits: AtomicU64::new(0),
            tun_fd_transient_io_errors: AtomicU64::new(0),
            udp_oversize_datagrams: AtomicU64::new(0),
            loop_counts: PathCounterLine::default(),
            fd_read_counts: PathCounterLine::default(),
            fd_write_counts: PathCounterLine::default(),
            tcp_stack_to_remote_bytes: AtomicU64::new(0),
            tcp_remote_written_bytes: AtomicU64::new(0),
            tcp_remote_read_bytes: AtomicU64::new(0),
            tcp_backpressure_events: AtomicU64::new(0),
            tcp_stack_to_remote_backpressure_events: AtomicU64::new(0),
            tcp_remote_to_stack_backpressure_events: AtomicU64::new(0),
            tcp_remote_write_batches: AtomicU64::new(0),
            tcp_remote_write_batch_messages: AtomicU64::new(0),
            tcp_remote_write_batch_max_messages: AtomicU64::new(0),
            tcp_remote_write_batch_max_bytes: AtomicU64::new(0),
            tcp_remote_write_wait_events: AtomicU64::new(0),
            tcp_remote_write_wait_ms_total: AtomicU64::new(0),
            tcp_remote_write_wait_ms_max: AtomicU64::new(0),
            tcp_remote_flush_wait_events: AtomicU64::new(0),
            tcp_remote_flush_wait_ms_total: AtomicU64::new(0),
            tcp_remote_flush_wait_ms_max: AtomicU64::new(0),
            tcp_pending_remote_bytes: AtomicU64::new(0),
            tcp_pending_remote_flows: AtomicU64::new(0),
            tcp_pending_remote_max_bytes: AtomicU64::new(0),
            tcp_pending_upload_bytes: AtomicU64::new(0),
            tcp_pending_upload_max_bytes: AtomicU64::new(0),
            tcp_pending_total_bytes: AtomicU64::new(0),
            tcp_remote_buffer_limit_bytes: AtomicU64::new(0),
            tcp_buffer_hard_limit_bytes: AtomicU64::new(0),
            tcp_remote_buffer_pressure_active: AtomicBool::new(false),
            tcp_remote_write_errors: AtomicU64::new(0),
            tcp_remote_closed_events: AtomicU64::new(0),
            tcp_remote_read_errors: AtomicU64::new(0),
            tcp_open_errors: AtomicU64::new(0),
            tcp_open_events: AtomicU64::new(0),
            tcp_open_duration_ms_total: AtomicU64::new(0),
            tcp_open_duration_ms_max: AtomicU64::new(0),
            tcp_first_byte_events: AtomicU64::new(0),
            tcp_first_byte_duration_ms_total: AtomicU64::new(0),
            tcp_first_byte_duration_ms_max: AtomicU64::new(0),
            tcp443_open_events: AtomicU64::new(0),
            tcp443_open_duration_ms_total: AtomicU64::new(0),
            tcp443_open_duration_ms_max: AtomicU64::new(0),
            tcp443_first_byte_events: AtomicU64::new(0),
            tcp443_first_byte_duration_ms_total: AtomicU64::new(0),
            tcp443_first_byte_duration_ms_max: AtomicU64::new(0),
            active_tcp_flows: AtomicU64::new(0),
            active_udp_flows: AtomicU64::new(0),
            udp_flow_limit: AtomicU64::new(0),
            udp_budget_drops: AtomicU64::new(0),
            udp_evicted_flows: AtomicU64::new(0),
            udp_channel_dropped_packets: AtomicU64::new(0),
            udp_remote_open_events: AtomicU64::new(0),
            udp_remote_udp443_open_events: AtomicU64::new(0),
            udp_remote_written_bytes: AtomicU64::new(0),
            udp_remote_read_bytes: AtomicU64::new(0),
            udp_open_errors: AtomicU64::new(0),
            udp_vision_udp443_rejections: AtomicU64::new(0),
            udp_remote_write_errors: AtomicU64::new(0),
            udp_remote_read_errors: AtomicU64::new(0),
            udp_remote_closed_events: AtomicU64::new(0),
            udp_quic_blocked_packets: AtomicU64::new(0),
            tcp_slow_flow_events: StdMutex::new(VecDeque::new()),
            tcp_flow_summary_events: StdMutex::new(VecDeque::new()),
            tcp_remote_write_slow_events: StdMutex::new(VecDeque::new()),
            tcp_open_error_events: StdMutex::new(VecDeque::new()),
            udp_slow_flow_events: StdMutex::new(VecDeque::new()),
            udp_response_gap_events: StdMutex::new(VecDeque::new()),
            udp_quic_blocked_events: StdMutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            closed_notify: Notify::new(),
            inbound_waiters: AtomicUsize::new(0),
            inbound_space: Notify::new(),
        }
    }

    pub async fn push_inbound(&self, packet: Bytes) -> Result<(), TunError> {
        self.push_packet(packet, Direction::Inbound).await
    }

    /// Like [`push_inbound`](Self::push_inbound), but a full inbound queue,
    /// by bytes or by packets, makes it wait for room instead of dropping the
    /// packet: for a producer that can leave further packets where they are,
    /// as the fd pump leaves them in the kernel's TUN queue. A packet longer
    /// than the MTU is still dropped and counted; a closed queue returns
    /// `QueueClosed`. Dropping the future while it waits is safe.
    pub async fn push_inbound_waiting(&self, packet: Bytes) -> Result<(), TunError> {
        let mut packet = match self.try_enqueue(packet, Direction::Inbound) {
            Ok(()) => return self.accepted(Direction::Inbound).await,
            Err(Refused::Other(error)) => return Err(error),
            Err(Refused::Full(packet)) => packet,
        };
        let _waiter = InboundWaiter::register(&self.inbound_waiters);
        loop {
            // Armed before the retry, so room made between the retry and the
            // wait still wakes it.
            let space = self.inbound_space.notified();
            let closed = self.closed_notify.notified();
            tokio::pin!(space, closed);
            space.as_mut().enable();
            closed.as_mut().enable();
            packet = match self.try_enqueue(packet, Direction::Inbound) {
                Ok(()) => return self.accepted(Direction::Inbound).await,
                Err(Refused::Other(error)) => return Err(error),
                Err(Refused::Full(packet)) => packet,
            };
            tokio::select! {
                () = space => {}
                () = closed => {}
            }
        }
    }

    pub async fn poll_inbound(&self) -> Result<Bytes, TunError> {
        self.poll_packet(Direction::Inbound).await
    }

    pub async fn try_poll_inbound(&self) -> Result<Option<Bytes>, TunError> {
        self.try_poll_packet(Direction::Inbound).await
    }

    pub async fn push_outbound(&self, packet: Bytes) -> Result<(), TunError> {
        self.push_packet(packet, Direction::Outbound).await
    }

    pub async fn poll_outbound(&self) -> Result<Bytes, TunError> {
        self.poll_packet(Direction::Outbound).await
    }

    pub async fn try_poll_outbound(&self) -> Result<Option<Bytes>, TunError> {
        self.try_poll_packet(Direction::Outbound).await
    }

    pub fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Waits for at least one outbound packet (or queue close), then drains up
    /// to `max_packets` without further waiting. Holding the receiver lock for
    /// the whole batch keeps per-packet locking off the host packet pump path.
    pub async fn poll_outbound_batch(&self, max_packets: usize) -> Result<Vec<Bytes>, TunError> {
        let mut packets = Vec::with_capacity(max_packets.min(64));
        self.poll_outbound_batch_into(max_packets, &mut packets)
            .await?;
        Ok(packets)
    }

    /// Reuses `packets` while waiting for and draining an outbound batch under
    /// one receiver lock. The vector is cleared before it is filled.
    pub async fn poll_outbound_batch_into(
        &self,
        max_packets: usize,
        packets: &mut Vec<Bytes>,
    ) -> Result<(), TunError> {
        let max_packets = max_packets.max(1);
        packets.clear();
        if packets.capacity() < max_packets.min(64) {
            packets.reserve(max_packets.min(64));
        }
        let mut rx = self.outbound_rx.lock().await;

        loop {
            let closed = self.closed_notify.notified();

            if self.closed.load(Ordering::Acquire) {
                match rx.try_recv() {
                    Ok(packet) => {
                        packets.push(self.dequeued(Direction::Outbound, packet));
                        break;
                    }
                    Err(_) => return Err(TunError::QueueClosed),
                }
            }

            tokio::select! {
                packet = rx.recv() => match packet {
                    Some(packet) => {
                        packets.push(self.dequeued(Direction::Outbound, packet));
                        break;
                    }
                    None => return Err(TunError::QueueClosed),
                },
                () = closed => {}
            }
        }

        while packets.len() < max_packets {
            match rx.try_recv() {
                Ok(packet) => packets.push(self.dequeued(Direction::Outbound, packet)),
                Err(_) => break,
            }
        }

        Ok(())
    }

    pub async fn stats(&self) -> TunStats {
        TunStats {
            inbound_packets: self.inbound_packets.load(Ordering::Relaxed),
            outbound_packets: self.outbound_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            inbound_dropped_packets: self.inbound_dropped_packets.load(Ordering::Relaxed),
            outbound_dropped_packets: self.outbound_dropped_packets.load(Ordering::Relaxed),
            tcp_stack_to_remote_bytes: self.tcp_stack_to_remote_bytes.load(Ordering::Relaxed),
            tcp_remote_written_bytes: self.tcp_remote_written_bytes.load(Ordering::Relaxed),
            tcp_remote_read_bytes: self.tcp_remote_read_bytes.load(Ordering::Relaxed),
            tcp_backpressure_events: self.tcp_backpressure_events.load(Ordering::Relaxed),
            tcp_stack_to_remote_backpressure_events: self
                .tcp_stack_to_remote_backpressure_events
                .load(Ordering::Relaxed),
            tcp_remote_to_stack_backpressure_events: self
                .tcp_remote_to_stack_backpressure_events
                .load(Ordering::Relaxed),
            tcp_remote_write_batches: self.tcp_remote_write_batches.load(Ordering::Relaxed),
            tcp_remote_write_batch_messages: self
                .tcp_remote_write_batch_messages
                .load(Ordering::Relaxed),
            tcp_remote_write_batch_max_messages: self
                .tcp_remote_write_batch_max_messages
                .load(Ordering::Relaxed),
            tcp_remote_write_batch_max_bytes: self
                .tcp_remote_write_batch_max_bytes
                .load(Ordering::Relaxed),
            tcp_remote_write_wait_events: self.tcp_remote_write_wait_events.load(Ordering::Relaxed),
            tcp_remote_write_wait_ms_total: self
                .tcp_remote_write_wait_ms_total
                .load(Ordering::Relaxed),
            tcp_remote_write_wait_ms_max: self.tcp_remote_write_wait_ms_max.load(Ordering::Relaxed),
            tcp_remote_flush_wait_events: self.tcp_remote_flush_wait_events.load(Ordering::Relaxed),
            tcp_remote_flush_wait_ms_total: self
                .tcp_remote_flush_wait_ms_total
                .load(Ordering::Relaxed),
            tcp_remote_flush_wait_ms_max: self.tcp_remote_flush_wait_ms_max.load(Ordering::Relaxed),
            tcp_pending_remote_bytes: self.tcp_pending_remote_bytes.load(Ordering::Relaxed),
            tcp_pending_remote_flows: self.tcp_pending_remote_flows.load(Ordering::Relaxed),
            tcp_pending_remote_max_bytes: self.tcp_pending_remote_max_bytes.load(Ordering::Relaxed),
            tcp_pending_upload_bytes: self.tcp_pending_upload_bytes.load(Ordering::Relaxed),
            tcp_pending_upload_max_bytes: self.tcp_pending_upload_max_bytes.load(Ordering::Relaxed),
            tcp_pending_total_bytes: self.tcp_pending_total_bytes.load(Ordering::Relaxed),
            tcp_remote_buffer_limit_bytes: self
                .tcp_remote_buffer_limit_bytes
                .load(Ordering::Relaxed),
            tcp_buffer_hard_limit_bytes: self.tcp_buffer_hard_limit_bytes.load(Ordering::Relaxed),
            tcp_remote_buffer_pressure_active: self
                .tcp_remote_buffer_pressure_active
                .load(Ordering::Relaxed),
            tcp_remote_write_errors: self.tcp_remote_write_errors.load(Ordering::Relaxed),
            tcp_remote_closed_events: self.tcp_remote_closed_events.load(Ordering::Relaxed),
            tcp_remote_read_errors: self.tcp_remote_read_errors.load(Ordering::Relaxed),
            tcp_open_errors: self.tcp_open_errors.load(Ordering::Relaxed),
            tcp_open_events: self.tcp_open_events.load(Ordering::Relaxed),
            tcp_open_duration_ms_total: self.tcp_open_duration_ms_total.load(Ordering::Relaxed),
            tcp_open_duration_ms_max: self.tcp_open_duration_ms_max.load(Ordering::Relaxed),
            tcp_first_byte_events: self.tcp_first_byte_events.load(Ordering::Relaxed),
            tcp_first_byte_duration_ms_total: self
                .tcp_first_byte_duration_ms_total
                .load(Ordering::Relaxed),
            tcp_first_byte_duration_ms_max: self
                .tcp_first_byte_duration_ms_max
                .load(Ordering::Relaxed),
            tcp443_open_events: self.tcp443_open_events.load(Ordering::Relaxed),
            tcp443_open_duration_ms_total: self
                .tcp443_open_duration_ms_total
                .load(Ordering::Relaxed),
            tcp443_open_duration_ms_max: self.tcp443_open_duration_ms_max.load(Ordering::Relaxed),
            tcp443_first_byte_events: self.tcp443_first_byte_events.load(Ordering::Relaxed),
            tcp443_first_byte_duration_ms_total: self
                .tcp443_first_byte_duration_ms_total
                .load(Ordering::Relaxed),
            tcp443_first_byte_duration_ms_max: self
                .tcp443_first_byte_duration_ms_max
                .load(Ordering::Relaxed),
            active_tcp_flows: self.active_tcp_flows.load(Ordering::Relaxed),
            active_udp_flows: self.active_udp_flows.load(Ordering::Relaxed),
            udp_flow_limit: self.udp_flow_limit.load(Ordering::Relaxed),
            udp_budget_drops: self.udp_budget_drops.load(Ordering::Relaxed),
            udp_evicted_flows: self.udp_evicted_flows.load(Ordering::Relaxed),
            udp_channel_dropped_packets: self.udp_channel_dropped_packets.load(Ordering::Relaxed),
            udp_remote_open_events: self.udp_remote_open_events.load(Ordering::Relaxed),
            udp_remote_udp443_open_events: self
                .udp_remote_udp443_open_events
                .load(Ordering::Relaxed),
            udp_remote_written_bytes: self.udp_remote_written_bytes.load(Ordering::Relaxed),
            udp_remote_read_bytes: self.udp_remote_read_bytes.load(Ordering::Relaxed),
            udp_open_errors: self.udp_open_errors.load(Ordering::Relaxed),
            udp_vision_udp443_rejections: self.udp_vision_udp443_rejections.load(Ordering::Relaxed),
            udp_remote_write_errors: self.udp_remote_write_errors.load(Ordering::Relaxed),
            udp_remote_read_errors: self.udp_remote_read_errors.load(Ordering::Relaxed),
            udp_remote_closed_events: self.udp_remote_closed_events.load(Ordering::Relaxed),
            udp_quic_blocked_packets: self.udp_quic_blocked_packets.load(Ordering::Relaxed),
            inbound_queue_depth: self.inbound_queue_depth as u64,
            outbound_queue_depth: self.outbound_queue_depth as u64,
            inbound_queue_max_packets: self.inbound_queue_max_packets.load(Ordering::Relaxed),
            outbound_queue_max_packets: self.outbound_queue_max_packets.load(Ordering::Relaxed),
            tun_fd_write_batches: self.tun_fd_write_batches.load(Ordering::Relaxed),
            tun_fd_write_batch_packets: self.tun_fd_write_batch_packets.load(Ordering::Relaxed),
            tun_fd_write_batch_max_packets: self
                .tun_fd_write_batch_max_packets
                .load(Ordering::Relaxed),
            tun_fd_read_loop_exits: self.tun_fd_read_loop_exits.load(Ordering::Relaxed),
            tun_fd_write_loop_exits: self.tun_fd_write_loop_exits.load(Ordering::Relaxed),
            tun_fd_transient_io_errors: self.tun_fd_transient_io_errors.load(Ordering::Relaxed),
            udp_oversize_datagrams: self.udp_oversize_datagrams.load(Ordering::Relaxed),
            tun_loop_turns: self.loop_counts.get(0),
            tun_stack_polls: self.loop_counts.get(1),
            tun_fd_read_calls: self.fd_read_counts.get(0),
            tun_fd_read_would_block: self.fd_read_counts.get(1),
            tun_fd_write_calls: self.fd_write_counts.get(0),
        }
    }

    /// Adds one turn of the TUN runtime loop and the stack polls it made.
    pub fn record_tun_loop_turn(&self, stack_polls: u64) {
        self.loop_counts.add(0, 1);
        self.loop_counts.add(1, stack_polls);
    }

    /// Adds the fd-backed pump's `read` calls and those that would block.
    pub fn record_tun_fd_reads(&self, calls: u64, would_block: u64) {
        self.fd_read_counts.add(0, calls);
        self.fd_read_counts.add(1, would_block);
    }

    /// Adds the fd-backed pump's `write`/`writev` calls.
    pub fn record_tun_fd_write_calls(&self, calls: u64) {
        self.fd_write_counts.add(0, calls);
    }

    pub fn record_tcp_stack_to_remote(&self, bytes: usize) {
        self.tcp_stack_to_remote_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_written(&self, bytes: usize) {
        self.tcp_remote_written_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_read(&self, bytes: usize) {
        self.tcp_remote_read_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_backpressure(&self) {
        self.tcp_backpressure_events.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_stack_to_remote_backpressure(&self) {
        self.record_tcp_backpressure();
        self.tcp_stack_to_remote_backpressure_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_to_stack_backpressure(&self) {
        self.record_tcp_backpressure();
        self.tcp_remote_to_stack_backpressure_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_batch(&self, messages: usize, bytes: usize) {
        self.tcp_remote_write_batches
            .fetch_add(1, Ordering::Relaxed);
        self.tcp_remote_write_batch_messages
            .fetch_add(messages as u64, Ordering::Relaxed);
        self.tcp_remote_write_batch_max_messages
            .fetch_max(messages as u64, Ordering::Relaxed);
        self.tcp_remote_write_batch_max_bytes
            .fetch_max(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_wait(&self, duration_ms: u64) {
        record_duration_ms(
            &self.tcp_remote_write_wait_events,
            &self.tcp_remote_write_wait_ms_total,
            &self.tcp_remote_write_wait_ms_max,
            duration_ms,
        );
    }

    pub fn record_tcp_remote_flush_wait(&self, duration_ms: u64) {
        record_duration_ms(
            &self.tcp_remote_flush_wait_events,
            &self.tcp_remote_flush_wait_ms_total,
            &self.tcp_remote_flush_wait_ms_max,
            duration_ms,
        );
    }

    pub fn record_tcp_buffer_state(&self, state: TunTcpBufferState) {
        self.tcp_pending_remote_bytes
            .store(state.remote_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_remote_flows
            .store(state.remote_flows as u64, Ordering::Relaxed);
        self.tcp_pending_remote_max_bytes
            .store(state.remote_max_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_upload_bytes
            .store(state.upload_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_upload_max_bytes
            .store(state.upload_max_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_total_bytes
            .store(state.total_bytes as u64, Ordering::Relaxed);
        self.tcp_remote_buffer_limit_bytes
            .store(state.per_flow_limit_bytes as u64, Ordering::Relaxed);
        self.tcp_buffer_hard_limit_bytes
            .store(state.hard_limit_bytes as u64, Ordering::Relaxed);
        self.tcp_remote_buffer_pressure_active
            .store(state.pressure_active, Ordering::Relaxed);
    }

    pub fn record_tun_fd_write_batch(&self, packets: usize) {
        self.tun_fd_write_batches.fetch_add(1, Ordering::Relaxed);
        self.tun_fd_write_batch_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
        self.tun_fd_write_batch_max_packets
            .fetch_max(packets as u64, Ordering::Relaxed);
    }

    /// Records outbound packets that the fd-backed pump dequeued but could not
    /// deliver. This is separate from queue admission drops because ownership
    /// has already moved into the pump's pending batch.
    pub fn record_tun_fd_outbound_drops(&self, packets: usize) {
        if packets == 0 {
            return;
        }
        self.dropped_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
        self.outbound_dropped_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
    }

    /// Records that the fd-backed read pump gave up. A non-zero value means the
    /// tunnel has stopped ingesting packets while still reporting as connected.
    pub fn record_tun_fd_read_loop_exit(&self) {
        self.tun_fd_read_loop_exits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that the fd-backed write pump gave up.
    pub fn record_tun_fd_write_loop_exit(&self) {
        self.tun_fd_write_loop_exits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a retried pump I/O error. Steady growth here without a loop exit
    /// means the descriptor is unhealthy but still recovering.
    pub fn record_tun_fd_transient_io_error(&self) {
        self.tun_fd_transient_io_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_error(&self) {
        self.tcp_remote_write_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_closed(&self) {
        self.tcp_remote_closed_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_read_error(&self) {
        self.tcp_remote_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_open_error(&self) {
        self.tcp_open_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_open_timing(&self, duration_ms: u64, is_tcp443: bool) {
        record_duration_ms(
            &self.tcp_open_events,
            &self.tcp_open_duration_ms_total,
            &self.tcp_open_duration_ms_max,
            duration_ms,
        );
        if is_tcp443 {
            record_duration_ms(
                &self.tcp443_open_events,
                &self.tcp443_open_duration_ms_total,
                &self.tcp443_open_duration_ms_max,
                duration_ms,
            );
        }
    }

    pub fn record_tcp_first_byte_timing(&self, duration_ms: u64, is_tcp443: bool) {
        record_duration_ms(
            &self.tcp_first_byte_events,
            &self.tcp_first_byte_duration_ms_total,
            &self.tcp_first_byte_duration_ms_max,
            duration_ms,
        );
        if is_tcp443 {
            record_duration_ms(
                &self.tcp443_first_byte_events,
                &self.tcp443_first_byte_duration_ms_total,
                &self.tcp443_first_byte_duration_ms_max,
                duration_ms,
            );
        }
    }

    pub fn record_tcp_slow_flow_event(&self, event: TunTcpSlowFlowEvent) {
        let mut events = self
            .tcp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_SLOW_FLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_slow_flow_event(&self) -> Option<TunTcpSlowFlowEvent> {
        self.tcp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_flow_summary_event(&self, event: TunTcpFlowSummaryEvent) {
        let mut events = self
            .tcp_flow_summary_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_FLOW_SUMMARY_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_flow_summary_event(&self) -> Option<TunTcpFlowSummaryEvent> {
        self.tcp_flow_summary_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_remote_write_slow_event(&self, event: TunTcpRemoteWriteSlowEvent) {
        let mut events = self
            .tcp_remote_write_slow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_REMOTE_WRITE_SLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_remote_write_slow_event(&self) -> Option<TunTcpRemoteWriteSlowEvent> {
        self.tcp_remote_write_slow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_open_error_event(&self, event: TunTcpOpenErrorEvent) {
        let mut events = self
            .tcp_open_error_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_OPEN_ERROR_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_open_error_event(&self) -> Option<TunTcpOpenErrorEvent> {
        self.tcp_open_error_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_slow_flow_event(&self, event: TunUdpSlowFlowEvent) {
        let mut events = self
            .udp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_SLOW_FLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_slow_flow_event(&self) -> Option<TunUdpSlowFlowEvent> {
        self.udp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_response_gap_event(&self, event: TunUdpResponseGapEvent) {
        let mut events = self
            .udp_response_gap_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_RESPONSE_GAP_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_response_gap_event(&self) -> Option<TunUdpResponseGapEvent> {
        self.udp_response_gap_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_quic_blocked_event(&self, event: TunUdpQuicBlockedEvent) {
        let mut events = self
            .udp_quic_blocked_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_QUIC_BLOCKED_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_quic_blocked_event(&self) -> Option<TunUdpQuicBlockedEvent> {
        self.udp_quic_blocked_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_flow_budget(
        &self,
        active_tcp_flows: usize,
        active_udp_flows: usize,
        udp_flow_limit: usize,
        udp_budget_drops: u64,
        udp_evicted_flows: u64,
        udp_channel_dropped_packets: u64,
    ) {
        self.active_tcp_flows
            .store(active_tcp_flows as u64, Ordering::Relaxed);
        self.active_udp_flows
            .store(active_udp_flows as u64, Ordering::Relaxed);
        self.udp_flow_limit
            .store(udp_flow_limit as u64, Ordering::Relaxed);
        self.udp_budget_drops
            .store(udp_budget_drops, Ordering::Relaxed);
        self.udp_evicted_flows
            .store(udp_evicted_flows, Ordering::Relaxed);
        self.udp_channel_dropped_packets
            .store(udp_channel_dropped_packets, Ordering::Relaxed);
    }

    pub fn record_udp_open_error(&self) {
        self.udp_open_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_open(&self, is_udp443: bool) {
        self.udp_remote_open_events.fetch_add(1, Ordering::Relaxed);
        if is_udp443 {
            self.udp_remote_udp443_open_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_udp_remote_written(&self, bytes: usize) {
        self.udp_remote_written_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_udp_remote_read(&self, bytes: usize) {
        self.udp_remote_read_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_udp_vision_udp443_rejection(&self) {
        self.udp_vision_udp443_rejections
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_oversize_datagram(&self) {
        self.udp_oversize_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_write_error(&self) {
        self.udp_remote_write_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_read_error(&self) {
        self.udp_remote_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_closed(&self) {
        self.udp_remote_closed_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_quic_blocked(&self) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        self.inbound_dropped_packets.fetch_add(1, Ordering::Relaxed);
        self.udp_quic_blocked_packets
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
    }

    async fn push_packet(&self, packet: Bytes, direction: Direction) -> Result<(), TunError> {
        match self.try_enqueue(packet, direction) {
            Ok(()) => self.accepted(direction).await,
            Err(Refused::Full(_)) => {
                self.record_drop(direction);
                Err(TunError::QueueFull)
            }
            Err(Refused::Other(error)) => Err(error),
        }
    }

    /// Queues the packet or says why not. Counts only an oversize packet as
    /// dropped: what a full queue means is the caller's to decide.
    fn try_enqueue(&self, packet: Bytes, direction: Direction) -> Result<(), Refused> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Other(TunError::QueueClosed));
        }

        let len = packet.len();
        if len > self.config.mtu {
            self.record_drop(direction);
            return Err(Refused::Other(TunError::PacketTooLarge {
                len,
                mtu: self.config.mtu,
            }));
        }

        let (queued_bytes, depth) = self.queued_bytes(direction);
        // Always room for one full packet, however shallow the queue.
        let byte_limit = depth
            .saturating_mul(QUEUE_BYTES_PER_SLOT)
            .max(self.config.mtu);
        if queued_bytes.fetch_add(len, Ordering::AcqRel) + len > byte_limit {
            queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(Refused::Full(packet));
        }
        let send_result = match direction {
            Direction::Inbound => self.inbound_tx.try_send(packet),
            Direction::Outbound => self.outbound_tx.try_send(packet),
        };
        if send_result.is_err() {
            queued_bytes.fetch_sub(len, Ordering::AcqRel);
        }
        match send_result {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(packet)) => Err(Refused::Full(packet)),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(Refused::Other(TunError::QueueClosed)),
        }
    }

    /// Counts a queued packet and yields at saturation.
    async fn accepted(&self, direction: Direction) -> Result<(), TunError> {
        match direction {
            Direction::Inbound => self.inbound_packets.fetch_add(1, Ordering::Relaxed),
            Direction::Outbound => self.outbound_packets.fetch_add(1, Ordering::Relaxed),
        };
        self.record_queue_occupancy(direction);
        if matches!(direction, Direction::Inbound) && self.inbound_tx.capacity() == 0 {
            // Cooperate once at saturation so a single hot producer
            // cannot repeatedly refill the last slot before the TUN
            // runtime gets scheduled. Full queues still reject via
            // `try_send`; this only improves fairness after acceptance.
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    fn receiver(&self, direction: Direction) -> &Mutex<mpsc::Receiver<Bytes>> {
        match direction {
            Direction::Inbound => &self.inbound_rx,
            Direction::Outbound => &self.outbound_rx,
        }
    }

    fn queued_bytes(&self, direction: Direction) -> (&AtomicUsize, usize) {
        match direction {
            Direction::Inbound => (&self.inbound_queued_bytes, self.inbound_queue_depth),
            Direction::Outbound => (&self.outbound_queued_bytes, self.outbound_queue_depth),
        }
    }

    /// Releases a received packet's bytes from its queue's byte budget.
    fn dequeued(&self, direction: Direction, packet: Bytes) -> Bytes {
        self.queued_bytes(direction)
            .0
            .fetch_sub(packet.len(), Ordering::AcqRel);
        // The byte counter's read-modify-writes order this load after a
        // waiter's registration: a waiter that found the queue full counted
        // itself before its own add to that counter.
        if matches!(direction, Direction::Inbound)
            && self.inbound_waiters.load(Ordering::Relaxed) != 0
        {
            self.inbound_space.notify_waiters();
        }
        packet
    }

    async fn poll_packet(&self, direction: Direction) -> Result<Bytes, TunError> {
        let mut rx = self.receiver(direction).lock().await;

        loop {
            let closed = self.closed_notify.notified();

            if self.closed.load(Ordering::Acquire) {
                return match rx.try_recv() {
                    Ok(packet) => Ok(self.dequeued(direction, packet)),
                    Err(
                        mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected,
                    ) => Err(TunError::QueueClosed),
                };
            }

            tokio::select! {
                packet = rx.recv() => {
                    return packet
                        .map(|packet| self.dequeued(direction, packet))
                        .ok_or(TunError::QueueClosed);
                }
                () = closed => {}
            }
        }
    }

    async fn try_poll_packet(&self, direction: Direction) -> Result<Option<Bytes>, TunError> {
        let Ok(mut rx) = self.receiver(direction).try_lock() else {
            return Ok(None);
        };

        match rx.try_recv() {
            Ok(packet) => Ok(Some(self.dequeued(direction, packet))),
            Err(mpsc::error::TryRecvError::Empty) if !self.closed.load(Ordering::Acquire) => {
                Ok(None)
            }
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                Err(TunError::QueueClosed)
            }
        }
    }

    fn record_drop(&self, direction: Direction) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        match direction {
            Direction::Inbound => self.inbound_dropped_packets.fetch_add(1, Ordering::Relaxed),
            Direction::Outbound => self
                .outbound_dropped_packets
                .fetch_add(1, Ordering::Relaxed),
        };
    }

    fn record_queue_occupancy(&self, direction: Direction) {
        let (depth, capacity, max_packets) = match direction {
            Direction::Inbound => (
                self.inbound_queue_depth,
                self.inbound_tx.capacity(),
                &self.inbound_queue_max_packets,
            ),
            Direction::Outbound => (
                self.outbound_queue_depth,
                self.outbound_tx.capacity(),
                &self.outbound_queue_max_packets,
            ),
        };
        let queued = depth.saturating_sub(capacity);
        max_packets.fetch_max(queued as u64, Ordering::Relaxed);
    }
}

fn record_duration_ms(
    events: &AtomicU64,
    total_ms: &AtomicU64,
    max_ms: &AtomicU64,
    duration_ms: u64,
) {
    events.fetch_add(1, Ordering::Relaxed);
    total_ms.fetch_add(duration_ms, Ordering::Relaxed);
    max_ms.fetch_max(duration_ms, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Inbound,
    Outbound,
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
