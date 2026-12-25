//! Shared bounded Mux.Cool session ownership. No application-data replay.
//!
//! Downlink back-pressure follows Xray-core's client worker: a child whose
//! receive queue is full pauses the parent's reader until the child drains or
//! goes away, instead of resetting the child. Like Xray-core, a stalled child
//! therefore delays its siblings' downlink frames (head-of-line blocking).
//!
//! A network change ([`Pool::retire`]) takes every parent out of service for
//! new children. A parent no flow holds closes at once. One that carries
//! flows keeps them until they end or its connection fails, and closes when
//! the last one lets go, without waiting out the idle time. A parent whose
//! cold connect straddled the change is admitted already retired, for the
//! one flow that dialed it.
use super::*;
use bytes::Bytes;
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroU16,
    task::Waker,
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex as AsyncMutex, Notify},
    task::JoinHandle,
};
use xray_proxy::mux::{self as wire, Frame, Status};

/// Parents that can still open children, at the least. Xray-core has no
/// bound; [`Limits`] raises this one when a parent carries few children.
const MIN_OPEN_PARENTS: usize = 4;
/// Flows a pool carries at once whatever its settings are, which the 128
/// children a `mux` parent takes give with [`MIN_OPEN_PARENTS`].
const MIN_POOL_FLOWS: usize = 512;
/// How many times [`Limits::open`] all parents may be, including exhausted
/// ones that only finish their children.
const LIVE_PER_OPEN: usize = 4;
/// Xray-core's default for `maxReuseTimes`.
#[cfg(test)]
const MAX_CHILDREN_EVER: NonZeroU16 = xray_config::MuxSettings::DEFAULT_REUSE_TIMES;
/// Frames buffered per child and direction (at most 64 KiB of payload). Xray-core
/// bounds the same downlink by its per-connection buffer policy: 4 KiB on arm64,
/// 512 KiB on amd64 (`features/policy/policy.go`).
const CHILD_QUEUE: usize = 8;
const IDLE: Duration = Duration::from_secs(30);

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "Mux session closed")
}
fn full() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "Mux session capacity exhausted")
}
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}
fn wake(slot: &mut Option<Waker>) {
    if let Some(w) = slot.take() {
        w.wake();
    }
}

#[derive(Debug)]
pub(super) struct Runtime {
    options: xray_config::MuxSettings,
    tcp: Option<Pool>,
    udp: Option<Pool>,
}
impl Runtime {
    /// The pools take their numbers as they are; a legacy `mux` gets its
    /// floor of 128 from the config parser.
    pub(super) fn new(options: &Option<xray_config::MuxSettings>) -> Option<Self> {
        let options = options.clone()?;
        let pool = |concurrency: i16, max_reuse_times| {
            let concurrency = NonZeroU16::new(u16::try_from(concurrency).ok()?)?;
            Some(Pool::with_max_reuse(concurrency, max_reuse_times))
        };
        Some(Self {
            tcp: pool(options.concurrency, options.max_reuse_times),
            udp: pool(options.xudp_concurrency, options.xudp_max_reuse_times),
            options,
        })
    }
    /// Whether TCP flows ride pooled Mux.Cool connections.
    pub(super) fn pools_tcp(&self) -> bool {
        self.tcp.is_some()
    }
    pub(super) fn pool(&self, target: &Target) -> Result<Option<&Pool>, CoreError> {
        if target.network == RoutingNetwork::Tcp {
            return Ok(self.tcp.as_ref());
        }
        if target.port == 443 {
            match self.options.udp443 {
                xray_config::MuxUdp443::Reject => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Mux policy rejects UDP/443",
                    )
                    .into())
                }
                xray_config::MuxUdp443::Skip => return Ok(None),
                xray_config::MuxUdp443::Allow => {}
            }
        }
        Ok(if self.options.xudp_concurrency < 0 {
            None
        } else {
            self.udp.as_ref().or(self.tcp.as_ref())
        })
    }
    pub(super) fn close(&self) {
        if let Some(p) = &self.tcp {
            p.close();
        }
        if let Some(p) = &self.udp {
            p.close();
        }
    }
    /// The network changed under both pools; see [`Pool::retire`].
    pub(super) fn retire(&self) {
        if let Some(p) = &self.tcp {
            p.retire();
        }
        if let Some(p) = &self.udp {
            p.retire();
        }
    }
    pub(super) async fn join(&self) {
        if let Some(p) = &self.tcp {
            p.join().await;
        }
        if let Some(p) = &self.udp {
            p.join().await;
        }
    }
}
pub(super) fn target() -> Target {
    Target::new(
        RoutingTargetAddr::Domain("v1.mux.cool".into()),
        9527,
        RoutingNetwork::Tcp,
    )
}

/// How many parents a pool keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    /// Parents that can still open children.
    open: usize,
    /// All parents, including exhausted ones that only finish their children.
    live: usize,
}
impl Limits {
    /// Room for [`MIN_POOL_FLOWS`] flows, however few children a parent
    /// takes at once or over its life: `maxInnerConns` is exact, and a pool
    /// of four parents would refuse the 33rd flow at 8.
    fn new(concurrency: NonZeroU16, max_reuse_times: NonZeroU16) -> Self {
        let children = usize::from(concurrency.min(max_reuse_times).get());
        let open = MIN_POOL_FLOWS.div_ceil(children).max(MIN_OPEN_PARENTS);
        Self {
            open,
            live: open * LIVE_PER_OPEN,
        }
    }
}

#[derive(Debug)]
pub(super) struct Pool {
    concurrency: u16,
    max_reuse_times: u16,
    limits: Limits,
    flow_ids: wire::FlowIds,
    parents: Mutex<Vec<Arc<Parent>>>,
    /// Network changes seen so far. Written and read only under `parents`,
    /// so a parent is admitted against the count its connect started under.
    epoch: std::sync::atomic::AtomicU64,
    connecting: AsyncMutex<()>,
    closed: std::sync::atomic::AtomicBool,
    shutdown: tokio::sync::watch::Sender<bool>,
}
impl Pool {
    #[cfg(test)]
    pub(super) fn new(concurrency: u16) -> Self {
        let concurrency = NonZeroU16::new(concurrency).unwrap();
        Self::with_max_reuse(concurrency, MAX_CHILDREN_EVER)
    }
    fn with_max_reuse(concurrency: NonZeroU16, max_reuse_times: NonZeroU16) -> Self {
        Self {
            concurrency: concurrency.get(),
            max_reuse_times: max_reuse_times.get(),
            limits: Limits::new(concurrency, max_reuse_times),
            flow_ids: wire::FlowIds::default(),
            parents: Mutex::new(Vec::new()),
            epoch: std::sync::atomic::AtomicU64::new(0),
            connecting: AsyncMutex::new(()),
            closed: std::sync::atomic::AtomicBool::new(false),
            shutdown: tokio::sync::watch::channel(false).0,
        }
    }
    pub(super) async fn open<F>(&self, target: &Target, connect: F) -> Result<Child, CoreError>
    where
        F: Future<Output = Result<BoxedTransportStream, CoreError>>,
    {
        self.open_datagram(target, [0; 8], connect).await
    }
    pub(super) async fn open_datagram<F>(
        &self,
        target: &Target,
        flow: [u8; 8],
        connect: F,
    ) -> Result<Child, CoreError>
    where
        F: Future<Output = Result<BoxedTransportStream, CoreError>>,
    {
        let global_id = self.flow_ids.derive(flow);
        wire::encode(&Frame {
            session_id: 1,
            status: Status::New,
            error: false,
            target: Some(target.clone()),
            global_id: None,
            payload: None,
        })?;
        let mut shutdown = self.shutdown.subscribe();
        if self.closed.load(Ordering::Acquire) {
            return Err(closed().into());
        }
        // A parent with room takes the child at once: a stalled cold connect
        // must not hold up children that need no new parent.
        if let Some(child) = self.allocate_existing(target, global_id) {
            return Ok(child);
        }
        // Serialize cold connects, but cancellation never keeps the lock or
        // inserts an incompletely constructed parent.
        let _guard = tokio::select! {_ = shutdown.changed()=>return Err(closed().into()),g=self.connecting.lock()=>g};
        if self.closed.load(Ordering::Acquire) {
            return Err(closed().into());
        }
        // Room may have appeared while this open waited for the lock.
        if let Some(child) = self.allocate_existing(target, global_id) {
            return Ok(child);
        }
        let (finished, epoch) = {
            let mut parents = lock(&self.parents);
            let mut finished = Vec::new();
            parents.retain(|p| {
                let finish = {
                    let state = lock(&p.shared.state);
                    state.closed || state.exhausted() && state.children.is_empty()
                };
                if finish {
                    p.close();
                    finished.push(p.clone());
                    false
                } else {
                    true
                }
            });
            // An exhausted parent only finishes its remaining children, so a
            // long-lived child must not block new parents. Neither does one
            // a network change retired: it costs no more than the flows it
            // still carries, which the inbound already bounds.
            let (mut open, mut live) = (0, 0);
            for parent in parents.iter() {
                let state = lock(&parent.shared.state);
                if state.retired {
                    continue;
                }
                live += 1;
                if !state.exhausted() {
                    open += 1;
                }
            }
            if open >= self.limits.open || live >= self.limits.live {
                return Err(full().into());
            }
            (finished, self.epoch.load(Ordering::Acquire))
        };
        for parent in finished {
            parent.join().await;
        }
        let stream =
            tokio::select! {_ = shutdown.changed()=>return Err(closed().into()),r=connect=>r?};
        let parent = Parent::new(stream, self.max_reuse_times);
        let child = parent.allocate(target, self.concurrency, global_id);
        let admitted = {
            let mut parents = lock(&self.parents);
            if child.is_some() && !self.closed.load(Ordering::Acquire) {
                // The network changed while this parent was connecting: it
                // serves the flow that dialed it and no other.
                if self.epoch.load(Ordering::Acquire) != epoch {
                    lock(&parent.shared.state).retired = true;
                }
                parents.push(parent.clone());
                true
            } else {
                false
            }
        };
        if !admitted {
            parent.close();
            parent.join().await;
            return Err(closed().into());
        }
        Ok(child.expect("admission requires an allocated child"))
    }
    fn allocate_existing(&self, target: &Target, global_id: [u8; 8]) -> Option<Child> {
        lock(&self.parents)
            .iter()
            .find_map(|parent| parent.allocate(target, self.concurrency, global_id))
    }
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.send_replace(true);
        for parent in lock(&self.parents).iter() {
            parent.close();
        }
    }
    /// The network changed: no parent connected before now takes another
    /// child. Parents no flow holds close here. The others keep their flows
    /// and close when the last one lets go. Needs no async context.
    pub(super) fn retire(&self) {
        let parents = lock(&self.parents);
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for parent in parents.iter() {
            parent.retire();
        }
    }
    pub(super) async fn join(&self) {
        let parents = std::mem::take(&mut *lock(&self.parents));
        for parent in parents {
            parent.join().await;
        }
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        self.close();
    }
}

struct Parent {
    shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}
impl std::fmt::Debug for Parent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = lock(&self.shared.state);
        f.debug_struct("MuxParent")
            .field("children", &state.children.len())
            .field("closed", &state.closed)
            .finish_non_exhaustive()
    }
}
#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Wakes the writer: new frames, closing or dropped children.
    changed: Notify,
    /// Wakes a reader paused on a full child: the child drained, ended or
    /// went away. The reader is the only waiter, so `notify_one` keeps a
    /// permit for a wake that precedes its wait.
    drained: Notify,
}
#[derive(Debug, Default)]
struct State {
    children: BTreeMap<u16, Entry>,
    /// Children the parent opens over its life (`maxReuseTimes`).
    max_children: u16,
    next: u16,
    cursor: u16,
    closed: bool,
    /// A network change took the parent out of service: it opens no more
    /// children and closes with its last one.
    retired: bool,
}
impl State {
    /// Session IDs are never recycled, so the parent opens no more children.
    fn exhausted(&self) -> bool {
        self.next >= self.max_children
    }
    /// A retired parent no flow holds any more has nothing left to carry.
    /// Children still waiting to send their End do not keep it: closing the
    /// connection ends them on the server too.
    fn finished(&self) -> bool {
        self.retired && self.children.values().all(|entry| entry.dropped)
    }
}
#[derive(Debug)]
struct Packet {
    source: Option<Target>,
    bytes: Bytes,
}
#[derive(Debug)]
struct Entry {
    target: Target,
    global_id: [u8; 8],
    rx: VecDeque<Packet>,
    tx: VecDeque<(u64, Bytes)>,
    started: bool,
    inflight: bool,
    closing: bool,
    ended: bool,
    dropped: bool,
    /// The parent is gone: both directions fail and queued data is dropped.
    failed: bool,
    read_eof: bool,
    accepted: u64,
    sent: u64,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}
impl Parent {
    fn new(stream: BoxedTransportStream, max_children: u16) -> Arc<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                max_children,
                ..State::default()
            }),
            changed: Notify::new(),
            drained: Notify::new(),
        });
        let driver = shared.clone();
        let task = tokio::spawn(async move {
            struct Guard(Arc<Shared>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.close();
                }
            }
            let _guard = Guard(driver.clone());
            let (read, write) = tokio::io::split(stream);
            // These futures are owned by one joinable task. Cancelling any
            // branch closes both directions and all child waiters.
            tokio::select! {
                _ = read_loop(driver.clone(),read) => {},
                _ = write_loop(driver.clone(),write) => {},
                _ = idle_loop(driver.clone()) => {},
            }
        });
        Arc::new(Self {
            shared,
            task: Mutex::new(Some(task)),
        })
    }
    fn allocate(
        self: &Arc<Self>,
        target: &Target,
        concurrency: u16,
        global_id: [u8; 8],
    ) -> Option<Child> {
        let mut state = lock(&self.shared.state);
        if state.closed
            || state.retired
            || state.children.len() >= usize::from(concurrency)
            || state.exhausted()
        {
            return None;
        }
        state.next += 1;
        let id = state.next;
        state.children.insert(
            id,
            Entry {
                target: target.clone(),
                global_id,
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                started: false,
                inflight: false,
                closing: false,
                ended: false,
                dropped: false,
                failed: false,
                read_eof: false,
                accepted: 0,
                sent: 0,
                read_waker: None,
                write_waker: None,
            },
        );
        drop(state);
        self.shared.changed.notify_one();
        Some(Child {
            token: Arc::new(Token {
                parent: self.clone(),
                id,
            }),
            source: None,
        })
    }
    fn close(&self) {
        self.shared.close();
        if let Some(task) = lock(&self.task).as_ref() {
            task.abort();
        }
    }
    /// Takes the parent out of service for new children; when no flow holds
    /// one, closes it. `allocate` refuses a retired parent, so none can join
    /// in between.
    fn retire(&self) {
        let finished = {
            let mut state = lock(&self.shared.state);
            state.retired = true;
            state.finished()
        };
        if finished {
            self.close();
        }
    }
    async fn join(&self) {
        let task = lock(&self.task).take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}
impl Drop for Parent {
    fn drop(&mut self) {
        self.close();
    }
}
impl Shared {
    fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        for entry in state.children.values_mut() {
            entry.failed = true;
            entry.rx.clear();
            entry.tx.clear();
            wake(&mut entry.read_waker);
            wake(&mut entry.write_waker);
        }
        self.changed.notify_waiters();
        self.drained.notify_one();
    }
}
#[derive(Debug)]
struct Token {
    parent: Arc<Parent>,
    id: u16,
}
impl Drop for Token {
    fn drop(&mut self) {
        let shared = &self.parent.shared;
        let mut state = lock(&shared.state);
        if let Some(entry) = state.children.get_mut(&self.id) {
            if entry.ended || !entry.started && !entry.inflight {
                state.children.remove(&self.id);
            } else {
                entry.dropped = true;
                entry.closing = true;
                entry.rx.clear();
                entry.tx.clear();
            }
        }
        // The last flow of a retired parent takes the connection with it,
        // even while the writer is stuck on the network that went away.
        let finished = state.finished();
        drop(state);
        if finished {
            self.parent.close();
            return;
        }
        shared.changed.notify_one();
        shared.drained.notify_one();
    }
}
#[derive(Debug)]
pub(super) struct Child {
    token: Arc<Token>,
    source: Option<Target>,
}
impl Child {
    fn writer(&self) -> Self {
        Self {
            token: self.token.clone(),
            source: None,
        }
    }
}
impl AsyncRead for Child {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let shared = &this.token.parent.shared;
        let mut state = lock(&shared.state);
        let entry = state.children.get_mut(&this.token.id).ok_or_else(closed)?;
        if entry.failed {
            return Poll::Ready(Err(closed()));
        }
        if let Some(packet) = entry.rx.front_mut() {
            if entry.target.network == RoutingNetwork::Udp && out.remaining() < packet.bytes.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Mux datagram receive buffer too small",
                )));
            }
            let n = out.remaining().min(packet.bytes.len());
            out.put_slice(&packet.bytes.split_to(n));
            this.source = packet.source.clone();
            if packet.bytes.is_empty() {
                entry.rx.pop_front();
                drop(state);
                shared.drained.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if entry.read_eof {
            return Poll::Ready(Ok(()));
        }
        entry.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl AsyncWrite for Child {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let shared = &self.token.parent.shared;
        let mut state = lock(&shared.state);
        let entry = state.children.get_mut(&self.token.id).ok_or_else(closed)?;
        // A write after the peer's End fails at once, as Xray-core interrupts
        // the session's uplink (`Session.Close`). It must not wait for the
        // reader: a caller that stops reading before EOF would never see it
        // end.
        if entry.failed || entry.closing || entry.ended {
            return Poll::Ready(Err(closed()));
        }
        if entry.target.network == RoutingNetwork::Udp && input.len() > wire::MAX_PAYLOAD {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mux datagram too large",
            )));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if entry.tx.len() >= CHILD_QUEUE {
            entry.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = input.len().min(wire::MAX_PAYLOAD);
        entry.accepted = entry.accepted.checked_add(1).ok_or_else(closed)?;
        let seq = entry.accepted;
        entry
            .tx
            .push_back((seq, Bytes::copy_from_slice(&input[..n])));
        drop(state);
        shared.changed.notify_one();
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.token.parent.shared.state);
        let entry = state.children.get_mut(&self.token.id).ok_or_else(closed)?;
        if entry.failed {
            return Poll::Ready(Err(closed()));
        }
        if entry.ended {
            // No new frame goes out after the peer's End, so only data
            // already written to the parent counts as flushed.
            return Poll::Ready(if entry.sent == entry.accepted {
                Ok(())
            } else {
                Err(closed())
            });
        }
        if !entry.inflight
            && entry.sent == entry.accepted
            && (entry.started || entry.target.network == RoutingNetwork::Udp)
        {
            return Poll::Ready(Ok(()));
        }
        entry.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        let shared = &self.token.parent.shared;
        let mut state = lock(&shared.state);
        let entry = state.children.get_mut(&self.token.id).ok_or_else(closed)?;
        if entry.ended {
            return Poll::Ready(Ok(()));
        }
        entry.closing = true;
        entry.write_waker = Some(cx.waker().clone());
        drop(state);
        shared.changed.notify_one();
        Poll::Pending
    }
}
impl TransportStream for Child {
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
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, data)
    }
}

async fn write_loop(
    shared: Arc<Shared>,
    mut stream: tokio::io::WriteHalf<BoxedTransportStream>,
) -> io::Result<()> {
    loop {
        let notified = shared.changed.notified();
        let next = {
            let mut state = lock(&shared.state);
            if state.closed {
                return Err(closed());
            }
            // Dropped children get control priority. Remaining
            // children get one frame per round-robin visit.
            let priority = state
                .children
                .iter()
                .find(|(_, e)| e.dropped && !e.ended)
                .map(|(&id, _)| id);
            let ready = |e: &Entry| {
                !e.ended
                    && (e.closing
                        || !e.tx.is_empty()
                        || !e.started && e.target.network == RoutingNetwork::Tcp)
            };
            let id = priority.or_else(|| {
                state
                    .children
                    .range((
                        std::ops::Bound::Excluded(state.cursor),
                        std::ops::Bound::Unbounded,
                    ))
                    .chain(state.children.range(..=state.cursor))
                    .find(|(_, e)| ready(e))
                    .map(|(&id, _)| id)
            });
            id.map(|id| {
                state.cursor = id;
                let e = state.children.get_mut(&id).unwrap();
                let end = e.closing && e.tx.is_empty();
                let status = if end {
                    Status::End
                } else if e.started {
                    Status::Keep
                } else {
                    Status::New
                };
                let data = if end { None } else { e.tx.pop_front() };
                let target = (!end
                    && (status == Status::New || e.target.network == RoutingNetwork::Udp))
                    .then(|| e.target.clone());
                let global = (status == Status::New && e.target.network == RoutingNetwork::Udp)
                    .then_some(e.global_id);
                e.started = true;
                e.inflight = true;
                wake(&mut e.write_waker);
                (id, status, e.failed, target, global, data)
            })
        };
        let Some((id, status, error, target, global, data)) = next else {
            notified.await;
            continue;
        };
        let bytes = wire::encode(&Frame {
            session_id: id,
            status,
            error: error && status == Status::End,
            target,
            global_id: global,
            payload: data.as_ref().map(|(_, b)| b.as_ref()),
        })?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        let mut state = lock(&shared.state);
        if let Some(e) = state.children.get_mut(&id) {
            e.inflight = false;
            if let Some((seq, _)) = data {
                e.sent = seq;
            }
            if status == Status::End {
                e.ended = true;
                e.read_eof = true;
                // A reader paused on this child now discards its frames.
                shared.drained.notify_one();
            }
            wake(&mut e.write_waker);
            wake(&mut e.read_waker);
            if e.dropped && e.ended {
                state.children.remove(&id);
            }
        }
    }
}
/// Applies one downlink frame. `Ok(false)` leaves it unconsumed: its child's
/// receive queue is full.
fn deliver(shared: &Shared, frame: Frame<'_>) -> io::Result<bool> {
    let mut state = lock(&shared.state);
    if frame.session_id > state.next && frame.status != Status::KeepAlive {
        return Err(closed());
    }
    let Some(e) = state.children.get_mut(&frame.session_id) else {
        return Ok(true);
    };
    match frame.status {
        Status::Keep if !e.dropped && !e.failed && !e.read_eof => {
            if let Some(payload) = frame.payload.filter(|p| !p.is_empty()) {
                if e.rx.len() >= CHILD_QUEUE {
                    return Ok(false);
                }
                e.rx.push_back(Packet {
                    source: frame.target,
                    bytes: Bytes::copy_from_slice(payload),
                });
            }
        }
        // As Xray-core's client (`handleStatusEnd`), whatever the error flag:
        // writes fail from now on and unsent frames are dropped, while a
        // reader that keeps reading still gets every frame received before
        // the End, then EOF.
        Status::End => {
            e.read_eof = true;
            e.ended = true;
            e.tx.clear();
        }
        _ => {}
    }
    wake(&mut e.read_waker);
    wake(&mut e.write_waker);
    if e.dropped && e.ended {
        state.children.remove(&frame.session_id);
    }
    Ok(true)
}
async fn read_loop(
    shared: Arc<Shared>,
    mut stream: tokio::io::ReadHalf<BoxedTransportStream>,
) -> io::Result<()> {
    let mut bytes = Vec::new();
    loop {
        if let Some((frame, n)) = wire::decode(&bytes)? {
            if !deliver(&shared, frame)? {
                // Xray-core blocks its Mux reader on the session pipe
                // (`handleStatusKeep`). Keep the frame buffered and stop
                // reading the parent until this child drains, ends or is
                // dropped, then decode the frame again.
                shared.drained.notified().await;
                continue;
            }
            bytes.drain(..n);
        } else {
            let capacity = wire::MAX_FRAME - bytes.len();
            if capacity == 0 {
                return Err(closed());
            }
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk[..capacity.min(4096)]).await?;
            if n == 0 {
                return Err(closed());
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
        tokio::task::yield_now().await;
    }
}

async fn idle_loop(shared: Arc<Shared>) {
    loop {
        tokio::time::sleep(IDLE).await;
        let idle = {
            let mut state = lock(&shared.state);
            let idle = state.children.is_empty();
            if idle {
                state.closed = true;
            }
            idle
        };
        if idle {
            break;
        }
    }
}

pub(crate) struct UdpSession {
    target: Target,
    reader: AsyncMutex<Child>,
    writer: AsyncMutex<Child>,
}
impl UdpSession {
    pub(super) fn new(child: Child, target: Target) -> Self {
        Self {
            target,
            writer: AsyncMutex::new(child.writer()),
            reader: AsyncMutex::new(child),
        }
    }
    pub(super) async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), CoreError> {
        if target != &self.target || payload.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Mux datagram").into());
        }
        let mut writer = self.writer.lock().await;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok(())
    }
    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        let mut reader = self.reader.lock().await;
        let mut bytes = vec![0; wire::MAX_PAYLOAD];
        let n = reader.read(&mut bytes).await?;
        if n == 0 {
            return Err(closed().into());
        }
        bytes.truncate(n);
        Ok(datagram::Datagram {
            source: reader.source.clone().unwrap_or_else(|| self.target.clone()),
            payload: bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::DuplexStream, time::timeout};
    fn destination(network: RoutingNetwork) -> Target {
        Target::new(
            RoutingTargetAddr::Domain("example.test".into()),
            8443,
            network,
        )
    }
    fn pair() -> (BoxedTransportStream, DuplexStream) {
        let (a, b) = tokio::io::duplex(256 * 1024);
        (Box::new(protocol_stream::ProtocolStream(a)), b)
    }
    async fn unused() -> Result<BoxedTransportStream, CoreError> {
        panic!("pool should reuse the parent");
    }

    #[test]
    fn mux_udp443_and_native_fallback_match_pinned_dispatch() {
        use xray_config::{MuxSettings, MuxUdp443};
        for tcp in [-1, 0, 4] {
            for udp in [-1, 0, 4] {
                for policy in [MuxUdp443::Reject, MuxUdp443::Allow, MuxUdp443::Skip] {
                    let runtime = Runtime::new(&Some(MuxSettings {
                        concurrency: tcp,
                        xudp_concurrency: udp,
                        udp443: policy,
                        max_reuse_times: MAX_CHILDREN_EVER,
                        xudp_max_reuse_times: MAX_CHILDREN_EVER,
                    }))
                    .unwrap();
                    let tcp_target = destination(RoutingNetwork::Tcp);
                    let udp_target = destination(RoutingNetwork::Udp);
                    let mut quic = udp_target.clone();
                    quic.port = 443;
                    assert_eq!(runtime.pool(&tcp_target).unwrap().is_some(), tcp > 0);
                    let pooled = udp > 0 || udp == 0 && tcp > 0;
                    assert_eq!(runtime.pool(&udp_target).unwrap().is_some(), pooled);
                    match policy {
                        MuxUdp443::Reject => assert!(runtime.pool(&quic).is_err()),
                        MuxUdp443::Skip => assert!(runtime.pool(&quic).unwrap().is_none()),
                        MuxUdp443::Allow => {
                            assert_eq!(runtime.pool(&quic).unwrap().is_some(), pooled)
                        }
                    }
                }
            }
        }
        // The numbers are taken as they are: zero disables a pool and a
        // positive one is exact. Each pool has its own `maxReuseTimes`.
        for (tcp, udp, want_tcp) in [
            (0, 0, None),
            (1, 0, Some(1)),
            (8, 2, Some(8)),
            (128, 0, Some(128)),
            (129, 0, Some(129)),
            (i16::MAX, i16::MAX, Some(i16::MAX as u16)),
        ] {
            let settings = Some(MuxSettings {
                concurrency: tcp,
                xudp_concurrency: udp,
                udp443: MuxUdp443::Reject,
                max_reuse_times: NonZeroU16::MAX,
                xudp_max_reuse_times: NonZeroU16::MIN,
            });
            let runtime = Runtime::new(&settings).unwrap();
            assert_eq!(
                runtime.tcp.as_ref().map(|pool| pool.concurrency),
                want_tcp,
                "{tcp}"
            );
            assert_eq!(
                runtime.udp.as_ref().map(|pool| pool.concurrency),
                (udp > 0).then_some(udp as u16),
                "{udp}"
            );
            let reuse = |pool: &Option<Pool>| pool.as_ref().map(|pool| pool.max_reuse_times);
            assert_eq!(reuse(&runtime.tcp), want_tcp.map(|_| u16::MAX));
            assert_eq!(reuse(&runtime.udp), (udp > 0).then_some(1));
        }
    }

    #[test]
    fn a_pool_has_room_for_as_many_flows_however_small_its_parents_are() {
        for (concurrency, reuse, open) in [
            (128, 1024, 4),
            (i16::MAX as u16, 1024, 4),
            (100, 1024, 6),
            (8, 1024, 64),
            (1, 1024, 512),
            (128, 1, 512),
        ] {
            let limits = Limits::new(
                NonZeroU16::new(concurrency).unwrap(),
                NonZeroU16::new(reuse).unwrap(),
            );
            let live = open * LIVE_PER_OPEN;
            assert_eq!(limits, Limits { open, live }, "{concurrency} {reuse}");
        }
    }

    #[tokio::test]
    async fn a_parent_hands_out_no_more_children_than_its_reuse_limit() {
        let pool = Pool::with_max_reuse(NonZeroU16::new(8).unwrap(), NonZeroU16::new(2).unwrap());
        let target = destination(RoutingNetwork::Tcp);
        let (first, _first_peer) = pair();
        let (second, _second_peer) = pair();
        let one = pool.open(&target, async { Ok(first) }).await.unwrap();
        let two = pool.open(&target, unused()).await.unwrap();
        let three = pool.open(&target, async { Ok(second) }).await.unwrap();
        assert!(Arc::ptr_eq(&one.token.parent, &two.token.parent));
        assert!(!Arc::ptr_eq(&one.token.parent, &three.token.parent));
        pool.close();
        pool.join().await;
    }

    /// A pool with the bounds of a `mux` one, whose parents take few
    /// children, so that a test reaches them.
    fn few_parents(concurrency: u16) -> Pool {
        let mut pool = Pool::new(concurrency);
        pool.limits = Limits::new(NonZeroU16::new(128).unwrap(), MAX_CHILDREN_EVER);
        pool
    }

    #[tokio::test]
    async fn mux_pool_capacity_close_join_and_cancelled_cold_connect_are_bounded() {
        let pool = few_parents(2);
        let target = destination(RoutingNetwork::Tcp);
        let mut peers = Vec::new();
        let mut children = Vec::new();
        for _ in 0..pool.limits.open {
            let (stream, peer) = pair();
            peers.push(peer);
            children.push(pool.open(&target, async { Ok(stream) }).await.unwrap());
            children.push(pool.open(&target, unused()).await.unwrap());
        }
        assert!(
            matches!(pool.open(&target,unused()).await,Err(CoreError::Io(e)) if e.kind()==io::ErrorKind::WouldBlock)
        );
        pool.close();
        pool.join().await;
        for child in &mut children {
            assert!(child.write_all(b"closed").await.is_err());
            assert!(child.read_u8().await.is_err());
        }
        assert!(lock(&pool.parents).is_empty());
        assert!(pool.open(&target, unused()).await.is_err());
        let pool = Pool::new(2);
        let pending = pool.open(&target, std::future::pending());
        tokio::pin!(pending);
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        pool.close();
        assert!(pending.await.is_err());
        pool.join().await;
        assert!(lock(&pool.parents).is_empty());
    }

    #[tokio::test]
    async fn mux_exhausted_parents_with_live_children_do_not_block_new_parents() {
        let pool = few_parents(8);
        let target = destination(RoutingNetwork::Tcp);
        let mut peers = Vec::new();
        let mut children = Vec::new();
        async fn open(
            pool: &Pool,
            target: &Target,
            peers: &mut Vec<DuplexStream>,
        ) -> Result<Child, CoreError> {
            let (stream, peer) = pair();
            peers.push(peer);
            pool.open(target, async { Ok(stream) }).await
        }
        // Each parent has used every session ID and keeps one long-lived child.
        for _ in 0..pool.limits.live {
            let child = open(&pool, &target, &mut peers).await.unwrap();
            lock(&child.token.parent.shared.state).next = MAX_CHILDREN_EVER.get();
            children.push(child);
        }
        assert!(
            matches!(open(&pool, &target, &mut peers).await,Err(CoreError::Io(e)) if e.kind()==io::ErrorKind::WouldBlock)
        );
        assert_eq!(lock(&pool.parents).len(), pool.limits.live);
        for child in &children {
            assert!(!lock(&child.token.parent.shared.state).closed);
        }
        // A parent whose last child ended is retired, freeing its slot.
        let parent = children[0].token.parent.clone();
        drop(children.remove(0));
        timeout(Duration::from_secs(5), async {
            while !lock(&parent.shared.state).children.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(parent);
        let child = open(&pool, &target, &mut peers).await.unwrap();
        assert!(!lock(&child.token.parent.shared.state).exhausted());
        assert_eq!(lock(&pool.parents).len(), pool.limits.live);
        pool.close();
        pool.join().await;
    }

    fn keep(id: u16, payload: &[u8]) -> Vec<u8> {
        wire::encode(&Frame {
            session_id: id,
            status: Status::Keep,
            error: false,
            target: None,
            global_id: None,
            payload: Some(payload),
        })
        .unwrap()
    }
    fn end(id: u16) -> Vec<u8> {
        end_with(id, false)
    }
    fn end_with(id: u16, error: bool) -> Vec<u8> {
        wire::encode(&Frame {
            session_id: id,
            status: Status::End,
            error,
            target: None,
            global_id: None,
            payload: None,
        })
        .unwrap()
    }
    async fn wait_until_ended(child: &Child) {
        while !lock(&child.token.parent.shared.state)
            .children
            .get(&child.token.id)
            .is_some_and(|entry| entry.ended)
        {
            tokio::task::yield_now().await;
        }
    }
    /// One poll of a write: an operation waiting for anything shows up as
    /// `Pending` instead of as a late error.
    async fn poll_write_once(child: &mut Child, data: &[u8]) -> Poll<io::Result<usize>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *child).poll_write(cx, data))).await
    }
    /// One poll of a flush, as [`poll_write_once`].
    async fn poll_flush_once(child: &mut Child) -> Poll<io::Result<()>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *child).poll_flush(cx))).await
    }

    #[tokio::test]
    async fn mux_peer_end_with_error_flag_still_delivers_received_data() {
        timeout(Duration::from_secs(10), async {
            let pool = Pool::new(2);
            let target = destination(RoutingNetwork::Tcp);
            let (stream, mut peer) = pair();
            let mut child = pool.open(&target, async { Ok(stream) }).await.unwrap();
            child.flush().await.unwrap();
            let id = child.token.id;
            peer.write_all(&keep(id, b"first ")).await.unwrap();
            peer.write_all(&keep(id, b"second")).await.unwrap();
            // Xray-core's server flags the End when its read from the target
            // failed; its client still hands over what came before.
            peer.write_all(&end_with(id, true)).await.unwrap();
            wait_until_ended(&child).await;
            let mut received = Vec::new();
            child.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"first second");
            assert!(matches!(
                poll_write_once(&mut child, b"late").await,
                Poll::Ready(Err(_))
            ));
            pool.close();
            pool.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_peer_end_with_unsent_uplink_fails_writes_at_once_and_keeps_received_data() {
        timeout(Duration::from_secs(10), async {
            let pool = Pool::new(2);
            let target = destination(RoutingNetwork::Tcp);
            // A tiny pipe the peer never reads keeps the uplink frame in flight.
            let (stream, mut peer) = tokio::io::duplex(64);
            let stream: BoxedTransportStream = Box::new(protocol_stream::ProtocolStream(stream));
            let mut child = pool.open(&target, async { Ok(stream) }).await.unwrap();
            child.write_all(&[0x47; 4096]).await.unwrap();
            let id = child.token.id;
            peer.write_all(&keep(id, b"response ")).await.unwrap();
            peer.write_all(&keep(id, b"body")).await.unwrap();
            peer.write_all(&end(id)).await.unwrap();
            wait_until_ended(&child).await;
            {
                let state = lock(&child.token.parent.shared.state);
                let entry = &state.children[&id];
                assert_ne!(entry.sent, entry.accepted, "the uplink must be unsent");
            }
            // The uplink is interrupted at once, with the response still
            // unread: neither a write nor a flush of the lost data waits.
            assert!(matches!(
                poll_write_once(&mut child, b"late").await,
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                poll_flush_once(&mut child).await,
                Poll::Ready(Err(_))
            ));
            // The failed uplink does not take the received data with it.
            let mut received = Vec::new();
            child.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"response body");
            pool.close();
            pool.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_write_after_peer_end_fails_while_reader_stops_before_eof() {
        timeout(Duration::from_secs(10), async {
            let pool = Pool::new(2);
            let target = destination(RoutingNetwork::Tcp);
            let (stream, mut peer) = pair();
            let mut child = pool.open(&target, async { Ok(stream) }).await.unwrap();
            child.write_all(b"request head").await.unwrap();
            child.flush().await.unwrap();
            let id = child.token.id;
            let response = b"length-framed response";
            peer.write_all(&keep(id, response)).await.unwrap();
            peer.write_all(&end(id)).await.unwrap();
            wait_until_ended(&child).await;
            // A caller that frames the response itself takes its bytes and
            // never asks for EOF, while it still has a request body to send.
            let mut received = vec![0; response.len()];
            child.read_exact(&mut received).await.unwrap();
            assert_eq!(received, response);
            assert!(
                matches!(
                    poll_write_once(&mut child, b"request body").await,
                    Poll::Ready(Err(_))
                ),
                "a write after the End must not wait for the reader's EOF"
            );
            // Everything written before the End went out, so nothing is lost.
            assert!(matches!(
                poll_flush_once(&mut child).await,
                Poll::Ready(Ok(()))
            ));
            assert_eq!(child.read(&mut received).await.unwrap(), 0);
            pool.close();
            pool.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_open_takes_free_parent_while_cold_connect_stalls() {
        let pool = Pool::new(1);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, _peer) = pair();
        let first = pool.open(&target, async { Ok(stream) }).await.unwrap();
        let parent = first.token.parent.clone();
        // The only parent is full, so this open dials one that never connects.
        let stalled = pool.open(&target, std::future::pending());
        tokio::pin!(stalled);
        std::future::poll_fn(|cx| {
            assert!(stalled.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(first);
        timeout(Duration::from_secs(5), async {
            while !lock(&parent.shared.state).children.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let second = timeout(Duration::from_secs(1), pool.open(&target, unused()))
            .await
            .expect("an open with a free parent must not wait for a cold connect")
            .unwrap();
        assert!(Arc::ptr_eq(&second.token.parent, &parent));
        drop(second);
        pool.close();
        assert!(stalled.await.is_err());
        pool.join().await;
    }
    fn queued(child: &Child) -> Option<usize> {
        let state = lock(&child.token.parent.shared.state);
        let entry = state.children.get(&child.token.id)?;
        assert!(!entry.failed, "a full queue must not fail the child");
        Some(entry.rx.len())
    }
    async fn wait_for_end(peer: &mut DuplexStream, id: u16) {
        let mut received = Vec::new();
        loop {
            let mut chunk = [0; 512];
            let n = peer.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "parent closed before END");
            received.extend_from_slice(&chunk[..n]);
            while let Some((frame, n)) = wire::decode(&received).unwrap() {
                if frame.status == Status::End && frame.session_id == id {
                    return;
                }
                received.drain(..n);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mux_slow_child_backpressures_parent_and_delivers_multi_mib_intact() {
        use sha2::{Digest, Sha256};
        const LEN: usize = 4 * 1024 * 1024;
        let pool = Pool::new(2);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, peer) = pair();
        let mut slow = pool.open(&target, async { Ok(stream) }).await.unwrap();
        let mut sibling = pool.open(&target, unused()).await.unwrap();
        slow.flush().await.unwrap();
        sibling.flush().await.unwrap();
        let (slow_id, sibling_id) = (slow.token.id, sibling.token.id);
        let mut seed = 0x6d75_7866_u32;
        let payload: Vec<u8> = (0..LEN)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let expected = Sha256::digest(&payload);
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let _drain = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = peer_read.read_to_end(&mut sink).await;
        });
        let producer = tokio::spawn(async move {
            let mut chunks = payload.chunks(wire::MAX_PAYLOAD);
            for chunk in chunks.by_ref().take(CHILD_QUEUE + 2) {
                peer_write.write_all(&keep(slow_id, chunk)).await.unwrap();
            }
            // Queued behind the stalled child, as in Xray-core.
            peer_write
                .write_all(&keep(sibling_id, b"alive"))
                .await
                .unwrap();
            for chunk in chunks {
                peer_write.write_all(&keep(slow_id, chunk)).await.unwrap();
            }
            peer_write.write_all(&end(slow_id)).await.unwrap();
            peer_write
        });
        // The consumer stalls: the old runtime reset the child here.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(queued(&slow), Some(CHILD_QUEUE));
        let mut alive = [0; 5];
        assert!(
            timeout(Duration::from_secs(1), sibling.read_exact(&mut alive))
                .await
                .is_err()
        );
        let sibling_read = async {
            sibling.read_exact(&mut alive).await.unwrap();
            assert_eq!(&alive, b"alive");
        };
        let slow_read = async {
            let mut digest = Sha256::new();
            let (mut total, mut chunk) = (0, vec![0; 1000]);
            loop {
                let n = slow.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                digest.update(&chunk[..n]);
                total += n;
                assert!(queued(&slow).unwrap() <= CHILD_QUEUE);
                if total % (64 * 1024) < n {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            assert_eq!(total, LEN);
            assert_eq!(digest.finalize(), expected);
        };
        timeout(Duration::from_secs(30), async {
            tokio::join!(sibling_read, slow_read);
        })
        .await
        .unwrap();
        let _peer_write = producer.await.unwrap();
        assert!(!format!("{pool:?}").contains("example.test"));
        pool.close();
        pool.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn mux_stalled_child_release_and_parent_close_do_not_deadlock() {
        timeout(Duration::from_secs(10), async {
            let pool = Pool::new(2);
            let target = destination(RoutingNetwork::Tcp);
            let (stream, mut peer) = pair();
            let mut stalled = pool.open(&target, async { Ok(stream) }).await.unwrap();
            let mut sibling = pool.open(&target, unused()).await.unwrap();
            stalled.flush().await.unwrap();
            sibling.flush().await.unwrap();
            let stalled_id = stalled.token.id;
            for _ in 0..CHILD_QUEUE + 4 {
                peer.write_all(&keep(stalled_id, &[0x55; 8192]))
                    .await
                    .unwrap();
            }
            peer.write_all(&keep(sibling.token.id, b"alive"))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(queued(&stalled), Some(CHILD_QUEUE));
            // Releasing the stalled child lets the reader discard its frames
            // and reach the sibling, and the peer learns the child ended.
            drop(stalled);
            let mut response = [0; 5];
            sibling.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"alive");
            wait_for_end(&mut peer, stalled_id).await;

            // A child that is never read again cannot hold parent shutdown.
            let mut stalled = pool.open(&target, unused()).await.unwrap();
            stalled.flush().await.unwrap();
            for _ in 0..CHILD_QUEUE + 4 {
                peer.write_all(&keep(stalled.token.id, &[0x55; 8192]))
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(queued(&stalled), Some(CHILD_QUEUE));
            pool.close();
            pool.join().await;
            assert!(stalled.read_u8().await.is_err());
            assert!(sibling.read_u8().await.is_err());
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn mux_stalled_datagram_child_keeps_every_datagram_and_boundary() {
        timeout(Duration::from_secs(10), async {
            let pool = Pool::new(2);
            let target = destination(RoutingNetwork::Udp);
            let (stream, mut peer) = pair();
            let mut child = pool
                .open_datagram(&target, [7; 8], async { Ok(stream) })
                .await
                .unwrap();
            let datagrams: Vec<Vec<u8>> = (0..CHILD_QUEUE + 4)
                .map(|i| vec![i as u8; 100 + i * 600])
                .collect();
            for datagram in &datagrams {
                peer.write_all(&keep(child.token.id, datagram))
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(queued(&child), Some(CHILD_QUEUE));
            let mut bytes = vec![0; wire::MAX_PAYLOAD];
            for datagram in &datagrams {
                let n = child.read(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..n], datagram.as_slice());
            }
            pool.close();
            pool.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_peer_failure_reconnects_for_new_children_without_replaying_old_data() {
        let pool = Pool::new(4);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, peer) = pair();
        let mut old = pool.open(&target, async { Ok(stream) }).await.unwrap();
        old.write_all(b"must not replay").await.unwrap();
        old.flush().await.unwrap();
        drop(peer);
        assert!(old.read_u8().await.is_err());
        let (stream, mut peer) = pair();
        let mut new = pool.open(&target, async { Ok(stream) }).await.unwrap();
        new.write_all(b"new").await.unwrap();
        new.flush().await.unwrap();
        let mut bytes = [0; 512];
        let n = peer.read(&mut bytes).await.unwrap();
        assert!(!bytes[..n].windows(15).any(|w| w == b"must not replay"));
        assert!(bytes[..n].windows(3).any(|w| w == b"new"));
        pool.close();
        pool.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn mux_idle_parent_expires_and_session_ids_do_not_recycle() {
        let pool = Pool::new(1);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, _peer) = pair();
        let first = pool.open(&target, async { Ok(stream) }).await.unwrap();
        let parent = first.token.parent.clone();
        let old_id = first.token.id;
        drop(first);
        let second = pool.open(&target, unused()).await.unwrap();
        assert!(second.token.id > old_id);
        drop(second);
        // Let the driver send any pending END before observing idleness.
        tokio::task::yield_now().await;
        tokio::time::advance(IDLE * 2).await;
        tokio::task::yield_now().await;
        assert!(lock(&parent.shared.state).closed);
        pool.close();
        pool.join().await;
    }

    /// Reads `peer` to its end: true once the parent's side is closed.
    async fn closes(peer: &mut DuplexStream) -> bool {
        let mut sink = [0; 4096];
        timeout(Duration::from_secs(5), async {
            while !matches!(peer.read(&mut sink).await, Ok(0) | Err(_)) {}
        })
        .await
        .is_ok()
    }

    /// Reads `peer` until `payload` came through it.
    async fn carries(peer: &mut DuplexStream, payload: &[u8]) -> bool {
        let mut seen = Vec::new();
        let mut chunk = [0; 4096];
        timeout(Duration::from_secs(5), async {
            while !seen.windows(payload.len()).any(|w| w == payload) {
                match peer.read(&mut chunk).await {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                }
            }
            true
        })
        .await
        .unwrap_or(false)
    }

    /// A network change: the parent no flow holds closes at once, the one
    /// with a flow keeps it and takes no other, and closes when the flow
    /// lets go, well inside the idle time.
    #[tokio::test]
    async fn mux_network_change_retires_parents_and_keeps_their_flows() {
        let pool = Pool::new(2);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, mut busy_peer) = pair();
        let mut flow = pool.open(&target, async { Ok(stream) }).await.unwrap();
        let sibling = pool.open(&target, unused()).await.unwrap();
        let (stream, mut idle_peer) = pair();
        drop(pool.open(&target, async { Ok(stream) }).await.unwrap());

        pool.retire();
        assert!(closes(&mut idle_peer).await, "the idle parent stays open");

        // The flow of the old network runs on.
        flow.write_all(b"still here").await.unwrap();
        flow.flush().await.unwrap();
        assert!(carries(&mut busy_peer, b"still here").await);

        // A new flow dials: the parent of the old network does not take it,
        // though it has room again.
        drop(sibling);
        let (stream, mut new_peer) = pair();
        let dialed = std::sync::atomic::AtomicBool::new(false);
        let mut new = pool
            .open(&target, async {
                dialed.store(true, Ordering::Release);
                Ok(stream)
            })
            .await
            .unwrap();
        assert!(dialed.load(Ordering::Acquire));
        new.write_all(b"new network").await.unwrap();
        new.flush().await.unwrap();
        assert!(carries(&mut new_peer, b"new network").await);
        // The parents of the new network pool as before.
        let pooled = pool.open(&target, unused()).await.unwrap();
        assert!(Arc::ptr_eq(&new.token.parent, &pooled.token.parent));

        drop(flow);
        assert!(
            closes(&mut busy_peer).await,
            "a retired parent outlives its last flow"
        );
        pool.close();
        pool.join().await;
    }

    /// A parent whose connect ran across the change serves the flow that
    /// dialed it and no other.
    #[tokio::test]
    async fn mux_parent_connecting_across_a_network_change_is_not_shared() {
        let pool = Pool::new(8);
        let target = destination(RoutingNetwork::Tcp);
        let (stream, mut straddling_peer) = pair();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let opening = pool.open(&target, async {
            let _ = released.await;
            Ok(stream)
        });
        tokio::pin!(opening);
        std::future::poll_fn(|cx| {
            assert!(opening.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        pool.retire();
        release.send(()).unwrap();
        let mut straddling = opening.await.unwrap();
        straddling.write_all(b"in flight").await.unwrap();
        straddling.flush().await.unwrap();
        assert!(carries(&mut straddling_peer, b"in flight").await);

        let (stream, _new_peer) = pair();
        let dialed = std::sync::atomic::AtomicBool::new(false);
        let new = pool
            .open(&target, async {
                dialed.store(true, Ordering::Release);
                Ok(stream)
            })
            .await
            .unwrap();
        assert!(
            dialed.load(Ordering::Acquire),
            "a parent of the old network took a new flow"
        );
        assert!(!Arc::ptr_eq(&straddling.token.parent, &new.token.parent));
        drop(straddling);
        assert!(closes(&mut straddling_peer).await);
        pool.close();
        pool.join().await;
    }

    /// Flows left on parents of the old network do not take the room of new
    /// parents, and repeated changes are cheap and harmless, also on a
    /// closed pool.
    #[tokio::test]
    async fn mux_retired_parents_leave_room_and_repeats_are_harmless() {
        let pool = Pool::new(1);
        let target = destination(RoutingNetwork::Tcp);
        pool.retire();
        let mut peers = Vec::new();
        let mut old = Vec::new();
        for _ in 0..pool.limits.open {
            let (stream, peer) = pair();
            peers.push(peer);
            old.push(pool.open(&target, async { Ok(stream) }).await.unwrap());
        }
        for _ in 0..8 {
            pool.retire();
        }
        let mut new = Vec::new();
        for _ in 0..pool.limits.open {
            let (stream, peer) = pair();
            peers.push(peer);
            new.push(pool.open(&target, async { Ok(stream) }).await.unwrap());
        }
        assert!(matches!(
            pool.open(&target, unused()).await,
            Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock
        ));
        for child in &mut old {
            child.write_all(b"old").await.unwrap();
        }
        pool.close();
        pool.join().await;
        pool.retire();
        assert!(pool.open(&target, unused()).await.is_err());
    }
}
