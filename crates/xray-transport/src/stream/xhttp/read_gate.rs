//! A bound on the response DATA that HTTP/2 connections hold unread, kept
//! by pausing their socket reads rather than by small flow-control windows.
//!
//! A byte the server sends becomes process memory only when a connection
//! reads it off its socket; until then it waits in the kernel and TCP pushes
//! back. So connections that share a [`ReadGate`] stop reading while the DATA
//! they have read and their readers have not yet taken reaches the gate's
//! limit, and read again once readers bring it back under. The windows can
//! then stay as large as speed needs: credit a connection announced is not
//! memory until it is read.
//!
//! Accounting is exact and needs nothing from h2. Each connection's reads
//! pass through a [`FrameCounter`] that follows the frame headers in the
//! stream: the payload of a DATA frame counts, as it is read, against the
//! stream it belongs to if that stream has a reader registered
//! ([`ConnectionStreams::register`]), and goes back as the reader takes its
//! bytes or when the reader goes away. Frames of any other type, padding,
//! and DATA for streams without a reader (one reset or never opened) count
//! nothing, so traffic that is not response data never closes the gate.
//!
//! The gate is strict: every stream's unread DATA counts, whether its reader
//! reads or not. A connection reads the frame it has begun to its end, since
//! h2 hands no part of a DATA frame to its reader before all of it, so each
//! connection may carry the gate past its limit by one frame.
//!
//! Readers that stopped could hold the gate closed for everybody. A stream
//! is stalled when it holds unread DATA and its reader has taken nothing for
//! [`STALL_AFTER`]. Stalled streams are left alone while the others have
//! room; when they crowd the others out (the gate stays closed for
//! [`STALL_AFTER`], or they hold more than half the limit when it closes),
//! [`STALLED_STREAMS`] decides: reset every stalled stream, or hold them
//! and keep everybody waiting until they read.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Context, Waker};

use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

/// What the connections of a constrained host may hold unread together.
pub(crate) const CONSTRAINED_UNREAD_LIMIT: usize = 8 * 1024 * 1024;

/// How long a stream's reader may take nothing, while the stream holds
/// unread DATA, before the stream counts as stalled.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(5);

/// The least time between two checks for stalled streams crowding the
/// others out, made when the gate closes.
const CHECK_EVERY: Duration = Duration::from_secs(1);

/// What a gate does with stalled streams that crowd the others out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StalledStreams {
    /// Reset every stalled stream (RST_STREAM CANCEL): its reader sees an
    /// error and the bytes it held go.
    Reset,
    /// Keep them: the others wait until the stalled readers read.
    Hold,
}

/// What this build does with stalled streams that crowd the others out.
pub(crate) const STALLED_STREAMS: StalledStreams = StalledStreams::Reset;

const FRAME_HEADER_LEN: usize = 9;
const DATA_FRAME: u8 = 0x0;
const PADDED: u8 = 0x8;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What ends a stream for its gate: called once, with no lock held.
pub(crate) type ResetStream = Box<dyn FnOnce() + Send>;

/// Unread response DATA of the connections that share it, and whether they
/// may read.
pub struct ReadGate {
    limit: usize,
    /// The gate opens again once counted DATA falls to this, so that it does
    /// not close and open for every frame.
    reopen: usize,
    counted: AtomicUsize,
    /// Changes only under `waiting`'s lock. `counted` and `closed` are
    /// written and read in sequentially consistent order, and a closing
    /// thread checks `counted` again after it stores `closed`, so a reader
    /// that drains the gate as it closes is never missed.
    closed: AtomicBool,
    waiting: Mutex<Vec<Waker>>,
    /// Counts the times the gate closed.
    closures: AtomicU64,
    /// A task watches for stalled streams once the gate first closed.
    watching: AtomicBool,
    last_check: Mutex<Option<Instant>>,
    on_close: Notify,
    connections: Mutex<Vec<Weak<ConnectionStreams>>>,
    policy: StalledStreams,
    resets: AtomicU64,
}

impl std::fmt::Debug for ReadGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadGate")
            .field("limit", &self.limit)
            .field("counted", &self.counted)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl ReadGate {
    /// A gate that closes at `limit` bytes unread and opens again at seven
    /// eighths of it, with this build's [`STALLED_STREAMS`].
    pub fn new(limit: usize) -> Arc<Self> {
        Self::with_policy(limit, STALLED_STREAMS)
    }

    /// [`Self::new`] that holds stalled streams rather than resetting them.
    pub fn holding_stalled_streams(limit: usize) -> Arc<Self> {
        Self::with_policy(limit, StalledStreams::Hold)
    }

    fn with_policy(limit: usize, policy: StalledStreams) -> Arc<Self> {
        Arc::new(Self {
            limit,
            reopen: limit - limit / 8,
            counted: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            waiting: Mutex::new(Vec::new()),
            closures: AtomicU64::new(0),
            watching: AtomicBool::new(false),
            last_check: Mutex::new(None),
            on_close: Notify::new(),
            connections: Mutex::new(Vec::new()),
            policy,
            resets: AtomicU64::new(0),
        })
    }

    /// The gate a constrained host's connections share.
    pub(crate) fn constrained() -> Arc<Self> {
        static GATE: OnceLock<Arc<ReadGate>> = OnceLock::new();
        Arc::clone(GATE.get_or_init(|| Self::new(CONSTRAINED_UNREAD_LIMIT)))
    }

    /// Response DATA read and not yet taken by its readers.
    pub fn unread(&self) -> usize {
        self.counted.load(Ordering::SeqCst)
    }

    /// Whether the gate is closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Streams this gate reset because their readers stalled.
    pub fn resets(&self) -> u64 {
        self.resets.load(Ordering::Relaxed)
    }

    /// Whether a connection may read now. A closed gate wakes `cx` when it
    /// opens.
    pub(crate) fn poll_open(self: &Arc<Self>, cx: &Context<'_>) -> bool {
        if !self.closed.load(Ordering::SeqCst) {
            return true;
        }
        let mut waiting = lock(&self.waiting);
        if !self.closed.load(Ordering::SeqCst) {
            return true;
        }
        // Closed with too little counted to stay closed cannot happen; if it
        // did, opening here is what keeps the connections alive.
        if self.counted.load(Ordering::SeqCst) <= self.reopen {
            self.closed.store(false, Ordering::SeqCst);
            let others = std::mem::take(&mut *waiting);
            drop(waiting);
            for waker in others {
                waker.wake();
            }
            return true;
        }
        if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
            waiting.push(cx.waker().clone());
        }
        drop(waiting);
        // A connection that waits here is who the stall watch serves. If the
        // watch went with another runtime, this one starts it again.
        self.ensure_watch();
        false
    }

    fn add(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self.counted.fetch_add(bytes, Ordering::SeqCst) + bytes;
        if now < self.limit || self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut waiting = lock(&self.waiting);
        if self.closed.load(Ordering::SeqCst) || self.counted.load(Ordering::SeqCst) < self.limit {
            return;
        }
        self.closed.store(true, Ordering::SeqCst);
        // A `release` that drained the gate before it saw `closed` leaves
        // this to us.
        if self.counted.load(Ordering::SeqCst) <= self.reopen {
            self.closed.store(false, Ordering::SeqCst);
            let others = std::mem::take(&mut *waiting);
            drop(waiting);
            for waker in others {
                waker.wake();
            }
            return;
        }
        self.closures.fetch_add(1, Ordering::SeqCst);
        drop(waiting);
        self.on_close.notify_waiters();
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self
            .counted
            .fetch_sub(bytes, Ordering::SeqCst)
            .saturating_sub(bytes);
        if now > self.reopen || !self.closed.load(Ordering::SeqCst) {
            return;
        }
        let waiting = {
            let mut waiting = lock(&self.waiting);
            if !self.closed.load(Ordering::SeqCst)
                || self.counted.load(Ordering::SeqCst) > self.reopen
            {
                return;
            }
            self.closed.store(false, Ordering::SeqCst);
            std::mem::take(&mut *waiting)
        };
        for waker in waiting {
            waker.wake();
        }
    }

    fn connections(&self) -> Vec<Arc<ConnectionStreams>> {
        let mut connections = lock(&self.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        connections.iter().filter_map(Weak::upgrade).collect()
    }

    /// Unread DATA of each stream, summed.
    pub fn held(&self) -> usize {
        self.connections()
            .iter()
            .flat_map(|connection| {
                lock(&connection.streams)
                    .values()
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .map(|stream| lock(&stream).unread)
            .sum()
    }

    /// Starts the stall watch, once per gate, from a task of the runtime
    /// the connections run on.
    fn ensure_watch(self: &Arc<Self>) {
        if self.watching.swap(true, Ordering::SeqCst) {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                // Moved into the task, so that it goes with the task even if
                // the runtime stops before the task first runs.
                let watching = Watching(Arc::clone(self));
                runtime.spawn(Arc::clone(self).watch(watching));
            }
            Err(_) => self.watching.store(false, Ordering::SeqCst),
        }
    }

    /// While the gate is closed: checks whether stalled streams crowd the
    /// others out when it closes, and again [`STALL_AFTER`] later if it
    /// stayed closed all along. While it is open it waits for the next
    /// closure, with no timer.
    async fn watch(self: Arc<Self>, _watching: Watching) {
        loop {
            let closed = self.on_close.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if !self.is_closed() {
                closed.await;
            }
            let closure = self.closures.load(Ordering::SeqCst);
            self.check(Instant::now(), false);
            tokio::time::sleep(STALL_AFTER).await;
            if self.is_closed() && self.closures.load(Ordering::SeqCst) == closure {
                self.check(Instant::now(), true);
            }
        }
    }

    /// Resets (or holds) the stalled streams if they crowd the others out:
    /// the gate has been closed for [`STALL_AFTER`] (`frozen`), or they hold
    /// more than half the limit. Checks made because the gate closed come at
    /// most once per [`CHECK_EVERY`].
    pub(crate) fn check(&self, now: Instant, frozen: bool) -> usize {
        if !frozen {
            let mut last = lock(&self.last_check);
            if last.is_some_and(|last| now.saturating_duration_since(last) < CHECK_EVERY) {
                return 0;
            }
            *last = Some(now);
        }
        let mut stalled = Vec::new();
        for connection in self.connections() {
            for (&id, stream) in lock(&connection.streams).iter() {
                let state = lock(stream);
                if state.unread > 0
                    && now.saturating_duration_since(state.last_progress) >= STALL_AFTER
                {
                    stalled.push((
                        Arc::clone(&connection),
                        id,
                        Arc::clone(stream),
                        state.unread,
                    ));
                }
            }
        }
        let held: usize = stalled.iter().map(|(.., unread)| unread).sum();
        if held == 0 || (!frozen && held <= self.limit / 2) {
            return 0;
        }
        if self.policy == StalledStreams::Hold {
            return 0;
        }
        // Every stalled stream goes, not just enough of them: what is left
        // still has its credit, refills, and would crowd the others out
        // again at the next check.
        let mut reset = 0;
        for (connection, id, stream, _) in stalled {
            let (left, handle) = {
                let mut state = lock(&stream);
                state.was_reset = true;
                (std::mem::take(&mut state.unread), state.reset.take())
            };
            lock(&connection.streams).remove(&id);
            self.release(left);
            if let Some(handle) = handle {
                handle();
            }
            self.resets.fetch_add(1, Ordering::Relaxed);
            reset += left;
        }
        reset
    }
}

/// Held by the stall watch: a runtime that stops drops the watch with it,
/// and the next closure, on whatever runtime, starts another. Connections
/// that already wait on a closed gate are woken, so that one of another
/// runtime starts the watch there instead of waiting unwatched.
struct Watching(Arc<ReadGate>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.watching.store(false, Ordering::SeqCst);
        let waiting = std::mem::take(&mut *lock(&self.0.waiting));
        for waker in waiting {
            waker.wake();
        }
    }
}

struct StreamState {
    /// DATA received and not yet taken by the reader.
    unread: usize,
    /// When the reader last took something, or the stream was registered.
    last_progress: Instant,
    /// Ends the stream when its reader stalled; `None` once used.
    reset: Option<ResetStream>,
    /// The gate reset the stream: DATA still arriving counts nothing.
    was_reset: bool,
}

/// The streams of one connection whose DATA counts against its gate.
pub(crate) struct ConnectionStreams {
    gate: Arc<ReadGate>,
    streams: Mutex<HashMap<u32, Arc<Mutex<StreamState>>>>,
}

impl std::fmt::Debug for ConnectionStreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionStreams").finish_non_exhaustive()
    }
}

impl ConnectionStreams {
    pub(crate) fn new(gate: Arc<ReadGate>) -> Arc<Self> {
        let connection = Arc::new(Self {
            gate: Arc::clone(&gate),
            streams: Mutex::new(HashMap::new()),
        });
        let mut connections = lock(&gate.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        connections.push(Arc::downgrade(&connection));
        connection
    }

    pub(crate) fn gate(&self) -> &Arc<ReadGate> {
        &self.gate
    }

    /// Counts the DATA of stream `id` from now until the returned reader
    /// goes away. Register a stream before its response can arrive.
    pub(crate) fn register(self: &Arc<Self>, id: u32) -> StreamUnread {
        let state = Arc::new(Mutex::new(StreamState {
            unread: 0,
            last_progress: Instant::now(),
            reset: None,
            was_reset: false,
        }));
        lock(&self.streams).insert(id, Arc::clone(&state));
        StreamUnread {
            connection: Arc::clone(self),
            id,
            state,
        }
    }

    /// DATA arrived for stream `id`: `bytes` count until its reader takes
    /// them. Nothing counts for a stream without a reader.
    fn received(&self, id: u32, bytes: usize) {
        let Some(stream) = lock(&self.streams).get(&id).cloned() else {
            return;
        };
        {
            let mut state = lock(&stream);
            if state.was_reset {
                return;
            }
            state.unread += bytes;
        }
        self.gate.add(bytes);
        if self.gate.is_closed() {
            self.gate.ensure_watch();
        }
    }
}

/// One stream's unread DATA. Dropping it releases what is left and stops
/// counting the stream.
pub(crate) struct StreamUnread {
    connection: Arc<ConnectionStreams>,
    id: u32,
    state: Arc<Mutex<StreamState>>,
}

impl std::fmt::Debug for StreamUnread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamUnread")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl StreamUnread {
    /// What ends the stream if its reader stalls and the gate resets it.
    pub(crate) fn on_reset(&self, reset: ResetStream) {
        lock(&self.state).reset = Some(reset);
    }

    /// The reader took `bytes`.
    pub(crate) fn consumed(&self, bytes: usize) {
        let taken = {
            let mut state = lock(&self.state);
            let taken = state.unread.min(bytes);
            state.unread -= taken;
            state.last_progress = Instant::now();
            taken
        };
        self.connection.gate.release(taken);
    }
}

impl Drop for StreamUnread {
    fn drop(&mut self) {
        lock(&self.connection.streams).remove(&self.id);
        let left = std::mem::take(&mut lock(&self.state).unread);
        self.connection.gate.release(left);
    }
}

/// Follows the HTTP/2 frames in a connection's read stream (RFC 9113
/// section 4.1) and counts DATA payloads against their streams as the bytes
/// pass.
#[derive(Debug, Default)]
pub(crate) struct FrameCounter {
    header: [u8; FRAME_HEADER_LEN],
    have: usize,
    /// Payload bytes of the current frame not yet seen.
    payload_left: usize,
    /// The stream the current frame's data belongs to, for a DATA frame.
    data_of: Option<u32>,
    /// A padded DATA frame whose pad length byte comes next.
    pad_next: bool,
    /// Padding at the end of the current frame, which counts nothing.
    pad_left: usize,
}

impl FrameCounter {
    /// Payload bytes of the frame being read that have not arrived yet. A
    /// connection always reads its current frame to its end: h2 hands a
    /// reader no part of a DATA frame before all of it.
    pub(crate) fn frame_left(&self) -> usize {
        self.payload_left
    }

    /// Bytes the connection just read.
    pub(crate) fn observe(&mut self, connection: &ConnectionStreams, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.payload_left > 0 {
                if self.pad_next {
                    self.pad_next = false;
                    self.pad_left = usize::from(bytes[0]);
                    self.payload_left -= 1;
                    bytes = &bytes[1..];
                    continue;
                }
                let take = self.payload_left.min(bytes.len());
                if let Some(id) = self.data_of {
                    let data = take.min(self.payload_left.saturating_sub(self.pad_left));
                    connection.received(id, data);
                }
                self.payload_left -= take;
                bytes = &bytes[take..];
                continue;
            }
            let take = (FRAME_HEADER_LEN - self.have).min(bytes.len());
            self.header[self.have..self.have + take].copy_from_slice(&bytes[..take]);
            self.have += take;
            bytes = &bytes[take..];
            if self.have < FRAME_HEADER_LEN {
                continue;
            }
            self.have = 0;
            let h = self.header;
            let length = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
            let id = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
            self.payload_left = length;
            self.pad_left = 0;
            let data = h[3] == DATA_FRAME && length > 0;
            self.data_of = data.then_some(id);
            self.pad_next = data && h[4] & PADDED != 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            (payload.len() >> 16) as u8,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
            kind,
            flags,
        ];
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn counts_data_of_registered_streams_only() {
        let gate = ReadGate::new(1 << 20);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let one = connection.register(1);
        let mut counter = FrameCounter::default();
        let mut wire = Vec::new();
        wire.extend(frame(0x4, 0, 0, &[0; 12])); // SETTINGS
        wire.extend(frame(DATA_FRAME, 0, 1, &[7; 1000]));
        wire.extend(frame(0x8, 0, 0, &[0, 0, 1, 0])); // WINDOW_UPDATE
        wire.extend(frame(0x6, 0, 0, &[0; 8])); // PING
        wire.extend(frame(DATA_FRAME, 0, 3, &[7; 500])); // no reader
        wire.extend(frame(
            DATA_FRAME,
            PADDED,
            1,
            &[[9].as_slice(), &[7; 100], &[0; 9]].concat(),
        ));
        // Fed a byte at a time, as reads may split anything.
        for byte in &wire {
            counter.observe(&connection, std::slice::from_ref(byte));
        }
        assert_eq!(gate.unread(), 1100);
        one.consumed(600);
        assert_eq!(gate.unread(), 500);
        drop(one);
        assert_eq!(gate.unread(), 0);
        // After its reader went away the stream counts nothing.
        counter.observe(&connection, &frame(DATA_FRAME, 0, 1, &[7; 100]));
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn closes_at_its_limit_and_opens_below_its_reopen_mark() {
        let gate = ReadGate::new(8 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stream = connection.register(1);
        let mut counter = FrameCounter::default();
        let cx = Context::from_waker(Waker::noop());
        assert!(gate.poll_open(&cx));
        counter.observe(&connection, &frame(DATA_FRAME, 0, 1, &[1; 8 * 1024]));
        assert!(!gate.poll_open(&cx));
        stream.consumed(512);
        assert!(!gate.poll_open(&cx), "hysteresis keeps it closed");
        stream.consumed(512);
        assert!(gate.poll_open(&cx));
    }

    /// Threads add and release around the limit at once; whenever they are
    /// done, the gate is open. A gate left closed with nothing counted would
    /// stop every connection for good.
    #[test]
    fn closing_and_draining_at_once_never_leaves_the_gate_closed() {
        for round in 0..200 {
            let gate = ReadGate::new(64 * 1024);
            let connection = ConnectionStreams::new(Arc::clone(&gate));
            let threads: Vec<_> = (0..4u32)
                .map(|thread| {
                    let connection = Arc::clone(&connection);
                    std::thread::spawn(move || {
                        let stream = connection.register(thread + 1);
                        for step in 0..2_000usize {
                            let size = 1 + (step * 7919 + round) % (24 * 1024);
                            connection.received(thread + 1, size);
                            stream.consumed(size);
                        }
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(gate.unread(), 0);
            assert!(
                !gate.is_closed(),
                "round {round}: closed with nothing counted"
            );
        }
    }

    /// The watch runs on the runtime of the connection that first closed
    /// the gate. Once that runtime is gone, the next closure on another
    /// starts a new one, and stalled streams are reset there.
    #[test]
    fn the_stall_watch_starts_again_on_a_later_runtime() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap()
        };
        {
            let first = paused();
            first.block_on(async {
                let stream = connection.register(1);
                connection.received(1, 64 * 1024);
                assert!(gate.is_closed());
                drop(stream);
                assert!(!gate.is_closed());
            });
        }
        let second = paused();
        let reset = Arc::new(AtomicBool::new(false));
        second.block_on(async {
            let stream = connection.register(3);
            let flag = Arc::clone(&reset);
            stream.on_reset(Box::new(move || flag.store(true, Ordering::SeqCst)));
            connection.received(3, 64 * 1024);
            assert!(gate.is_closed());
            tokio::time::sleep(STALL_AFTER * 3).await;
            assert!(reset.load(Ordering::SeqCst), "the stalled stream was reset");
            assert!(!gate.is_closed());
            assert_eq!(gate.unread(), 0);
            // DATA still arriving for it counts nothing.
            connection.received(3, 1024);
            assert_eq!(gate.unread(), 0);
            drop(stream);
        });
    }

    /// The runtime that hosts the watch stops while a connection of another
    /// runtime waits on the closed gate. That connection is woken, starts
    /// the watch on its own runtime, and the stalled stream is reset there.
    #[test]
    fn the_stall_watch_moves_to_a_runtime_that_still_waits() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap()
        };
        // The stalled stream outlives the first runtime.
        let stream = connection.register(1);
        let reset = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reset);
        stream.on_reset(Box::new(move || flag.store(true, Ordering::SeqCst)));
        let first = paused();
        first.block_on(async {
            connection.received(1, 64 * 1024);
            assert!(gate.is_closed());
            tokio::task::yield_now().await;
        });
        assert!(gate.watching.load(Ordering::SeqCst));

        let second = paused();
        let waiter = second.spawn({
            let gate = Arc::clone(&gate);
            std::future::poll_fn(move |cx| {
                if gate.poll_open(cx) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
        });
        // The waiter parks on the closed gate; the watch is the first's.
        second.block_on(tokio::task::yield_now());
        assert!(!waiter.is_finished());
        drop(first);
        assert!(!gate.watching.load(Ordering::SeqCst));
        second.block_on(async {
            tokio::time::timeout(STALL_AFTER * 4, waiter)
                .await
                .expect("the gate opened on the second runtime")
                .unwrap();
        });
        assert!(reset.load(Ordering::SeqCst), "the stalled stream was reset");
        assert_eq!(gate.unread(), 0);
        drop(stream);
    }

    #[test]
    fn a_stream_that_goes_away_or_is_reset_releases_what_it_held() {
        let gate = ReadGate::new(8 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stream = connection.register(1);
        connection.received(1, 8 * 1024);
        assert!(gate.is_closed());
        drop(stream);
        assert!(!gate.is_closed());
        assert_eq!(gate.unread(), 0);
    }
}
