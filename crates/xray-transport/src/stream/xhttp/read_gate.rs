//! A strict bound on the response DATA that HTTP/2 connections hold unread,
//! kept by pausing their socket reads, and the stream windows that keep
//! them from reaching it.
//!
//! A byte the server sends becomes process memory only when a connection
//! reads it off its socket; until then it waits in the kernel and TCP pushes
//! back. So connections that share a [`ReadGate`] stop reading while the DATA
//! they have read and their readers have not yet taken reaches the gate's
//! limit, and read again once readers bring it back under: under seven
//! eighths of it, or under half the room above what streams whose readers
//! stopped hold, whichever is higher.
//!
//! Paused reads stop everything on a connection: a small exchange and the
//! control frames wait behind a full socket with the rest, and the TCP
//! window shuts. So the gate is a backstop. On a connection made with
//! [`ConnectionStreams::with_stream_windows`] each stream's window follows
//! its reader instead, so that queues stay short and the gate stays open:
//!
//! - Every stream opens with the protocol's window, [`PROTOCOL_WINDOW`],
//!   which the connection's SETTINGS carry, and is granted a share of
//!   [`OPEN_BUDGET`] on top once its response headers arrive: what streams
//!   that have not earned their windows left of it, over the streams
//!   waiting for theirs, between [`OPEN_LEAST`] and [`OPEN_MOST`]. A lone
//!   download opens with the most, each of a dozen that open together with
//!   about a third of a MiB, each of a hundred with the least. The share
//!   goes back to the budget as the stream's reader takes its bytes, and
//!   what is left of it once the stream's window first grows, once its
//!   connection finds it, after a whole evaluation interval, holding less
//!   than [`OPEN_LEAST`] unread, or when it goes away. A new stream
//!   evaluates its connection before it takes its share, so that streams
//!   gone quiet since give theirs back first. A stream whose response is a status only, an upload's
//!   ([`ConnectionStreams::register_status_only`]), takes no share and does
//!   not count as waiting: its response may not come before the upload
//!   ends.
//! - A window grows by grants, which raise one stream's window and leave
//!   the connection's alone (h2's `FlowControl::grant_capacity`). A reader
//!   that ran dry and took a whole window since the window last grew keeps
//!   up, and its window doubles, up to the most a stream may have, while the
//!   gate stayed open meanwhile and the stream was not behind within
//!   [`BEHIND_FOR`].
//! - A stream whose queue stood above its cap over an evaluation interval
//!   ([`EVAL_EVERY`]) is behind: it withholds the excess over half its cap
//!   from what its reader returns, credit h2 is not given back, so that its
//!   window shrinks to what keeps its reader fed. Once its reader runs dry
//!   and takes a whole window again it gets withheld credit back, in steps
//!   of a cap or a quarter of its window.
//! - All windows share the room under the gate's limit, so that readers that
//!   kept up and then stop, as an app's downloads do when it pauses a video,
//!   do not fill it. What a stream would come to hold if its reader stopped
//!   ([`StreamState::load`]) is what it holds, and for a stream in use its
//!   window. The room ([`ReadGate::room`]) is what all of them leave under
//!   the limit. A window grows only as far as the room it leaves, and only
//!   when its reader took all of it within [`GROW_WITHIN`]; one that came to
//!   be more than a quarter larger than the room withholds credit until it
//!   is not. So a lone download's window reaches half the limit, each of `n`
//!   the limit over `n + 1`, and one more share stays free. Of what stopped
//!   readers leave, the others make do with the same shares.
//! - The caps are shares of one process-wide budget for standing queues,
//!   [`STANDING_BUDGET`]: each stream behind lately may keep the budget over
//!   their number, between [`STREAM_FLOOR`] and [`STREAM_HIGH`].
//! - The connection window is not shared out: the peer may always send the
//!   connection's fixed window on top of what its streams hold unread and
//!   withhold, so that nothing one stream holds uses up what the others may
//!   be sent. It bounds only what is on the way, as on a standard host.
//!
//! A burst of new streams may still reach the gate's limit before their
//! windows settle, and the gate closes a few times while they start. With
//! readers at a steady pace, past that start-up, it does not close.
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
//! room. When they crowd the others out, [`STALLED_STREAMS`] decides: reset
//! them, or hold them and keep everybody waiting until they read. They do
//! when they hold more than seven eighths of the limit as it closes or as
//! their connection is evaluated: then those that stalled first are reset,
//! until the rest cannot come to hold more than half of it. And they do when
//! the gate stays closed for [`STALL_AFTER`]: then all of them are.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Context, Waker};

use futures_util::task::AtomicWaker;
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

/// The least time between two evaluations of one connection's streams.
pub(crate) const EVAL_EVERY: Duration = Duration::from_millis(100);

/// A stream whose reader took nothing for this long, while others read,
/// counts as stopped for the gate's reopen mark. Shorter than
/// [`STALL_AFTER`], which still decides about resets.
pub(crate) const PARK_AFTER: Duration = Duration::from_millis(300);

/// What the streams of a constrained host that are behind may keep standing
/// together, shared out evenly: each may keep its share
/// ([`ReadGate::stream_cap`]) between [`STREAM_FLOOR`] and
/// [`STREAM_HIGH`].
pub(crate) const STANDING_BUDGET: usize = 2 * 1024 * 1024;

/// The most a stream may keep standing: what 16 streams behind each keep.
pub(crate) const STREAM_HIGH: usize = 128 * 1024;

/// The least a stream may keep standing, about one DATA frame; a stream
/// whose queue stood above it over an interval is behind.
pub(crate) const STREAM_FLOOR: usize = 16 * 1024;

/// A stream that was behind within this long does not double its window:
/// its reader, not its window, holds it back.
pub(crate) const BEHIND_FOR: Duration = Duration::from_secs(1);

/// The window HTTP/2 gives every stream before anything is granted
/// (RFC 9113 6.5.2): what a regulated connection's SETTINGS keep.
pub(crate) const PROTOCOL_WINDOW: usize = 65_535;

/// What the streams of a constrained host may hold of windows they did not
/// earn. A stream opens with a share of what is left of it
/// ([`ReadGate::opening_window`]): what is left over the streams waiting
/// for theirs, between [`OPEN_LEAST`] and [`OPEN_MOST`]. The stream gives
/// its share back as its reader takes its bytes; what is left of it goes
/// back once its window first grows, once its connection finds its queue
/// short after a whole interval, or when it goes away.
pub(crate) const OPEN_BUDGET: usize = 4 * 1024 * 1024;

/// The least window a stream opens with.
pub(crate) const OPEN_LEAST: usize = 64 * 1024;

/// The most window a stream opens with: what a lone download opens with.
pub(crate) const OPEN_MOST: usize = 1024 * 1024;

/// A window grows only when its reader took all of it within this: one that
/// takes longer is not what holds the stream back on any path with a shorter
/// round trip. It is also the step in which a stream's reading is
/// remembered ([`StreamState::load`]).
pub(crate) const GROW_WITHIN: Duration = Duration::from_secs(1);

/// The least window the room under the limit shrinks a stream to: about what
/// it opens with next to many others.
pub(crate) const ROOM_LEAST: usize = STREAM_HIGH;

/// Why stalled streams are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// The gate closed, or a connection found stalled streams: at most once
    /// per [`CHECK_EVERY`].
    Closed,
    /// Streams came to count as stalled while the gate stayed closed.
    Due,
    /// The gate has stayed closed for [`STALL_AFTER`].
    Frozen,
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

/// What ends a stream for its gate: called once, with no lock held, with
/// the credit the stream withheld from h2, to be released with it.
pub(crate) type ResetStream = Box<dyn FnOnce(usize) + Send>;

/// Unread response DATA of the connections that share it, and whether they
/// may read.
pub struct ReadGate {
    limit: usize,
    /// The gate opens again once counted DATA falls to this, so that it does
    /// not close and open for every frame.
    reopen: usize,
    counted: AtomicUsize,
    /// What streams whose readers stopped hold, as their connections last
    /// found it: the gate reopens with room left above it, not only below
    /// `reopen`.
    parked: AtomicUsize,
    /// Changes only under `waiting`'s lock. `counted` and `closed` are
    /// written and read in sequentially consistent order, and a closing
    /// thread checks `counted` again after it stores `closed`, so a reader
    /// that drains the gate as it closes is never missed.
    closed: AtomicBool,
    waiting: Mutex<Vec<Waker>>,
    /// Counts the times the gate closed.
    closures: AtomicU64,
    /// Streams behind (whose queue stood), as their connections last found
    /// them: they share [`STANDING_BUDGET`].
    behind: AtomicUsize,
    /// What streams opened with and have not earned yet.
    opening: AtomicUsize,
    /// Streams whose request is out and whose opening window is not yet
    /// granted.
    awaiting: AtomicUsize,
    /// What the streams would come to hold if their readers stopped
    /// ([`StreamState::load`]), as last summed, and what windows grew by
    /// since.
    load: AtomicUsize,
    /// The clock `load_due` counts from.
    epoch: Instant,
    /// Nanoseconds after `epoch` when `load` is summed again.
    load_due: AtomicU64,
    /// The most streams behind lately, and when that was.
    behind_peak: Mutex<(usize, Instant)>,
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
            parked: AtomicUsize::new(0),
            behind: AtomicUsize::new(0),
            opening: AtomicUsize::new(0),
            awaiting: AtomicUsize::new(0),
            load: AtomicUsize::new(0),
            epoch: Instant::now(),
            load_due: AtomicU64::new(0),
            behind_peak: Mutex::new((0, Instant::now())),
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

    /// The times this gate closed.
    pub fn closures(&self) -> u64 {
        self.closures.load(Ordering::SeqCst)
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
        if self.counted.load(Ordering::SeqCst) <= self.reopen_mark() {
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
        if self.counted.load(Ordering::SeqCst) <= self.reopen_mark() {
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

    /// Where a closed gate opens again: at seven eighths of the limit, or
    /// once half the room above what stopped readers hold is free, so that
    /// streams nobody reads do not keep the others waiting with room left
    /// under the limit. Always below the limit, which does not move.
    fn reopen_mark(&self) -> usize {
        let parked = self.parked.load(Ordering::SeqCst).min(self.limit);
        let room = parked + (self.limit - parked) / 2;
        self.reopen.max(room).min(self.limit - self.limit / 64)
    }

    /// What each stream behind may keep standing: an even share of
    /// [`STANDING_BUDGET`], between [`STREAM_FLOOR`] and [`STREAM_HIGH`].
    pub(crate) fn stream_cap(&self) -> usize {
        (STANDING_BUDGET / self.behind_lately().max(1)).clamp(STREAM_FLOOR, STREAM_HIGH)
    }

    /// The most streams behind within [`BEHIND_FOR`]: the cap follows a
    /// rise at once and a fall only after that, so that streams that just
    /// caught up do not all regrow at the same moment.
    fn behind_lately(&self) -> usize {
        let now = self.behind.load(Ordering::Relaxed);
        let mut peak = lock(&self.behind_peak);
        let at = Instant::now();
        if now >= peak.0 || at.saturating_duration_since(peak.1) >= BEHIND_FOR {
            *peak = (now, at);
        }
        peak.0
    }

    /// The room under the limit: what is left of it next to all the streams
    /// would come to hold if their readers stopped now. Call with no lock
    /// held.
    pub(crate) fn room(&self, now: Instant) -> usize {
        let at = nanos(now.saturating_duration_since(self.epoch));
        let due = self.load_due.load(Ordering::Relaxed);
        if at >= due
            && self
                .load_due
                .compare_exchange(
                    due,
                    at + nanos(EVAL_EVERY),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            let mut load = 0;
            for connection in self.connections() {
                for stream in lock(&connection.streams).values() {
                    load += lock(stream).load(now);
                }
            }
            self.load.store(load, Ordering::Relaxed);
        }
        self.limit.saturating_sub(self.load.load(Ordering::Relaxed))
    }

    /// The window a stream opens with: what streams that have not earned
    /// their windows left of [`OPEN_BUDGET`], shared among the streams
    /// awaiting theirs, and at most half of `room` ([`Self::room`]), between
    /// [`OPEN_LEAST`] and [`OPEN_MOST`]. Taken from the budget until the
    /// stream gives it back ([`Self::earned`]).
    pub(crate) fn opening_window(&self, room: usize) -> usize {
        let left = OPEN_BUDGET.saturating_sub(self.opening.load(Ordering::Relaxed));
        // Shared among the streams waiting for theirs, this one included.
        let awaiting = self.awaiting.load(Ordering::Relaxed).max(1);
        let window = (left / awaiting).min(room / 2).clamp(OPEN_LEAST, OPEN_MOST);
        self.opening.fetch_add(window, Ordering::Relaxed);
        self.load.fetch_add(window, Ordering::Relaxed);
        window
    }

    /// A stream gives back `window` of what it opened with: its reader took
    /// that much, its window grew, or it went away.
    pub(crate) fn earned(&self, window: usize) {
        self.opening.fetch_sub(window, Ordering::Relaxed);
    }

    /// The streams behind on one connection changed from `before` to `now`.
    pub(crate) fn behind_changed(&self, before: usize, now: usize) {
        if now > before {
            self.behind.fetch_add(now - before, Ordering::Relaxed);
        } else {
            self.behind.fetch_sub(before - now, Ordering::Relaxed);
        }
    }

    /// What streams whose readers stopped hold on one connection changed
    /// from `before` to `now`.
    pub(crate) fn parked_changed(&self, before: usize, now: usize) {
        if now == before {
            return;
        }
        if now > before {
            self.parked.fetch_add(now - before, Ordering::SeqCst);
            self.release(0);
        } else {
            self.parked.fetch_sub(before - now, Ordering::SeqCst);
        }
    }

    fn release(&self, bytes: usize) {
        let now = self
            .counted
            .fetch_sub(bytes, Ordering::SeqCst)
            .saturating_sub(bytes);
        if !self.closed.load(Ordering::SeqCst) || now > self.reopen_mark() {
            return;
        }
        let waiting = {
            let mut waiting = lock(&self.waiting);
            if !self.closed.load(Ordering::SeqCst)
                || self.counted.load(Ordering::SeqCst) > self.reopen_mark()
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
            let closed_at = Instant::now();
            self.check(closed_at, Check::Closed);
            // Streams that come to count as stalled while the gate stays
            // closed are looked at when they do, not only once it has
            // stayed closed for the stall time. And as nothing arrives and
            // readers that ran dry take nothing, no connection would find
            // that readers stopped: this does, so that the gate opens again
            // with the room above what those hold.
            loop {
                let frozen_at = closed_at + STALL_AFTER;
                let now = Instant::now();
                let next = self
                    .next_stall(now)
                    .map_or(frozen_at, |stall| stall.min(frozen_at))
                    .min(now + PARK_AFTER);
                tokio::time::sleep_until(next).await;
                self.look_for_stopped_readers(Instant::now());
                if !self.is_closed() || self.closures.load(Ordering::SeqCst) != closure {
                    break;
                }
                let now = Instant::now();
                if now >= frozen_at {
                    self.check(now, Check::Frozen);
                    break;
                }
                self.check(now, Check::Due);
            }
        }
    }

    /// Evaluates every connection, for the gate's reopen mark: a reader that
    /// waits on one connection waits for the readers that stopped on all.
    fn look_for_stopped_readers(&self, now: Instant) {
        let connections = self.connections();
        let others_read = connections.iter().any(|connection| {
            lock(&connection.streams)
                .values()
                .any(|stream| lock(stream).unread == 0)
        });
        for connection in connections {
            connection.evaluate_with(now, others_read);
        }
    }

    /// The earliest time after `now` at which a stream that holds unread
    /// DATA and is not stalled yet comes to count as stalled.
    fn next_stall(&self, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        for connection in self.connections() {
            for stream in lock(&connection.streams).values() {
                let state = lock(stream);
                let at = state.last_progress + STALL_AFTER;
                if state.unread > 0 && at > now {
                    next = Some(next.map_or(at, |next| next.min(at)));
                }
            }
        }
        next
    }

    /// Resets (or holds) stalled streams if they crowd the others out. Once
    /// the gate has been closed for [`STALL_AFTER`] ([`Check::Frozen`]) all
    /// of them go. When they hold more than [`Self::reopen`], which leaves
    /// the others less than an eighth of the limit, those that stalled first
    /// go, until the rest cannot come to hold more than half the limit.
    /// Checks made because the gate closed ([`Check::Closed`]) come at most
    /// once per [`CHECK_EVERY`].
    pub(crate) fn check(&self, now: Instant, why: Check) -> usize {
        let frozen = why == Check::Frozen;
        if why == Check::Closed {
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
                    stalled.push(Stalled {
                        connection: Arc::clone(&connection),
                        id,
                        stream: Arc::clone(stream),
                        since: state.last_progress,
                        unread: state.unread,
                        most: state.effective().max(state.unread),
                    });
                }
            }
        }
        let held: usize = stalled.iter().map(|stalled| stalled.unread).sum();
        if held == 0 || (!frozen && held <= self.reopen) {
            return 0;
        }
        if self.policy == StalledStreams::Hold {
            return 0;
        }
        // What is left counts with its whole window: a stalled stream still
        // fills it, and would otherwise crowd the others out again at the
        // next check.
        let mut left: usize = stalled.iter().map(|stalled| stalled.most).sum();
        stalled.sort_by_key(|stalled| stalled.since);
        let mut reset = 0;
        for Stalled {
            connection,
            id,
            stream,
            most,
            ..
        } in stalled
        {
            if !frozen && left <= self.limit / 2 {
                break;
            }
            left -= most;
            let (left, withheld, handle) = {
                let mut state = lock(&stream);
                state.was_reset = true;
                let withheld = state.take_withheld();
                (
                    std::mem::take(&mut state.unread),
                    withheld,
                    state.reset.take(),
                )
            };
            lock(&connection.streams).remove(&id);
            connection.release(left);
            connection.unwithhold(withheld);
            if let Some(handle) = handle {
                handle(withheld);
            }
            self.resets.fetch_add(1, Ordering::Relaxed);
            reset += left;
        }
        reset
    }
}

/// A stream [`ReadGate::check`] found stalled.
struct Stalled {
    connection: Arc<ConnectionStreams>,
    id: u32,
    stream: Arc<Mutex<StreamState>>,
    /// When its reader last took something.
    since: Instant,
    unread: usize,
    /// The most it may come to hold: its window, or what it holds.
    most: usize,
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
    /// The least `unread` since the connection's last evaluation.
    least: usize,
    /// What the reader took since the connection's last evaluation.
    taken: usize,
    /// Credit the reader returned that was not released to h2: the stream's
    /// window, less this, is what its peer may send it.
    withheld: usize,
    /// What is still to be withheld from the reader's next returns.
    owed: usize,
    /// The queue the stream may keep standing, as of the last evaluation.
    cap: usize,
    /// The stream's window: the protocol's, and what was granted on top.
    window: usize,
    /// The reader found nothing to read since the window last grew.
    ran_dry: bool,
    /// What the reader took since the window last grew, or since it last
    /// took longer than [`GROW_WITHIN`] over a window.
    taken_since_growth: usize,
    /// When `taken_since_growth` began.
    growth_from: Instant,
    /// What the reader took in this step of [`GROW_WITHIN`] and in the one
    /// before, and when this one began.
    recent: (usize, usize),
    recent_from: Instant,
    /// What is still to be withheld from the reader's next returns because
    /// the window outgrew the room under the gate's limit.
    excess: usize,
    /// Credit was withheld since the window last grew: it grows back in
    /// cap-sized steps, not by doubling.
    trimmed: bool,
    /// What the stream holds of the opening budget: what it was granted,
    /// less what its reader took, until its window first grows.
    opening: usize,
    /// The stream counts among the gate's streams awaiting their opening
    /// window.
    awaiting: bool,
    /// The gate's closures when the window last grew: a window grows only
    /// while the gate has stayed open since.
    closures: u64,
    /// When the stream was last behind (its queue stood): within
    /// [`BEHIND_FOR`] of that its window does not double.
    behind_at: Option<Instant>,
    /// The stream has been through a whole evaluation interval, so that
    /// `least` says something.
    measured: bool,
}

impl StreamState {
    /// What the peer may send the stream beyond what its reader took.
    fn effective(&self) -> usize {
        self.window - self.withheld
    }

    /// The reader took `bytes`.
    fn took(&mut self, bytes: usize, now: Instant) {
        let (this, before) = self.recently(now);
        if now.saturating_duration_since(self.recent_from) >= GROW_WITHIN {
            self.recent_from = now;
        }
        self.recent = (this + bytes, before);
        if now.saturating_duration_since(self.growth_from) > GROW_WITHIN {
            self.restart_growth(now);
        }
        self.taken_since_growth += bytes;
    }

    /// Counts what the reader takes towards the next growth from now on.
    fn restart_growth(&mut self, now: Instant) {
        self.taken_since_growth = 0;
        self.growth_from = now;
    }

    /// What the reader took in the current step of [`GROW_WITHIN`] and in
    /// the one before it.
    fn recently(&self, now: Instant) -> (usize, usize) {
        let past = now.saturating_duration_since(self.recent_from);
        if past < GROW_WITHIN {
            self.recent
        } else if past < GROW_WITHIN * 2 {
            (0, self.recent.0)
        } else {
            (0, 0)
        }
    }

    /// What the stream would come to hold if its reader stopped: what it
    /// holds, and for a stream in use its window, as far as its peer has
    /// lately shown that it fills it. A window nobody uses counts nothing,
    /// so that connections kept open do not hold the others' down.
    fn load(&self, now: Instant) -> usize {
        let (this, before) = self.recently(now);
        self.effective()
            .min(this + before + self.opening)
            .max(self.unread)
    }

    /// Takes all withheld credit, and anything still owed.
    fn take_withheld(&mut self) -> usize {
        self.owed = 0;
        self.excess = 0;
        std::mem::take(&mut self.withheld)
    }
}

/// The streams of one connection whose DATA counts against its gate.
pub(crate) struct ConnectionStreams {
    gate: Arc<ReadGate>,
    streams: Mutex<HashMap<u32, Arc<Mutex<StreamState>>>>,
    /// The stream level and the connection window that goes with it, on a
    /// connection whose streams regulate their own windows.
    windows: Option<StreamWindows>,
}

impl std::fmt::Debug for ConnectionStreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionStreams").finish_non_exhaustive()
    }
}

impl Drop for ConnectionStreams {
    fn drop(&mut self) {
        if let Some(windows) = &mut self.windows {
            self.gate.parked_changed(*windows.stopped.get_mut(), 0);
            self.gate.behind_changed(*windows.behind.get_mut(), 0);
        }
    }
}

/// What a connection keeps for its streams' windows: kept on the paths DATA
/// arrives and leaves by with an atomic or two each; a lock is taken only
/// when an evaluation is due.
struct StreamWindows {
    /// The clock `due` counts from.
    epoch: Instant,
    /// The connection's unread DATA, counted as the gate counts it.
    unread: AtomicUsize,
    /// Credit the connection's streams withheld from h2: in h2's in-flight
    /// count, yet not memory.
    withheld: AtomicUsize,
    /// Nanoseconds after `epoch` when the next evaluation is due.
    due: AtomicU64,
    /// Held while the connection is evaluated.
    evaluating: Mutex<()>,
    /// The connection window the peer may fill whatever the streams hold.
    window: usize,
    /// The connection window target last handed to the driver.
    target: AtomicUsize,
    /// A target the driver has not applied yet, or zero.
    pending: AtomicU32,
    /// What streams whose readers stopped held at the last evaluation, as
    /// reported to the gate.
    stopped: AtomicUsize,
    /// The streams behind (whose queue stood) at the last evaluation, as
    /// reported to the gate.
    behind: AtomicUsize,
    /// The most window a stream may grow to.
    stream_max: usize,
    /// The gate's closures at the last evaluation.
    closures: AtomicU64,
    driver: AtomicWaker,
}

impl StreamWindows {
    /// What the peer may send in all: the connection window on top of what
    /// the streams hold unread and withhold, so that neither uses up what the
    /// others may be sent.
    fn wanted(&self) -> usize {
        self.window + self.unread.load(Ordering::Relaxed) + self.withheld.load(Ordering::Relaxed)
    }

    /// Hands the driver a new target if it moved, or (`drift`) if it moved
    /// up by an eighth of the window.
    fn offer(&self, drift: bool) {
        let wanted = self.wanted();
        let applied = self.target.load(Ordering::Relaxed);
        let due = if drift {
            wanted >= applied + self.window / 8
        } else {
            wanted != applied
        };
        if due {
            self.target.store(wanted, Ordering::Relaxed);
            self.pending.store(window(wanted), Ordering::Release);
            self.driver.wake();
        }
    }
}

impl ConnectionStreams {
    pub(crate) fn new(gate: Arc<ReadGate>) -> Arc<Self> {
        Self::build(gate, None)
    }

    /// [`Self::new`] for a connection whose streams regulate their own
    /// windows, opened with `window` as its connection window and the
    /// protocol's 65,535 bytes as every stream's, which each grows by grants
    /// up to `stream_max`.
    pub(crate) fn with_stream_windows(
        gate: Arc<ReadGate>,
        window: usize,
        stream_max: u32,
    ) -> Arc<Self> {
        let now = Instant::now();
        Self::build(
            gate,
            Some(StreamWindows {
                epoch: now,
                unread: AtomicUsize::new(0),
                withheld: AtomicUsize::new(0),
                due: AtomicU64::new(nanos(EVAL_EVERY)),
                evaluating: Mutex::new(()),
                window,
                target: AtomicUsize::new(window),
                pending: AtomicU32::new(0),
                stopped: AtomicUsize::new(0),
                behind: AtomicUsize::new(0),
                stream_max: stream_max as usize,
                closures: AtomicU64::new(0),
                driver: AtomicWaker::new(),
            }),
        )
    }

    fn build(gate: Arc<ReadGate>, windows: Option<StreamWindows>) -> Arc<Self> {
        let connection = Arc::new(Self {
            gate: Arc::clone(&gate),
            streams: Mutex::new(HashMap::new()),
            windows,
        });
        let mut connections = lock(&gate.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        connections.push(Arc::downgrade(&connection));
        connection
    }

    pub(crate) fn gate(&self) -> &Arc<ReadGate> {
        &self.gate
    }

    /// Whether the connection's streams regulate their own windows.
    pub(crate) fn regulates(&self) -> bool {
        self.windows.is_some()
    }

    /// The most window a stream may grow to; 0 without regulation.
    fn stream_max(&self) -> usize {
        self.windows
            .as_ref()
            .map_or(0, |windows| windows.stream_max)
    }

    /// Called by the connection's driver on every poll: remembers its waker
    /// and hands over a connection window target to apply.
    pub(crate) fn take_target(&self, waker: &Waker) -> Option<u32> {
        let windows = self.windows.as_ref()?;
        windows.driver.register(waker);
        match windows.pending.swap(0, Ordering::AcqRel) {
            0 => None,
            target => Some(target),
        }
    }

    /// Counts what its streams newly withheld from h2 and got back.
    fn withhold(&self, held: usize, granted: usize) {
        if let Some(windows) = &self.windows {
            if held > granted {
                windows
                    .withheld
                    .fetch_add(held - granted, Ordering::Relaxed);
                windows.offer(true);
            } else if granted > held {
                windows
                    .withheld
                    .fetch_sub(granted - held, Ordering::Relaxed);
            }
        }
    }

    /// Withheld credit that left the connection's sum.
    fn unwithhold(&self, bytes: usize) {
        self.withhold(0, bytes);
    }

    fn add(&self, bytes: usize) {
        self.gate.add(bytes);
        if let Some(windows) = &self.windows {
            windows.unread.fetch_add(bytes, Ordering::Relaxed);
            windows.offer(true);
        }
    }

    fn release(&self, bytes: usize) {
        self.gate.release(bytes);
        if let Some(windows) = &self.windows {
            windows.unread.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    /// Evaluates the streams if an evaluation is due. Call with no lock
    /// held.
    pub(crate) fn evaluate(&self) {
        if self.windows.is_some() {
            self.evaluate_at(Instant::now());
        }
    }

    /// [`Self::evaluate`] at `now`.
    fn evaluate_at(&self, now: Instant) {
        self.evaluate_with(now, false);
    }

    /// [`Self::evaluate_at`], told whether a reader waits on another
    /// connection.
    fn evaluate_with(&self, now: Instant, others_wait: bool) {
        let Some(windows) = &self.windows else {
            return;
        };
        let at = nanos(now.saturating_duration_since(windows.epoch));
        if at < windows.due.load(Ordering::Relaxed) {
            return;
        }
        let Ok(_evaluating) = windows.evaluating.try_lock() else {
            return;
        };
        if at < windows.due.load(Ordering::Relaxed) {
            return;
        }
        windows.due.store(at + nanos(EVAL_EVERY), Ordering::Relaxed);
        let streams: Vec<_> = lock(&self.streams).values().cloned().collect();
        // Streams whose readers stopped, for the gate's reopen mark: only
        // while others read (one took something, or one holds nothing, its
        // reader waiting).
        let others_read = others_wait
            || streams.iter().any(|stream| {
                let stream = lock(stream);
                stream.taken > 0 || stream.unread == 0
            });
        let room = self.gate.room(now);
        let cap = self.gate.stream_cap();
        // While the gate holds the connection's reads, queues drain without
        // anything arriving: a stream that holds unread DATA is behind then
        // even if its queue did not stand the whole interval.
        let closures = self.gate.closures();
        let gated =
            self.gate.is_closed() || windows.closures.swap(closures, Ordering::Relaxed) != closures;
        let (mut stalled, mut stopped, mut behind) = (0, 0, 0);
        let mut gave_back = false;
        for stream in &streams {
            let mut stream = lock(stream);
            let idle = now.saturating_duration_since(stream.last_progress);
            if stream.unread > 0 && idle >= STALL_AFTER {
                stalled += stream.unread;
            }
            if stream.unread > 0 && (idle >= STALL_AFTER || (others_read && idle >= PARK_AFTER)) {
                stopped += stream.unread;
            }
            // A stream whose reader keeps its queue short (a light one, or
            // one that took what arrived, or one gone quiet) gives back what
            // is left of its opening share after its first interval: the
            // budget is for streams whose windows fill without being read.
            if stream.opening > 0 && stream.measured && stream.unread < OPEN_LEAST {
                self.gate.earned(std::mem::take(&mut stream.opening));
                gave_back = true;
            }
            stream.excess = excess(stream.effective(), room);
            if regulate(&mut stream, cap, gated) {
                stream.behind_at = Some(now);
                behind += 1;
            }
        }

        if gave_back {
            // The room under the limit grew by it: sum it again when next
            // asked.
            self.gate.load_due.store(0, Ordering::Relaxed);
        }
        let before = windows.stopped.swap(stopped, Ordering::Relaxed);
        self.gate.parked_changed(before, stopped);
        let before = windows.behind.swap(behind, Ordering::Relaxed);
        self.gate.behind_changed(before, behind);
        windows.offer(false);
        drop(_evaluating);
        if stalled > 0 {
            // Stalled streams that crowd the others out go, by the gate's
            // own rule; it limits how often it looks.
            self.gate.check(now, Check::Closed);
        }
    }

    /// Counts the DATA of stream `id` from now until the returned reader
    /// goes away. Register a stream before its response can arrive.
    pub(crate) fn register(self: &Arc<Self>, id: u32) -> StreamUnread {
        self.register_as(id, true)
    }

    /// [`Self::register`] for a stream whose response is a status only, an
    /// upload's: its DATA still counts, but it never waits for an opening
    /// window and takes none.
    pub(crate) fn register_status_only(self: &Arc<Self>, id: u32) -> StreamUnread {
        self.register_as(id, false)
    }

    fn register_as(self: &Arc<Self>, id: u32, opens: bool) -> StreamUnread {
        let awaiting = opens && self.windows.is_some();
        let now = Instant::now();
        let state = Arc::new(Mutex::new(StreamState {
            unread: 0,
            last_progress: now,
            reset: None,
            was_reset: false,
            least: 0,
            taken: 0,
            withheld: 0,
            owed: 0,
            cap: STREAM_HIGH,
            window: PROTOCOL_WINDOW,
            ran_dry: false,
            taken_since_growth: 0,
            growth_from: now,
            recent: (0, 0),
            recent_from: now,
            excess: 0,
            trimmed: false,
            opening: 0,
            awaiting,
            closures: self.gate.closures(),
            behind_at: None,
            measured: false,
        }));
        if awaiting {
            self.gate.awaiting.fetch_add(1, Ordering::Relaxed);
        }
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
        self.add(bytes);
        if self.gate.is_closed() {
            self.gate.ensure_watch();
        }
        self.evaluate();
    }
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// A window h2 takes: at most 2^31 - 1 (RFC 9113 6.9.1).
fn window(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(u32::MAX).min((1 << 31) - 1)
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

    /// The window the stream opens with: returns what to grant it on top of
    /// the protocol's.
    pub(crate) fn opening_grant(&self) -> usize {
        let max = self.connection.stream_max();
        if max == 0 {
            return 0;
        }
        // Streams that have gone quiet since the connection was last
        // evaluated give back their shares before this one takes its own:
        // after a pause, nothing else would evaluate the connection until
        // this stream's data arrives.
        let now = Instant::now();
        self.connection.evaluate_at(now);
        let room = self.connection.gate.room(now);
        let mut state = lock(&self.state);
        if !std::mem::take(&mut state.awaiting) {
            return 0;
        }
        let opening = self.connection.gate.opening_window(room);
        self.connection
            .gate
            .awaiting
            .fetch_sub(1, Ordering::Relaxed);
        let window = opening.min(max);
        let grant = window.saturating_sub(state.window);
        state.window += grant;
        state.opening = opening;
        grant
    }

    /// The reader found nothing to read.
    pub(crate) fn ran_dry(&self) {
        lock(&self.state).ran_dry = true;
    }

    /// The reader took `bytes`: returns the credit to release to h2 now,
    /// which is `bytes` less what the stream withholds, or more when it gets
    /// withheld credit back, and what to grant the stream on top.
    pub(crate) fn consumed(&self, bytes: usize) -> (usize, usize) {
        let now = Instant::now();
        let max = self.connection.stream_max();
        let room = if max > 0 {
            self.connection.gate.room(now)
        } else {
            0
        };
        let (taken, release, grant) = {
            let mut state = lock(&self.state);
            let taken = state.unread.min(bytes);
            state.unread -= taken;
            state.last_progress = now;
            state.least = state.least.min(state.unread);
            state.taken += bytes;
            state.took(bytes, now);
            // The opening share goes back as the stream's own bytes are
            // taken: what was read of it is no longer credit nobody earned.
            let earned = state.opening.min(bytes);
            if earned > 0 {
                state.opening -= earned;
                self.connection.gate.earned(earned);
            }
            // Withheld only while the reader still has half its cap queued,
            // and never below its cap of window: a reader that empties its
            // queue in a burst is not held back, and the peer can always
            // send the stream something, so its reader always reads again.
            let held = state
                .owed
                .min(bytes)
                .min(state.unread.saturating_sub(state.cap / 2))
                .min(
                    state
                        .window
                        .saturating_sub(state.withheld)
                        .saturating_sub(state.cap),
                );
            state.owed -= held;
            state.withheld += held;
            // A window that outgrew the room gives back half of what its
            // reader takes, whatever its queue: it shrinks over the time its
            // reader takes a window or two, and the peer sends on meanwhile.
            let over = state
                .excess
                .min((bytes - held) / 2)
                .min(state.effective().saturating_sub(ROOM_LEAST));
            state.excess -= over;
            state.withheld += over;
            let held = held + over;
            if held > 0 {
                state.trimmed = true;
            }
            // A reader that ran dry and took a whole window since the window
            // last grew keeps up: its window grows, by doubling, or in
            // cap-sized steps for a stream that was trimmed, and never past
            // the room it leaves under the gate's limit.
            let (mut back, mut grant) = (0, 0);
            let effective = state.effective();
            let growth = room.saturating_sub(effective) / 2;
            // Memory, not the window, is what holds a stream back while the
            // gate closes: nothing grows then, and what was taken meanwhile
            // does not count.
            let closures = self.connection.gate.closures();
            if closures != state.closures || self.connection.gate.is_closed() {
                state.closures = closures;
                state.ran_dry = false;
                state.restart_growth(now);
            }
            if state.ran_dry
                && state.taken_since_growth >= effective
                && now.saturating_duration_since(state.growth_from) <= GROW_WITHIN
            {
                let lately_behind = state
                    .behind_at
                    .is_some_and(|at| now.saturating_duration_since(at) < BEHIND_FOR);
                if state.trimmed || state.withheld > 0 {
                    // In steps of a cap, or a quarter of its window once that
                    // is more: a whole doubling at once would make the queue
                    // jump by half the window.
                    back = state.withheld.min(state.cap.max(effective / 4)).min(growth);
                    state.withheld -= back;
                    if state.withheld == 0 {
                        state.trimmed = false;
                    }
                } else if max > state.window && !lately_behind {
                    // A stream whose queue stood lately is held back by its
                    // reader, not its window: it does not double.
                    grant = effective.min(max - state.window).min(growth);
                    state.window += grant;
                }
                if back + grant > 0 {
                    self.connection
                        .gate
                        .load
                        .fetch_add(back + grant, Ordering::Relaxed);
                }
                state.ran_dry = false;
                state.restart_growth(now);
                let opening = std::mem::take(&mut state.opening);
                if opening > 0 {
                    self.connection.gate.earned(opening);
                }
            }
            self.connection.withhold(held, back);
            (taken, bytes - held + back, grant)
        };
        self.connection.release(taken);
        self.connection.evaluate_at(now);
        (release, grant)
    }

    /// Takes the credit the stream withheld from h2, for the caller to
    /// release as the stream ends.
    pub(crate) fn take_withheld(&self) -> usize {
        let withheld = lock(&self.state).take_withheld();
        self.connection.unwithhold(withheld);
        withheld
    }
}

impl Drop for StreamUnread {
    fn drop(&mut self) {
        lock(&self.connection.streams).remove(&self.id);
        let (left, withheld, opening) = {
            let mut state = lock(&self.state);
            if std::mem::take(&mut state.awaiting) {
                self.connection
                    .gate
                    .awaiting
                    .fetch_sub(1, Ordering::Relaxed);
            }
            (
                std::mem::take(&mut state.unread),
                state.take_withheld(),
                std::mem::take(&mut state.opening),
            )
        };
        if opening > 0 {
            self.connection.gate.earned(opening);
        }
        self.connection.release(left);
        // Credit not taken back by its body leaves the connection's sum: h2
        // releases a closed stream's unreleased credit itself.
        self.connection.unwithhold(withheld);
    }
}

/// What a window of `effective` bytes has to shrink by next to `room` under
/// the gate's limit: nothing while it is within a quarter more than the
/// room, else halfway to the room, or to [`ROOM_LEAST`] if that is more. So
/// streams that keep up come to hold about the same, and leave as much free.
fn excess(effective: usize, room: usize) -> usize {
    let room = room.max(ROOM_LEAST);
    if effective <= room + room / 4 {
        return 0;
    }
    (effective - room) / 2
}

/// The stream level, at the connection's evaluation: a stream whose queue
/// stood above `cap` for the whole interval (or, while the gate held the
/// connection's reads, that holds more than `cap`) withholds the excess over
/// half the cap from what its reader returns next, so that its window
/// shrinks to what keeps its reader fed. Returns whether the stream is
/// behind: its queue stood, or it holds unread DATA under the gate.
fn regulate(stream: &mut StreamState, cap: usize, gated: bool) -> bool {
    stream.cap = cap;
    if !std::mem::replace(&mut stream.measured, true) {
        stream.least = stream.unread;
        stream.taken = 0;
        return false;
    }
    let queue = if gated {
        stream.least.max(stream.unread)
    } else {
        stream.least
    };
    let behind = queue > STREAM_FLOOR;
    if stream.owed == 0 && queue > cap {
        stream.owed = queue - cap / 2;
    }
    stream.least = stream.unread;
    stream.taken = 0;
    behind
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

    fn regulated() -> (Arc<ReadGate>, Arc<ConnectionStreams>) {
        let gate = ReadGate::new(8 << 20);
        let connection =
            ConnectionStreams::with_stream_windows(Arc::clone(&gate), 16 << 20, 4 << 20);
        (gate, connection)
    }

    /// A lone stream opens with the most.
    #[test]
    fn a_lone_stream_opens_with_the_most() {
        let (_gate, connection) = regulated();
        let lone = connection.register(1);
        assert_eq!(lone.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(
            lone.opening_grant(),
            0,
            "a stream is granted its opening once"
        );
    }

    /// Twelve requests out together share the budget evenly, a twelfth of
    /// it each. 110 get the least each, and none gets the most.
    #[test]
    fn streams_awaiting_their_windows_share_the_budget() {
        let (_gate, connection) = regulated();
        let twelve: Vec<_> = (0..12).map(|i| connection.register(1 + 2 * i)).collect();
        let windows: Vec<usize> = twelve
            .iter()
            .map(|stream| stream.opening_grant() + PROTOCOL_WINDOW)
            .collect();
        assert!(
            windows.iter().all(|w| (349_525..=349_530).contains(w)),
            "{windows:?}"
        );
        drop(twelve);
        let (_gate, connection) = regulated();
        let many: Vec<_> = (0..110).map(|i| connection.register(1 + 2 * i)).collect();
        for stream in &many {
            assert_eq!(stream.opening_grant(), OPEN_LEAST - PROTOCOL_WINDOW);
        }
    }

    /// A stream whose response is a status only neither counts as waiting
    /// nor draws from the budget: downloads next to it get their shares.
    #[test]
    fn status_only_streams_neither_wait_nor_draw() {
        let (gate, connection) = regulated();
        let upload = connection.register_status_only(1);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        let lone = connection.register(3);
        assert_eq!(upload.opening_grant(), 0);
        assert_eq!(lone.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(gate.opening.load(Ordering::Relaxed), OPEN_MOST);
        drop(upload);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
    }

    /// Streams that opened, read a little and went quiet for longer than an
    /// interval give their shares back when the next batch opens, though
    /// nothing else evaluated their connection meanwhile: twelve opening
    /// after the pause get their full even shares.
    #[tokio::test(start_paused = true)]
    async fn shares_of_streams_gone_quiet_go_back_before_the_next_batch() {
        let (gate, connection) = regulated();
        let quiet: Vec<_> = (0..4).map(|i| connection.register(1 + 2 * i)).collect();
        for stream in &quiet {
            stream.opening_grant();
            stream.consumed(1024);
        }
        // They read for a while: an interval passes and they take a little
        // more, then they go quiet.
        tokio::time::advance(EVAL_EVERY * 2).await;
        for stream in &quiet {
            stream.consumed(1024);
        }
        assert!(gate.opening.load(Ordering::Relaxed) > 3 * OPEN_MOST);
        tokio::time::advance(EVAL_EVERY * 20).await;
        let batch: Vec<_> = (0..12).map(|i| connection.register(101 + 2 * i)).collect();
        for stream in &batch {
            let window = stream.opening_grant() + PROTOCOL_WINDOW;
            assert!((349_525..=349_530).contains(&window), "{window}");
        }
        drop(quiet);
    }

    /// A stream that goes away before its grant no longer counts as waiting.
    #[test]
    fn a_stream_dropped_while_waiting_leaves_the_count() {
        let (gate, connection) = regulated();
        let gone = connection.register(1);
        let kept = connection.register(3);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 2);
        drop(gone);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 1);
        assert_eq!(kept.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        drop(kept);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
    }

    /// A stream gives its opening share back as its reader takes its bytes,
    /// and nothing more once the share is back.
    #[test]
    fn the_opening_share_goes_back_as_it_is_read() {
        let (gate, connection) = regulated();
        let first = connection.register(1);
        assert_eq!(first.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        first.consumed(300 * 1024);
        assert_eq!(gate.opening.load(Ordering::Relaxed), OPEN_MOST - 300 * 1024);
        first.consumed(OPEN_MOST);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
        first.consumed(OPEN_MOST);
        drop(first);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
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
            stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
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
        stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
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

    /// Streams whose readers stopped keep the gate shut no longer than they
    /// must: it opens once half the room above what they hold is free, not
    /// only at seven eighths of the limit. It still closes at the limit.
    #[test]
    fn stopped_readers_leave_the_room_above_them_to_the_others() {
        let gate = ReadGate::new(1024 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stopped = connection.register(1);
        let live = connection.register(3);
        connection.received(1, 900 * 1024);
        connection.received(3, 124 * 1024);
        assert!(gate.is_closed());
        gate.parked_changed(0, 900 * 1024);
        assert!(gate.is_closed(), "less than half the room is free");
        live.consumed(70 * 1024);
        assert!(
            !gate.is_closed(),
            "half the room above the stopped one is free"
        );
        connection.received(3, 70 * 1024);
        assert!(gate.is_closed(), "the limit does not move");
        gate.parked_changed(900 * 1024, 0);
        live.consumed(70 * 1024);
        assert!(gate.is_closed(), "back at seven eighths");
        drop((stopped, live));
    }

    /// A stream that comes to count as stalled just after the gate closed
    /// is looked at then, not once the gate has stayed closed for another
    /// stall time.
    #[test]
    fn stalled_streams_are_looked_at_when_they_come_due() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let reset = Arc::new(AtomicBool::new(false));
        runtime.block_on(async {
            let started = Instant::now();
            let stream = connection.register(1);
            let flag = Arc::clone(&reset);
            stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
            tokio::time::sleep(STALL_AFTER - Duration::from_millis(100)).await;
            // The gate closes 100 ms before the stream counts as stalled.
            connection.received(1, 64 * 1024);
            assert!(gate.is_closed());
            tokio::task::yield_now().await;
            assert!(!reset.load(Ordering::SeqCst));
            tokio::time::sleep_until(started + STALL_AFTER + Duration::from_millis(50)).await;
            assert!(reset.load(Ordering::SeqCst), "reset when it came due");
            assert!(!gate.is_closed());
            drop(stream);
        });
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

    /// DATA for `stream` arrives and its reader takes it all, in reads of
    /// 16 KiB, running dry after each `step` bytes.
    fn read_through(
        connection: &ConnectionStreams,
        stream: &StreamUnread,
        bytes: usize,
        step: usize,
    ) {
        let mut left = bytes;
        while left > 0 {
            let burst = left.min(step);
            connection.received(stream.id, burst);
            let mut unread = burst;
            while unread > 0 {
                let take = unread.min(16 * 1024);
                stream.consumed(take);
                unread -= take;
            }
            stream.ran_dry();
            left -= burst;
        }
    }

    fn effective(stream: &StreamUnread) -> usize {
        lock(&stream.state).effective()
    }

    /// Readers that keep up share the limit: a lone one's window reaches the
    /// most a stream may have, each of three about a quarter of the limit,
    /// and all of them together leave room under it if they stop.
    #[tokio::test(start_paused = true)]
    async fn windows_share_the_room_under_the_limit() {
        for (count, least, most) in [(1, 4 << 20, 4 << 20), (3, 3 << 19, 5 << 19)] {
            let (gate, connection) = regulated();
            let streams: Vec<_> = (0..count).map(|i| connection.register(1 + 2 * i)).collect();
            for stream in &streams {
                stream.opening_grant();
            }
            for _ in 0..100 {
                for stream in &streams {
                    read_through(&connection, stream, 4 << 20, 256 * 1024);
                }
                tokio::time::advance(Duration::from_millis(50)).await;
            }
            let windows: Vec<_> = streams.iter().map(effective).collect();
            assert!(
                windows.iter().all(|w| (least..=most).contains(w)),
                "{windows:?}"
            );
            assert!(windows.iter().sum::<usize>() < 7 << 20, "{windows:?}");
            assert!(gate.room(Instant::now()) > 1 << 20);
        }
    }

    /// A window nobody uses does not hold the others' down, however large it
    /// grew; one in use does, and so does what a stopped reader holds.
    #[tokio::test(start_paused = true)]
    async fn only_windows_in_use_and_unread_data_take_room() {
        let (gate, connection) = regulated();
        let stream = connection.register(1);
        stream.opening_grant();
        for _ in 0..20 {
            read_through(&connection, &stream, 4 << 20, 256 * 1024);
            tokio::time::advance(Duration::from_millis(50)).await;
        }
        tokio::time::advance(EVAL_EVERY).await;
        assert_eq!(effective(&stream), 4 << 20);
        assert_eq!(gate.room(Instant::now()), 4 << 20);
        // Kept open, with nothing to read.
        tokio::time::advance(GROW_WITHIN * 2).await;
        assert_eq!(gate.room(Instant::now()), 8 << 20);
        // Its reader stops with 3 MiB unread.
        connection.received(1, 3 << 20);
        tokio::time::advance(STALL_AFTER).await;
        assert_eq!(gate.room(Instant::now()), 5 << 20);
    }

    /// A window that outgrew the room shrinks as its reader takes data, and
    /// neither stops the stream nor falls under [`ROOM_LEAST`].
    #[test]
    fn a_window_shrinks_towards_the_room() {
        const MIB: usize = 1 << 20;
        assert_eq!(excess(4 * MIB, 4 * MIB), 0);
        assert_eq!(excess(5 * MIB / 2, 2 * MIB), 0);
        assert_eq!(excess(4 * MIB, 2 * MIB), MIB);
        assert_eq!(excess(4 * MIB, 0), (4 * MIB - ROOM_LEAST) / 2);
        assert_eq!(excess(ROOM_LEAST, 0), 0);
    }

    /// Readers that stopped on one connection close the gate, and the only
    /// reader left waits, dry, on another: nothing arrives or is taken
    /// anywhere, and the stall watch alone finds that the gate can open
    /// again, long before they count as stalled.
    #[tokio::test(start_paused = true)]
    async fn readers_stopped_on_one_connection_do_not_hold_another() {
        let gate = ReadGate::new(1 << 20);
        let new = || ConnectionStreams::with_stream_windows(Arc::clone(&gate), 16 << 20, 4 << 20);
        let (one, other) = (new(), new());
        let stopped = one.register(1);
        let waiting = other.register(1);
        one.received(1, 900 * 1024);
        tokio::time::advance(EVAL_EVERY).await;
        other.received(1, 124 * 1024);
        assert!(gate.is_closed());
        waiting.consumed(124 * 1024);
        assert!(gate.is_closed(), "still above the mark it opens at");
        tokio::time::sleep(PARK_AFTER * 2).await;
        assert!(!gate.is_closed());
        assert_eq!(gate.resets(), 0);
        drop((stopped, waiting));
    }
}
