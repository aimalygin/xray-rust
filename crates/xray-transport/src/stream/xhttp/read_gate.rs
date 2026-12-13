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
//! A stream whose reader has taken nothing for [`STALL_AFTER`] while it holds
//! unread DATA and the gate is closed stops counting until its reader takes
//! something again: an app that stopped reading one download must not stop
//! every connection. What such streams hold is bounded by their windows
//! instead.
//!
//! A gate closes for every connection sharing it, at a frame boundary: a
//! connection reads the frame it has begun to its end, since h2 hands no
//! part of a DATA frame to its reader before all of it, so each connection
//! may carry the gate past its limit by one frame.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Context, Waker};

use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

/// What the connections of a constrained host may hold unread together.
pub(crate) const CONSTRAINED_UNREAD_LIMIT: usize = 8 * 1024 * 1024;

/// How long a stream's reader may take nothing, while the stream holds
/// unread DATA and the gate is closed, before the stream stops counting.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(2);

const FRAME_HEADER_LEN: usize = 9;
const DATA_FRAME: u8 = 0x0;
const PADDED: u8 = 0x8;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Unread response DATA of the connections that share it, and whether they
/// may read.
#[derive(Debug)]
pub struct ReadGate {
    limit: usize,
    /// The gate opens again once counted DATA falls to this, so that it does
    /// not close and open for every frame.
    reopen: usize,
    /// Unread DATA of streams that are not stalled.
    counted: AtomicUsize,
    closed: AtomicBool,
    waiting: Mutex<Vec<Waker>>,
    /// Signalled when the gate closes, for the stall watch.
    on_close: Notify,
    connections: Mutex<Vec<Weak<ConnectionStreams>>>,
}

impl ReadGate {
    /// A gate that closes at `limit` bytes unread and opens again at seven
    /// eighths of it.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            reopen: limit - limit / 8,
            counted: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            waiting: Mutex::new(Vec::new()),
            on_close: Notify::new(),
            connections: Mutex::new(Vec::new()),
        })
    }

    /// The gate a constrained host's connections share.
    pub(crate) fn constrained() -> Arc<Self> {
        static GATE: OnceLock<Arc<ReadGate>> = OnceLock::new();
        Arc::clone(GATE.get_or_init(|| Self::new(CONSTRAINED_UNREAD_LIMIT)))
    }

    /// Unread DATA that counts: that of streams whose readers are not
    /// stalled.
    pub fn unread(&self) -> usize {
        self.counted.load(Ordering::Acquire)
    }

    /// Unread DATA of every stream, stalled or not.
    pub fn held(&self) -> usize {
        let mut held = 0;
        self.for_each_stream(|stream| held += lock(stream).unread);
        held
    }

    /// Whether the gate is closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether a connection may read now. A closed gate wakes `cx` when it
    /// opens.
    pub(crate) fn poll_open(&self, cx: &Context<'_>) -> bool {
        if !self.closed.load(Ordering::Acquire) {
            return true;
        }
        let mut waiting = lock(&self.waiting);
        // Checked again under the lock: `release` opens the gate under it.
        if !self.closed.load(Ordering::Acquire) {
            return true;
        }
        if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
            waiting.push(cx.waker().clone());
        }
        false
    }

    fn add(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self.counted.fetch_add(bytes, Ordering::AcqRel) + bytes;
        if now >= self.limit && !self.closed.load(Ordering::Acquire) {
            let closed = {
                let _waiting = lock(&self.waiting);
                let closed = self.counted.load(Ordering::Acquire) >= self.limit;
                if closed {
                    self.closed.store(true, Ordering::Release);
                }
                closed
            };
            if closed {
                self.on_close.notify_waiters();
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self
            .counted
            .fetch_sub(bytes, Ordering::AcqRel)
            .saturating_sub(bytes);
        if now <= self.reopen && self.closed.load(Ordering::Acquire) {
            let waiting = {
                let mut waiting = lock(&self.waiting);
                if self.counted.load(Ordering::Acquire) > self.reopen {
                    return;
                }
                self.closed.store(false, Ordering::Release);
                std::mem::take(&mut *waiting)
            };
            for waker in waiting {
                waker.wake();
            }
        }
    }

    fn for_each_stream(&self, mut visit: impl FnMut(&Mutex<StreamState>)) {
        let mut connections = lock(&self.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        for connection in connections.iter().filter_map(Weak::upgrade) {
            for stream in lock(&connection.streams).values() {
                visit(stream);
            }
        }
    }

    /// Stops counting the streams whose readers have taken nothing for
    /// [`STALL_AFTER`] while holding unread DATA.
    pub(crate) fn sweep_stalled(&self, now: Instant) {
        let mut stalled = 0;
        self.for_each_stream(|stream| {
            let mut state = lock(stream);
            if !state.stalled
                && state.unread > 0
                && now.saturating_duration_since(state.last_progress) >= STALL_AFTER
            {
                state.stalled = true;
                stalled += state.unread;
            }
        });
        self.release(stalled);
    }

    /// Runs while a connection lives: whenever the gate stays closed for
    /// [`STALL_AFTER`], stalled streams stop counting. It sleeps while the
    /// gate is open.
    pub(crate) async fn watch_stalls(self: Arc<Self>) {
        loop {
            let closed = self.on_close.notified();
            if !self.is_closed() {
                closed.await;
            }
            tokio::time::sleep(STALL_AFTER).await;
            if self.is_closed() {
                self.sweep_stalled(Instant::now());
            }
        }
    }
}

#[derive(Debug)]
struct StreamState {
    /// DATA received and not yet taken by the reader.
    unread: usize,
    /// The reader has taken nothing for [`STALL_AFTER`]: `unread` does not
    /// count against the gate.
    stalled: bool,
    /// When the reader last took something, or the stream was registered.
    last_progress: Instant,
}

/// The streams of one connection whose DATA counts against its gate.
#[derive(Debug)]
pub(crate) struct ConnectionStreams {
    gate: Arc<ReadGate>,
    streams: Mutex<HashMap<u32, Arc<Mutex<StreamState>>>>,
}

impl ConnectionStreams {
    pub(crate) fn new(gate: Arc<ReadGate>) -> Arc<Self> {
        let connection = Arc::new(Self {
            gate: Arc::clone(&gate),
            streams: Mutex::new(HashMap::new()),
        });
        lock(&gate.connections).push(Arc::downgrade(&connection));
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
            stalled: false,
            last_progress: Instant::now(),
        }));
        lock(&self.streams).insert(id, Arc::clone(&state));
        StreamUnread {
            connection: Arc::clone(self),
            id,
            state,
        }
    }

    fn stream(&self, id: u32) -> Option<Arc<Mutex<StreamState>>> {
        lock(&self.streams).get(&id).cloned()
    }

    /// DATA arrived for stream `id`: `bytes` count until its reader takes
    /// them. Nothing counts for a stream without a reader.
    fn received(&self, id: u32, bytes: usize) {
        let Some(stream) = self.stream(id) else {
            return;
        };
        let mut state = lock(&stream);
        state.unread += bytes;
        if !state.stalled {
            self.gate.add(bytes);
        }
    }
}

/// One stream's unread DATA. Dropping it releases what is left and stops
/// counting the stream.
#[derive(Debug)]
pub(crate) struct StreamUnread {
    connection: Arc<ConnectionStreams>,
    id: u32,
    state: Arc<Mutex<StreamState>>,
}

impl StreamUnread {
    /// The reader took `bytes`.
    pub(crate) fn consumed(&self, bytes: usize) {
        let mut state = lock(&self.state);
        let taken = state.unread.min(bytes);
        state.unread -= taken;
        state.last_progress = Instant::now();
        if state.stalled {
            // Reading again: what it still holds counts again.
            state.stalled = false;
            self.connection.gate.add(state.unread);
        } else {
            self.connection.gate.release(taken);
        }
    }
}

impl Drop for StreamUnread {
    fn drop(&mut self) {
        lock(&self.connection.streams).remove(&self.id);
        let mut state = lock(&self.state);
        let left = std::mem::take(&mut state.unread);
        if !state.stalled {
            self.connection.gate.release(left);
        }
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

    #[tokio::test(start_paused = true)]
    async fn a_stalled_stream_stops_counting_and_counts_again_when_read() {
        let gate = ReadGate::new(8 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stalled = connection.register(1);
        let mut counter = FrameCounter::default();
        let cx = Context::from_waker(Waker::noop());
        counter.observe(&connection, &frame(DATA_FRAME, 0, 1, &[1; 8 * 1024]));
        assert!(!gate.poll_open(&cx));
        gate.sweep_stalled(Instant::now());
        assert!(!gate.poll_open(&cx), "not yet stalled");
        tokio::time::advance(STALL_AFTER).await;
        gate.sweep_stalled(Instant::now());
        assert!(
            gate.poll_open(&cx),
            "a stalled stream does not hold the gate"
        );
        assert_eq!(gate.unread(), 0);
        assert_eq!(gate.held(), 8 * 1024);
        // Its reader takes something: the rest counts again.
        stalled.consumed(1024);
        assert_eq!(gate.unread(), 7 * 1024);
        drop(stalled);
        assert_eq!((gate.unread(), gate.held()), (0, 0));
    }
}
