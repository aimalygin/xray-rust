//! What one relay direction reads into.
//!
//! A direction reads into a small buffer until a read fills it. From then on
//! its reads take twice as much each time one fills, up to the cap, exactly
//! as when the direction grew a buffer of its own; but the memory past the
//! small buffer is lent by the process, and the direction gives it back as
//! soon as a read finds nothing to take, and takes it again when data
//! returns.
//!
//! A direction that grew its own buffer kept it until its connection closed:
//! up to 128 KiB for each direction that ever moved bulk, however long ago.
//! Lent buffers are held only by the directions moving data at this moment,
//! so a process with many connections that are open but quiet holds what is
//! moving now rather than the sum over all of them.
//!
//! The small buffer is held the same way. A direction has one from the read
//! that takes it until what was read is written and the next read finds
//! nothing, and a direction that waits has none: the thread that polled it
//! keeps the buffer for the direction it polls next. A connection that is
//! open and carries nothing used to keep 4 KiB for each of its two
//! directions for as long as it was open.
//!
//! What its busiest moment needed the process keeps for the next one, but not
//! for good: a free large buffer that no direction takes for five to ten
//! seconds is given up, and its memory leaves the process. A thread's own
//! spares are the exception: one large buffer for each thread that ever
//! relayed bulk stays, and one small buffer for each thread that ever
//! relayed.

use std::cell::Cell;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use xray_transport::MemoryClass;

/// The size of a lent buffer: the default cap of one read.
pub(super) const LENT_BUFFER_SIZE: usize = super::DEFAULT_COPY_BUFFER_SIZE;

/// Free buffers the process keeps from one look at them to the next, by
/// memory class: 8 MiB and 2 MiB. Between two looks it keeps every buffer
/// that comes back.
const KEPT_BUFFERS: usize = 64;
const KEPT_BUFFERS_CONSTRAINED: usize = 16;

/// How often the pool looks at its free buffers. Those no direction took
/// between two looks are given up, so a free buffer lasts this long at least
/// and twice this long at most.
const AGEING_PERIOD: Duration = Duration::from_secs(5);

fn kept_buffers(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => KEPT_BUFFERS,
        MemoryClass::Constrained => KEPT_BUFFERS_CONSTRAINED,
    }
}

fn process_keeps() -> usize {
    kept_buffers(xray_transport::memory_class())
}

/// The memory of one lent buffer: [`LENT_BUFFER_SIZE`] bytes, zero when new.
///
/// On unix it is a mapping of its own and not a block of the allocator's. An
/// allocator keeps a freed block of this size for whoever asks next: on macOS
/// the pages of 48 freed blocks were still in the process's footprint half a
/// minute later. Pages of a mapping leave it the moment it is unmapped,
/// whichever allocator the process runs.
struct LentBuffer {
    start: NonNull<u8>,
    /// Whether `start` is a mapping. Where none was to be had it is a boxed
    /// slice.
    #[cfg(unix)]
    mapped: bool,
}

// SAFETY: the memory has one owner and belongs to no thread, and a shared
// reference only reads it.
unsafe impl Send for LentBuffer {}
// SAFETY: as above.
unsafe impl Sync for LentBuffer {}

impl LentBuffer {
    fn new() -> Self {
        #[cfg(unix)]
        {
            // SAFETY: a private anonymous mapping where the kernel finds room
            // touches nothing the process has.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    LENT_BUFFER_SIZE,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if start != libc::MAP_FAILED {
                if let Some(start) = NonNull::new(start.cast::<u8>()) {
                    return Self {
                        start,
                        mapped: true,
                    };
                }
            }
        }
        let boxed = vec![0; LENT_BUFFER_SIZE].into_boxed_slice();
        Self {
            start: NonNull::from(Box::leak(boxed)).cast::<u8>(),
            #[cfg(unix)]
            mapped: false,
        }
    }
}

impl Drop for LentBuffer {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.mapped {
            // SAFETY: the whole of the mapping `new` made, which nothing
            // refers to any more. It cannot fail for such a range.
            unsafe { libc::munmap(self.start.as_ptr().cast(), LENT_BUFFER_SIZE) };
            return;
        }
        let boxed = std::ptr::slice_from_raw_parts_mut(self.start.as_ptr(), LENT_BUFFER_SIZE);
        // SAFETY: the boxed slice `new` leaked, of this length.
        drop(unsafe { Box::from_raw(boxed) });
    }
}

impl Deref for LentBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: `start` is this many initialised bytes, which live as long
        // as `self` and which nothing else writes.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), LENT_BUFFER_SIZE) }
    }
}

impl DerefMut for LentBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `deref`, and `self` is borrowed alone.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), LENT_BUFFER_SIZE) }
    }
}

/// The large buffers no direction holds right now.
///
/// A direction takes the one given back last and the list grows at that end,
/// so the buffers a quiet process no longer needs sink to the other end. A
/// task looks at the list every [`AGEING_PERIOD`] for as long as it has
/// buffers and gives up those no direction took since its last look. The task
/// starts with the first buffer on the list and ends with the last, so a
/// process whose relays are quiet has neither the buffers nor the timer, and
/// a direction pays nothing for either: it reads no clock, and what it adds
/// to the list's count is done under the lock the list always took.
///
/// A look also leaves no more buffers than the pool may keep. Until the next
/// one the list takes every buffer that comes back, however many. Directions
/// that stop together and start together would otherwise have a buffer
/// unmapped at each stop and another mapped at each start, a pair of system
/// calls and a page fault for every page where a kept buffer costs neither.
/// The list never holds more that way than those directions held a moment
/// before: a buffer is made only when the list is empty.
pub(super) struct Pool {
    free: Mutex<Free>,
    /// How many free buffers a look leaves.
    keep: fn() -> usize,
    /// Whether each thread keeps the buffer it got back last beside those.
    thread_spare: bool,
}

struct Free {
    /// The newest last.
    buffers: Vec<LentBuffer>,
    /// The fewest buffers the list held since the ageing task last looked:
    /// that many, the oldest, no direction took in that time.
    untaken: usize,
    /// Whether a task is ageing the list. It holds no buffers without one.
    ageing: bool,
}

thread_local! {
    /// The buffer this thread got back last, for [`PROCESS_POOL`]. A stream
    /// that reads in several steps finds nothing between them many times a
    /// second, and its direction gives its buffer back each time; the
    /// direction that takes one next on this thread is most often the same
    /// one, and gets it without the lock the pool's list needs.
    static THREAD_SPARE: Cell<Option<LentBuffer>> = const { Cell::new(None) };
}

thread_local! {
    /// The small buffer this thread got back last. A direction takes it for
    /// a read and gives it back when a read finds nothing, which is where
    /// the task that polls it stops: the next direction this thread polls
    /// reads into the same memory, still in the processor's cache, and
    /// neither of them asks the allocator for anything.
    static SMALL_SPARE: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// The size of a small buffer, whatever part of it a direction reads into.
const SMALL_BUFFER_SIZE: usize = super::INITIAL_COPY_BUFFER_SIZE;

/// The thread's spare small buffer, or a new one.
fn take_small() -> Box<[u8]> {
    // No spare is reachable while the thread is ending.
    match SMALL_SPARE.try_with(Cell::take) {
        Ok(Some(buffer)) => buffer,
        Ok(None) | Err(_) => vec![0; SMALL_BUFFER_SIZE].into_boxed_slice(),
    }
}

/// The thread keeps the buffer it got back last. The one it kept until now
/// was left there by a direction that has since taken another, which happens
/// only when a direction holds its buffer over a write that has to wait; it
/// is freed, as is one given back by a thread that is ending.
fn give_back_small(buffer: Box<[u8]>) {
    let _ = SMALL_SPARE.try_with(|spare| spare.replace(Some(buffer)));
}

/// The pool every relay in the process shares.
pub(super) static PROCESS_POOL: Pool = Pool {
    free: Mutex::new(Free::new()),
    keep: process_keeps,
    thread_spare: true,
};

impl Free {
    const fn new() -> Self {
        Self {
            buffers: Vec::new(),
            untaken: 0,
            ageing: false,
        }
    }
}

impl Pool {
    /// A pool of its own, without the threads' spares.
    #[cfg(test)]
    const fn new(keep: fn() -> usize) -> Self {
        Self {
            free: Mutex::new(Free::new()),
            keep,
            thread_spare: false,
        }
    }

    fn free(&self) -> MutexGuard<'_, Free> {
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The buffer given back last, which is the one most likely still in the
    /// processor's cache, or a new one.
    fn take(&self) -> LentBuffer {
        if self.thread_spare {
            // No spare is reachable while the thread is ending.
            if let Ok(Some(buffer)) = THREAD_SPARE.try_with(Cell::take) {
                return buffer;
            }
        }
        let kept = {
            let mut free = self.free();
            let kept = free.buffers.pop();
            free.untaken = free.untaken.min(free.buffers.len());
            kept
        };
        kept.unwrap_or_else(LentBuffer::new)
    }

    fn give_back(&'static self, buffer: LentBuffer) {
        let buffer = if self.thread_spare {
            // The thread keeps the newest; the one it kept goes to the list.
            // A thread that is ending keeps none, and the buffer is given up.
            match THREAD_SPARE.try_with(|spare| spare.replace(Some(buffer))) {
                Ok(Some(displaced)) => displaced,
                Ok(None) | Err(_) => return,
            }
        } else {
            buffer
        };
        let mut free = self.free();
        free.buffers.push(buffer);
        let unattended = !std::mem::replace(&mut free.ageing, true);
        drop(free);
        if unattended {
            self.start_ageing();
        }
    }

    /// Starts the task that ages the list, on the runtime this thread runs.
    /// A thread that runs none has given back a buffer nothing would age, and
    /// the list does not keep it.
    fn start_ageing(&'static self) {
        let ageing = Ageing(self);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(ageing.run());
        }
    }

    /// Gives up the free buffers no direction took since the last call, and
    /// of the others those past what the pool may keep, the oldest first.
    /// Returns whether any are left; with none, the pool is not ageing.
    fn age(&self) -> bool {
        let keep = (self.keep)();
        let mut free = self.free();
        let past_keep = free.buffers.len().saturating_sub(keep);
        let stale = free.untaken.max(past_keep);
        let stale: Vec<LentBuffer> = free.buffers.drain(..stale).collect();
        free.untaken = free.buffers.len();
        let left = !free.buffers.is_empty();
        if !left {
            *free = Free::new();
        }
        drop(free);
        // Unmapped without the lock a direction may be waiting for.
        drop(stale);
        left
    }

    /// Gives up every free buffer: the task that aged them is gone.
    fn stop_ageing(&self) {
        let abandoned = std::mem::replace(&mut *self.free(), Free::new());
        drop(abandoned);
    }

    #[cfg(test)]
    fn free_buffers(&self) -> usize {
        self.free().buffers.len()
    }

    #[cfg(test)]
    fn is_ageing(&self) -> bool {
        self.free().ageing
    }
}

/// The task that ages a pool's list, from the list's first buffer to its
/// last.
struct Ageing(&'static Pool);

impl Ageing {
    async fn run(self) {
        loop {
            tokio::time::sleep(AGEING_PERIOD).await;
            if !self.0.age() {
                // The list is empty and knows it has no task: nothing to
                // clear on the way out.
                std::mem::forget(self);
                return;
            }
        }
    }
}

impl Drop for Ageing {
    /// The task ends with buffers on the list when its runtime shuts down,
    /// or when there was none to run it. Nothing would age them after that,
    /// so they go now; the next buffer given back starts a task on the
    /// runtime that returns it.
    fn drop(&mut self) {
        self.0.stop_ageing();
    }
}

/// Where reads past the small buffer go.
enum Large {
    None,
    /// From the pool, and back to it when a read finds nothing.
    Lent(LentBuffer),
    /// A cap above [`LENT_BUFFER_SIZE`] is the configuration asking for
    /// larger reads than the pool lends; the direction grows and keeps such
    /// a buffer.
    Owned(Vec<u8>),
}

pub(super) struct RelayBuffer {
    pool: &'static Pool,
    /// The small buffer, held from the read that takes it until a read finds
    /// nothing. Reads take its first `small_len` bytes.
    small: Option<Box<[u8]>>,
    small_len: usize,
    large: Large,
    /// The most a read takes at all.
    cap: usize,
    /// The most the next read takes: the small buffer's size, doubled by
    /// every read that fills it, up to the cap. It never shrinks.
    limit: usize,
    /// Whether the last read went into the large buffer.
    read_into_large: bool,
}

impl RelayBuffer {
    pub(super) fn new(cap: usize, pool: &'static Pool) -> Self {
        let small_len = cap.min(SMALL_BUFFER_SIZE);
        Self {
            pool,
            limit: small_len,
            small: None,
            small_len,
            large: Large::None,
            cap,
            read_into_large: false,
        }
    }

    /// Reads once. The bytes are [`Self::filled`] until the next call.
    pub(super) fn poll_read<R: AsyncRead + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        reader: Pin<&mut R>,
    ) -> Poll<io::Result<usize>> {
        let limit = self.limit;
        let into_large = limit > self.small_len;
        let target = if into_large {
            // Its reads have outgrown the small buffer, which the last of
            // them may have left it holding.
            if let Some(small) = self.small.take() {
                give_back_small(small);
            }
            if matches!(self.large, Large::None) {
                self.large = if self.cap > LENT_BUFFER_SIZE {
                    Large::Owned(Vec::new())
                } else {
                    Large::Lent(self.pool.take())
                };
            }
            match &mut self.large {
                Large::Lent(buffer) => &mut buffer[..limit],
                Large::Owned(buffer) => {
                    if buffer.len() < limit {
                        buffer.resize(limit, 0);
                    }
                    &mut buffer[..limit]
                }
                Large::None => unreachable!("a read past the small buffer has its large one"),
            }
        } else {
            &mut self.small.get_or_insert_with(take_small)[..self.small_len]
        };
        let mut read = ReadBuf::new(target);
        match reader.poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let len = read.filled().len();
                self.read_into_large = into_large;
                if len == limit && limit < self.cap {
                    self.limit = (limit * 2).min(self.cap);
                }
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                self.give_back();
                Poll::Pending
            }
        }
    }

    /// The first `len` bytes of the last read.
    pub(super) fn filled(&self, len: usize) -> &[u8] {
        if self.read_into_large {
            match &self.large {
                Large::Lent(buffer) => &buffer[..len],
                Large::Owned(buffer) => &buffer[..len],
                Large::None => unreachable!("the last read's buffer is held until the next read"),
            }
        } else {
            match &self.small {
                Some(buffer) => &buffer[..len],
                None => unreachable!("the last read's buffer is held until the next read"),
            }
        }
    }

    /// Returns what the direction holds of memory that is not its own: the
    /// small buffer to the thread, a lent one to the pool.
    fn give_back(&mut self) {
        if let Some(small) = self.small.take() {
            give_back_small(small);
        }
        if matches!(self.large, Large::Lent(_)) {
            if let Large::Lent(buffer) = std::mem::replace(&mut self.large, Large::None) {
                self.pool.give_back(buffer);
            }
        }
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        self.give_back();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::task::Waker;

    use super::*;

    const SMALL: usize = super::super::INITIAL_COPY_BUFFER_SIZE;
    const KIB: usize = 1024;

    fn keep_two() -> usize {
        2
    }

    fn keep_eight() -> usize {
        8
    }

    /// A little past one look of the ageing task.
    const ONE_LOOK: Duration = AGEING_PERIOD.saturating_add(Duration::from_millis(1));

    /// What a reader does at each read: hands over that many bytes, or has
    /// nothing yet.
    enum Step {
        Bytes(usize),
        Nothing,
    }

    /// As many bytes as the read takes.
    const FULL: Step = Step::Bytes(usize::MAX);

    struct Scripted {
        steps: VecDeque<Step>,
        /// The value of the next byte, so that order and content are checked.
        next: u8,
    }

    impl Scripted {
        fn new(steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                next: 0,
            }
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.steps.pop_front() {
                Some(Step::Bytes(len)) => {
                    let len = len.min(buf.remaining());
                    for _ in 0..len {
                        let byte = self.next;
                        buf.put_slice(&[byte]);
                        self.next = byte.wrapping_add(1);
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Step::Nothing) => Poll::Pending,
                None => Poll::Ready(Ok(())),
            }
        }
    }

    /// One read: its length, or `None` when the reader had nothing.
    fn read(buffer: &mut RelayBuffer, reader: &mut Scripted) -> Option<usize> {
        let mut cx = Context::from_waker(Waker::noop());
        match buffer.poll_read(&mut cx, Pin::new(reader)) {
            Poll::Ready(result) => Some(result.expect("a scripted read does not fail")),
            Poll::Pending => None,
        }
    }

    fn holds_lent(buffer: &RelayBuffer) -> bool {
        matches!(buffer.large, Large::Lent(_))
    }

    /// A direction whose reads reached the cap.
    fn grown(pool: &'static Pool) -> RelayBuffer {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool);
        let mut reader = Scripted::new((0..6).map(|_| FULL));
        for _ in 0..6 {
            read(&mut buffer, &mut reader);
        }
        assert_eq!(buffer.limit, LENT_BUFFER_SIZE);
        buffer
    }

    #[test]
    fn reads_double_while_they_fill_as_a_grown_buffer_did() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool);
        let mut reader = Scripted::new([
            Step::Bytes(100),
            FULL,
            FULL,
            Step::Bytes(5 * KIB),
            FULL,
            FULL,
            FULL,
            FULL,
            FULL,
        ]);

        assert_eq!(read(&mut buffer, &mut reader), Some(100));
        assert_eq!(read(&mut buffer, &mut reader), Some(SMALL));
        assert!(
            !holds_lent(&buffer),
            "the read that fills it is still its own"
        );
        assert_eq!(read(&mut buffer, &mut reader), Some(8 * KIB));
        assert!(holds_lent(&buffer));
        // A read that does not fill leaves the size where it is.
        assert_eq!(read(&mut buffer, &mut reader), Some(5 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(16 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(32 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(64 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(128 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(128 * KIB));
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_finds_nothing_gives_the_lent_buffer_back() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let mut buffer = grown(pool);
        assert!(holds_lent(&buffer));
        assert_eq!(pool.free_buffers(), 0);
        let mut reader = Scripted::new([Step::Nothing, Step::Bytes(10), FULL, Step::Nothing]);

        assert_eq!(read(&mut buffer, &mut reader), None);
        assert!(!holds_lent(&buffer));
        assert_eq!(pool.free_buffers(), 1);

        // The size reached stays: the next reads take the buffer again,
        // however little the first brings.
        assert_eq!(read(&mut buffer, &mut reader), Some(10));
        assert!(holds_lent(&buffer));
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(read(&mut buffer, &mut reader), Some(LENT_BUFFER_SIZE));
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert_eq!(pool.free_buffers(), 1);
    }

    #[test]
    fn the_last_read_stays_readable_until_the_next() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool);
        let mut reader = Scripted::new([
            Step::Bytes(7),
            FULL,
            Step::Bytes(6000),
            Step::Nothing,
            Step::Bytes(3),
            FULL,
        ]);
        let mut expected = 0u8;
        let mut total = 0;
        for _ in 0..6 {
            let Some(len) = read(&mut buffer, &mut reader) else {
                continue;
            };
            for byte in buffer.filled(len) {
                assert_eq!(*byte, expected);
                expected = expected.wrapping_add(1);
            }
            total += len;
        }
        assert_eq!(total, 7 + SMALL + 6000 + 3 + 8 * KIB);
    }

    fn small_at(buffer: &RelayBuffer) -> Option<*const u8> {
        buffer.small.as_ref().map(|small| small.as_ptr())
    }

    #[test]
    fn a_direction_that_waits_holds_no_small_buffer() {
        static POOL: Pool = Pool::new(keep_two);
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        assert_eq!(small_at(&buffer), None, "none before its first read");
        let mut reader = Scripted::new([
            Step::Bytes(100),
            Step::Nothing,
            Step::Nothing,
            Step::Bytes(7),
            Step::Nothing,
        ]);

        assert_eq!(read(&mut buffer, &mut reader), Some(100));
        let first = small_at(&buffer).expect("what it read is in a small buffer");
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert_eq!(small_at(&buffer), None);
        // A read that finds nothing again takes the thread's buffer and
        // leaves it where it was.
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert_eq!(small_at(&buffer), None);

        // Another direction polled on this thread reads into the same memory.
        let mut other = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        let mut other_reader = Scripted::new([Step::Bytes(3), Step::Nothing]);
        assert_eq!(read(&mut other, &mut other_reader), Some(3));
        assert_eq!(small_at(&other), Some(first));
        assert_eq!(other.filled(3), [0, 1, 2]);

        // While it holds that one, as over a write that has to wait, the
        // first direction reads into another, and each keeps what it read.
        assert_eq!(read(&mut buffer, &mut reader), Some(7));
        let second = small_at(&buffer).expect("a buffer of its own");
        assert_ne!(second, first);
        assert_eq!(buffer.filled(7), [100, 101, 102, 103, 104, 105, 106]);
        assert_eq!(other.filled(3), [0, 1, 2]);

        // The thread keeps the one it got back last.
        assert_eq!(read(&mut other, &mut other_reader), None);
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert_eq!((small_at(&buffer), small_at(&other)), (None, None));
        let mut third = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        assert_eq!(
            read(&mut third, &mut Scripted::new([Step::Bytes(1)])),
            Some(1)
        );
        assert_eq!(small_at(&third), Some(second));
    }

    #[tokio::test(start_paused = true)]
    async fn reads_that_outgrow_the_small_buffer_give_it_back() {
        static POOL: Pool = Pool::new(keep_two);
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        let mut reader = Scripted::new([FULL, FULL, Step::Nothing, Step::Bytes(5)]);

        assert_eq!(read(&mut buffer, &mut reader), Some(SMALL));
        let small = small_at(&buffer).expect("the read that fills it is in it");
        assert_eq!(read(&mut buffer, &mut reader), Some(8 * KIB));
        assert_eq!(small_at(&buffer), None, "the thread has it back");
        assert!(holds_lent(&buffer));
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert!(!holds_lent(&buffer));

        // Its later reads go into a lent buffer however little they bring,
        // and the small one is there for a direction that needs it.
        assert_eq!(read(&mut buffer, &mut reader), Some(5));
        assert_eq!(small_at(&buffer), None);
        let mut other = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        assert_eq!(
            read(&mut other, &mut Scripted::new([Step::Bytes(1)])),
            Some(1)
        );
        assert_eq!(small_at(&other), Some(small));
    }

    #[test]
    fn a_dropped_direction_leaves_its_small_buffer_to_the_thread() {
        static POOL: Pool = Pool::new(keep_two);
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        assert_eq!(
            read(&mut buffer, &mut Scripted::new([Step::Bytes(9)])),
            Some(9)
        );
        let held = small_at(&buffer);
        assert!(held.is_some());
        drop(buffer);
        let mut next = RelayBuffer::new(LENT_BUFFER_SIZE, &POOL);
        assert_eq!(
            read(&mut next, &mut Scripted::new([Step::Bytes(2)])),
            Some(2)
        );
        assert_eq!(small_at(&next), held);
    }

    #[tokio::test(start_paused = true)]
    async fn directions_share_one_buffer_when_they_move_bulk_in_turn() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let mut addresses = Vec::new();
        for _ in 0..8 {
            let buffer = grown(pool);
            let Large::Lent(lent) = &buffer.large else {
                panic!("a grown direction holds a lent buffer");
            };
            addresses.push(lent.as_ptr());
        }
        assert!(addresses.iter().all(|address| *address == addresses[0]));
        assert_eq!(pool.free_buffers(), 1, "the last one came back on drop");
    }

    #[tokio::test(start_paused = true)]
    async fn a_look_leaves_no_more_free_buffers_than_the_pool_may_keep() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let directions: Vec<_> = (0..5).map(|_| grown(pool)).collect();
        assert_eq!(pool.free_buffers(), 0);
        let mut made: Vec<_> = directions
            .iter()
            .map(|direction| match &direction.large {
                Large::Lent(lent) => lent.as_ptr(),
                _ => panic!("a grown direction holds a lent buffer"),
            })
            .collect();
        made.sort();

        // Until the pool looks, every buffer that came back is on the list,
        // past what it may keep.
        drop(directions);
        assert_eq!(pool.free_buffers(), 5);

        // So directions that stop together and start together take the
        // buffers they had, and none is made or given up at either turn.
        let taken: Vec<_> = (0..5).map(|_| pool.take()).collect();
        assert_eq!(pool.free_buffers(), 0);
        let mut again: Vec<_> = taken.iter().map(|buffer| buffer.as_ptr()).collect();
        again.sort();
        assert_eq!(again, made);
        for buffer in taken {
            pool.give_back(buffer);
        }
        assert_eq!(pool.free_buffers(), 5);

        // The look finds that all five were taken since the last one, and
        // leaves the two the pool may keep.
        tokio::time::sleep(ONE_LOOK).await;
        assert_eq!(pool.free_buffers(), 2);
        assert!(pool.is_ageing());

        // Nobody takes those, and the next look gives them up.
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(pool.free_buffers(), 0);
        assert!(!pool.is_ageing());
    }

    #[test]
    fn a_read_takes_no_more_than_the_cap() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        // Below the small size the direction never takes a large buffer.
        let mut tiny = RelayBuffer::new(KIB, pool);
        let mut reader = Scripted::new([FULL, FULL]);
        assert_eq!(read(&mut tiny, &mut reader), Some(KIB));
        assert_eq!(read(&mut tiny, &mut reader), Some(KIB));
        assert!(matches!(tiny.large, Large::None));

        // Between the two sizes its reads stop at the cap in a lent buffer.
        let mut middle = RelayBuffer::new(12 * KIB, pool);
        let mut reader = Scripted::new([FULL, FULL, FULL, FULL]);
        assert_eq!(read(&mut middle, &mut reader), Some(SMALL));
        assert_eq!(read(&mut middle, &mut reader), Some(8 * KIB));
        assert_eq!(read(&mut middle, &mut reader), Some(12 * KIB));
        assert_eq!(read(&mut middle, &mut reader), Some(12 * KIB));
        assert!(holds_lent(&middle));
    }

    #[test]
    fn a_cap_above_the_lent_size_grows_a_buffer_of_its_own() {
        static POOL: Pool = Pool::new(keep_two);
        let pool = &POOL;
        let cap = 4 * LENT_BUFFER_SIZE;
        let mut buffer = RelayBuffer::new(cap, pool);
        let mut reader = Scripted::new((0..8).map(|_| FULL).chain([Step::Nothing, FULL]));
        let mut sizes = Vec::new();
        for _ in 0..8 {
            sizes.push(read(&mut buffer, &mut reader).expect("a full read"));
        }
        assert_eq!(
            sizes,
            [4, 8, 16, 32, 64, 128, 256, 512].map(|kib| kib * KIB)
        );
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert!(matches!(buffer.large, Large::Owned(_)), "kept while idle");
        assert_eq!(read(&mut buffer, &mut reader), Some(cap));
        drop(buffer);
        assert_eq!(pool.free_buffers(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_thread_keeps_the_buffer_it_got_back_last_without_the_list() {
        static POOL: Pool = Pool {
            free: Mutex::new(Free::new()),
            keep: keep_two,
            thread_spare: true,
        };
        let pool = &POOL;
        let first = pool.take();
        let second = pool.take();
        let (first_at, second_at) = (first.as_ptr(), second.as_ptr());

        pool.give_back(first);
        assert_eq!(pool.free_buffers(), 0, "the thread holds it");
        let first = pool.take();
        assert_eq!(first.as_ptr(), first_at);

        // With one held already, the newer stays and the older goes to the
        // list.
        pool.give_back(first);
        pool.give_back(second);
        assert_eq!(pool.free_buffers(), 1);
        let newer = pool.take();
        let older = pool.take();
        assert_eq!(newer.as_ptr(), second_at);
        assert_eq!(older.as_ptr(), first_at);
        assert_eq!(pool.free_buffers(), 0);
    }

    #[test]
    fn a_constrained_process_keeps_fewer_free_buffers() {
        assert_eq!(kept_buffers(MemoryClass::Standard), 64);
        assert_eq!(kept_buffers(MemoryClass::Constrained), 16);
    }

    #[test]
    fn a_new_lent_buffer_is_zero_and_writable_to_its_end() {
        let mut buffer = LentBuffer::new();
        #[cfg(unix)]
        assert!(buffer.mapped, "a mapping of its own, not the allocator's");
        assert_eq!(buffer.len(), LENT_BUFFER_SIZE);
        assert!(buffer.iter().all(|byte| *byte == 0));
        buffer.fill(0xa5);
        assert!(buffer.iter().all(|byte| *byte == 0xa5));
    }

    /// Five free buffers on a pool that may keep eight.
    fn five_free(pool: &'static Pool) {
        let directions: Vec<_> = (0..5).map(|_| grown(pool)).collect();
        drop(directions);
        assert_eq!(pool.free_buffers(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn free_buffers_nobody_takes_are_given_up_at_the_second_look() {
        static POOL: Pool = Pool::new(keep_eight);
        five_free(&POOL);
        assert!(POOL.is_ageing());

        // The first look finds out how many there are.
        tokio::time::sleep(ONE_LOOK).await;
        assert_eq!(POOL.free_buffers(), 5);

        // The second finds that nobody took them.
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(POOL.free_buffers(), 0);
        assert!(!POOL.is_ageing(), "the task ends with the last buffer");
    }

    #[tokio::test(start_paused = true)]
    async fn buffers_taken_between_two_looks_stay() {
        static POOL: Pool = Pool::new(keep_eight);
        five_free(&POOL);
        tokio::time::sleep(ONE_LOOK).await;

        // Two directions move data in turn: the two newest go out and come
        // back, and the three under them are never taken.
        let (first, second) = (POOL.take(), POOL.take());
        let (first_at, second_at) = (first.as_ptr(), second.as_ptr());
        POOL.give_back(second);
        POOL.give_back(first);
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(POOL.free_buffers(), 2);
        assert!(POOL.is_ageing());

        // The same happens until the next look, and the two are still there.
        let (first, second) = (POOL.take(), POOL.take());
        assert_eq!((first.as_ptr(), second.as_ptr()), (first_at, second_at));
        POOL.give_back(second);
        POOL.give_back(first);
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(POOL.free_buffers(), 2);

        // Once the directions go quiet too, their buffers follow.
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(POOL.free_buffers(), 0);
        assert!(!POOL.is_ageing());
    }

    #[tokio::test(start_paused = true)]
    async fn ageing_starts_again_with_the_next_buffer_given_back() {
        static POOL: Pool = Pool::new(keep_eight);
        for _ in 0..3 {
            assert!(!POOL.is_ageing());
            drop(grown(&POOL));
            assert_eq!(POOL.free_buffers(), 1);
            assert!(POOL.is_ageing());
            tokio::time::sleep(2 * ONE_LOOK).await;
            assert_eq!(POOL.free_buffers(), 0);
        }
        assert!(!POOL.is_ageing());
    }

    #[test]
    fn a_thread_without_a_runtime_leaves_nothing_on_the_list() {
        static POOL: Pool = Pool::new(keep_eight);
        drop(grown(&POOL));
        assert_eq!(POOL.free_buffers(), 0);
        assert!(!POOL.is_ageing());
    }

    #[test]
    fn a_runtime_that_shuts_down_leaves_nothing_on_the_list() {
        static POOL: Pool = Pool::new(keep_eight);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            five_free(&POOL);
            // The task runs as far as its sleep.
            tokio::task::yield_now().await;
        });
        assert_eq!(POOL.free_buffers(), 5);
        assert!(POOL.is_ageing());

        drop(runtime);
        assert_eq!(POOL.free_buffers(), 0);
        assert!(!POOL.is_ageing());

        // The next runtime ages what it gives back.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        runtime.block_on(async { drop(grown(&POOL)) });
        assert_eq!(POOL.free_buffers(), 1);
        assert!(POOL.is_ageing());
    }
}
