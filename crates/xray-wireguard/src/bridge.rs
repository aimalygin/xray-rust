//! The two pipes between a TCP flow's application and the stack that carries
//! it: what the application wrote and the stack has not yet taken, and what
//! arrived and the application has not yet read.
//!
//! Each direction holds [`PIPE_FULL`] bytes at most, and a writer that finds
//! it full waits. Its memory is there only while bytes pass: a pipe starts
//! with none, takes [`PIPE_SMALL`] bytes for a short exchange and all of
//! [`PIPE_FULL`] once more than that is waiting, and gives back what the
//! stack's periodic look finds it no longer uses.
//!
//! This was a `tokio::io::duplex` of the same bound. Its buffer grew to four
//! times the bound under a bulk transfer, 256 KiB for each direction that
//! carried one, and kept that until the flow closed.
//!
//! Like the duplex, a read and a write take a unit of the task's cooperative
//! budget when they are ready: a relay that never finds a pipe empty or full
//! still yields to the tasks it shares a thread with, and so does the stack,
//! which reads and writes the other end for every flow in one turn.

use crate::ring::RingMemory;
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{ready, Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop,
};

/// The most one direction holds.
pub(crate) const PIPE_FULL: usize = 64 * 1024;
/// What a direction holds until more than this is waiting in it: a request
/// or a short answer fits, and a TLS hello with a post-quantum key share, in
/// a block of the allocator's.
pub(crate) const PIPE_SMALL: usize = 2 * 1024;

/// One direction.
#[derive(Default)]
struct Pipe {
    /// A ring of the bytes waiting, `len` of them from `start` on.
    storage: Option<RingMemory>,
    start: usize,
    len: usize,
    /// The most that waited at once since the stack last looked.
    peak: usize,
    /// The smaller storage that look found enough, until the pipe is empty
    /// and takes it.
    fit: Option<usize>,
    /// The writer has finished, or the reader is gone.
    closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Pipe {
    fn capacity(&self) -> usize {
        self.storage.as_ref().map_or(0, RingMemory::len)
    }

    /// Moves what waits into storage of `capacity` bytes; none for an empty
    /// pipe and no capacity.
    fn resize(&mut self, capacity: usize) {
        debug_assert!(self.len <= capacity);
        let mut storage = (capacity != 0).then(|| RingMemory::new(capacity));
        if let (Some(new), Some(old)) = (&mut storage, &mut self.storage) {
            let (new, old) = (new.as_mut_slice(), old.as_mut_slice());
            let head = self.len.min(old.len() - self.start);
            new[..head].copy_from_slice(&old[self.start..self.start + head]);
            new[head..self.len].copy_from_slice(&old[..self.len - head]);
        }
        self.storage = storage;
        self.start = 0;
        self.fit = None;
    }

    /// Takes as much of `data` as there is room for; nothing when the pipe
    /// is full.
    fn write(&mut self, data: &[u8]) -> usize {
        let mut capacity = self.capacity();
        if capacity - self.len < data.len() && capacity < PIPE_FULL {
            capacity = if self.len + data.len() <= PIPE_SMALL {
                PIPE_SMALL
            } else {
                PIPE_FULL
            };
            self.resize(capacity);
        }
        let count = data.len().min(capacity - self.len);
        let Some(storage) = self.storage.as_mut().filter(|_| count != 0) else {
            return 0;
        };
        let storage = storage.as_mut_slice();
        let end = (self.start + self.len) % capacity;
        let head = count.min(capacity - end);
        storage[end..end + head].copy_from_slice(&data[..head]);
        storage[..count - head].copy_from_slice(&data[head..count]);
        self.len += count;
        self.peak = self.peak.max(self.len);
        // More waits again than the smaller storage is for.
        if self.fit.is_some_and(|fit| self.len > fit / 2) {
            self.fit = None;
        }
        count
    }

    /// Hands over as much of what waits as `buf` has room for.
    fn read(&mut self, buf: &mut ReadBuf<'_>) {
        let count = self.len.min(buf.remaining());
        let Some(storage) = self.storage.as_mut().filter(|_| count != 0) else {
            return;
        };
        let storage = storage.as_mut_slice();
        let head = count.min(storage.len() - self.start);
        buf.put_slice(&storage[self.start..self.start + head]);
        buf.put_slice(&storage[..count - head]);
        self.start = (self.start + count) % storage.len();
        self.len -= count;
        if self.len == 0 {
            // An empty ring starts over, on the pages it has touched.
            self.start = 0;
            if self.closed {
                self.resize(0);
            } else if let Some(fit) = self.fit {
                self.resize(fit);
            }
        }
    }

    /// The stack's look: a pipe in which less waited than it has room for
    /// since the last look takes storage that fits, or none, now or once it
    /// is empty. Returns whether it still holds any.
    fn review(&mut self) -> bool {
        let capacity = self.capacity();
        let peak = std::mem::replace(&mut self.peak, self.len);
        let fit = if peak == 0 {
            0
        } else if peak <= PIPE_SMALL / 2 {
            PIPE_SMALL
        } else {
            PIPE_FULL
        };
        if fit < capacity {
            if self.len == 0 {
                self.resize(fit);
            } else {
                self.fit = Some(fit);
            }
        }
        self.storage.is_some()
    }

    fn close(&mut self) -> [Option<Waker>; 2] {
        self.closed = true;
        if self.len == 0 {
            self.resize(0);
        }
        [self.reader.take(), self.writer.take()]
    }
}

fn register(slot: &mut Option<Waker>, cx: &Context<'_>) {
    if !slot
        .as_ref()
        .is_some_and(|waker| waker.will_wake(cx.waker()))
    {
        *slot = Some(cx.waker().clone());
    }
}

/// One end of a flow's two pipes. Dropping it ends both for the other end:
/// its reads finish with what already waits, and its writes fail.
pub(crate) struct Bridge {
    pipes: Arc<[Mutex<Pipe>; 2]>,
    /// The pipe this end writes; it reads the other.
    end: usize,
}

/// The two ends of a new bridge.
pub(crate) fn bridge() -> (Bridge, Bridge) {
    let pipes = Arc::new([Mutex::default(), Mutex::default()]);
    (
        Bridge {
            pipes: pipes.clone(),
            end: 0,
        },
        Bridge { pipes, end: 1 },
    )
}

impl Bridge {
    fn outgoing(&self) -> MutexGuard<'_, Pipe> {
        self.pipes[self.end]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    fn incoming(&self) -> MutexGuard<'_, Pipe> {
        self.pipes[1 - self.end]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the other end has written bytes this one has not read:
    /// `true`, or `false` once it has finished and none are left. A read
    /// tells the same but needs somewhere to put the bytes. It moves no
    /// bytes and takes none of the task's budget, so a read that follows a
    /// `true` may still be pending: see `poll_read`.
    pub(crate) fn poll_readable(&self, cx: &Context<'_>) -> Poll<bool> {
        let mut pipe = self.incoming();
        if pipe.len != 0 {
            Poll::Ready(true)
        } else if pipe.closed {
            Poll::Ready(false)
        } else {
            register(&mut pipe.reader, cx);
            Poll::Pending
        }
    }

    /// Lets both pipes give back the memory they no longer use (see
    /// `Pipe::review`). Returns whether either still holds some.
    pub(crate) fn review(&self) -> bool {
        let outgoing = self.outgoing().review();
        let incoming = self.incoming().review();
        outgoing | incoming
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> [usize; 2] {
        [self.outgoing().capacity(), self.incoming().capacity()]
    }
}

impl Bridge {
    fn read_ready(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut pipe = self.incoming();
        if pipe.len != 0 {
            pipe.read(buf);
            let writer = pipe.writer.take();
            drop(pipe);
            if let Some(writer) = writer {
                writer.wake();
            }
            Poll::Ready(Ok(()))
        } else if pipe.closed {
            Poll::Ready(Ok(()))
        } else {
            register(&mut pipe.reader, cx);
            Poll::Pending
        }
    }

    fn write_ready(&self, cx: &Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut pipe = self.outgoing();
        if pipe.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = pipe.write(data);
        if count == 0 {
            register(&mut pipe.writer, cx);
            return Poll::Pending;
        }
        let reader = pipe.reader.take();
        drop(pipe);
        if let Some(reader) = reader {
            reader.wake();
        }
        Poll::Ready(Ok(count))
    }
}

impl AsyncRead for Bridge {
    /// Pending also when the task has used up its budget, whatever waits in
    /// the pipe. The pipe then holds no waker of this task: tokio wakes the
    /// task itself, which is to poll again.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let coop = ready!(coop::poll_proceed(cx));
        let result = self.read_ready(cx, buf);
        if result.is_ready() {
            coop.made_progress();
        }
        result
    }
}

impl AsyncWrite for Bridge {
    /// Pending also when the task has used up its budget, as `poll_read`.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let coop = ready!(coop::poll_proceed(cx));
        let result = self.write_ready(cx, data);
        if result.is_ready() {
            coop.made_progress();
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wakers = self.outgoing().close();
        wakers.into_iter().flatten().for_each(Waker::wake);
        Poll::Ready(Ok(()))
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let wakers = self.outgoing().close();
        wakers.into_iter().flatten().for_each(Waker::wake);
        let wakers = {
            let mut incoming = self.incoming();
            // Nobody is left to read it.
            incoming.len = 0;
            incoming.close()
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pattern(range: std::ops::Range<usize>) -> Vec<u8> {
        range.map(|at| (at % 251) as u8).collect()
    }

    #[tokio::test]
    async fn bytes_cross_in_order_both_ways_in_writes_and_reads_of_any_size() {
        let (mut near, mut far) = bridge();
        let stream = pattern(0..700_000);
        let sent = stream.clone();
        let writer = tokio::spawn(async move {
            // Sizes that wrap the ring at every offset.
            let mut at = 0;
            for size in (1..).map(|step| (step * 7919) % 90_001 + 1) {
                let end = (at + size).min(sent.len());
                near.write_all(&sent[at..end]).await.unwrap();
                at = end;
                if at == sent.len() {
                    break;
                }
            }
            near.shutdown().await.unwrap();
            let mut answer = Vec::new();
            near.read_to_end(&mut answer).await.unwrap();
            answer
        });
        let mut received = Vec::new();
        let mut chunk = vec![0; 50_000];
        for size in (1..).map(|step| (step * 104_729) % 50_000 + 1) {
            let count = far.read(&mut chunk[..size]).await.unwrap();
            if count == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..count]);
        }
        assert!(received == stream);
        far.write_all(b"done").await.unwrap();
        drop(far);
        assert_eq!(writer.await.unwrap(), b"done");
    }

    #[tokio::test]
    async fn a_task_that_never_waits_on_a_pipe_still_yields() {
        let (mut near, mut far) = bridge();
        let (mut wrote, mut read) = (0, 0);
        // One turn of this task. Each byte is read as soon as it is written,
        // so no pipe is ever full or empty when it is asked.
        let stopped = std::future::poll_fn(|cx| {
            let mut byte = [0];
            while read < 10_000 {
                if Pin::new(&mut near).poll_write(cx, &[7]).is_pending() {
                    return Poll::Ready(true);
                }
                wrote += 1;
                let mut buf = ReadBuf::new(&mut byte);
                if Pin::new(&mut far).poll_read(cx, &mut buf).is_pending() {
                    return Poll::Ready(true);
                }
                read += 1;
            }
            Poll::Ready(false)
        })
        .await;
        assert!(stopped, "the task's budget ends its turn");
        assert!((1..10_000).contains(&read));

        // The turn that ended lost nothing, and the next one goes on.
        tokio::task::yield_now().await;
        let mut byte = [0];
        if wrote > read {
            assert_eq!(far.read(&mut byte).await.unwrap(), 1);
            assert_eq!(byte, [7]);
        }
        near.write_all(&[9]).await.unwrap();
        assert_eq!(far.read(&mut byte).await.unwrap(), 1);
        assert_eq!(byte, [9]);
    }

    #[tokio::test]
    async fn a_direction_holds_its_bound_and_makes_the_writer_wait() {
        let (mut near, mut far) = bridge();
        let data = pattern(0..PIPE_FULL + 1000);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(taken)) = Pin::new(&mut near).poll_write(&mut cx, &data) else {
            panic!("an empty pipe takes bytes");
        };
        assert_eq!(taken, PIPE_FULL);
        assert!(Pin::new(&mut near)
            .poll_write(&mut cx, &data[taken..])
            .is_pending());
        // A read makes room, and wakes the writer.
        let write = tokio::spawn(async move {
            near.write_all(&data[taken..]).await.unwrap();
            near
        });
        let mut received = vec![0; PIPE_FULL + 1000];
        far.read_exact(&mut received).await.unwrap();
        assert!(received == pattern(0..PIPE_FULL + 1000));
        drop(write.await.unwrap());
    }

    #[tokio::test]
    async fn an_end_that_is_dropped_ends_both_directions() {
        let (mut near, mut far) = bridge();
        near.write_all(b"last words").await.unwrap();
        far.write_all(b"never read").await.unwrap();
        drop(near);
        // What was written before the drop is read, then the end.
        let mut read = Vec::new();
        far.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"last words");
        let error = far.write_all(b"more").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        // Neither pipe keeps memory for an end that is gone.
        assert_eq!(far.held(), [0, 0]);

        // A reader that waits is woken by the drop, and so is a writer.
        let (near, mut far) = bridge();
        let reader = tokio::spawn(async move { far.read(&mut [0; 8]).await.unwrap() });
        tokio::task::yield_now().await;
        drop(near);
        assert_eq!(reader.await.unwrap(), 0);
        let (mut near, far) = bridge();
        near.write_all(&vec![0; PIPE_FULL]).await.unwrap();
        let writer = tokio::spawn(async move { near.write_all(b"x").await });
        tokio::task::yield_now().await;
        drop(far);
        assert_eq!(
            writer.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn a_shut_down_direction_ends_after_its_bytes_and_the_other_goes_on() {
        let (mut near, mut far) = bridge();
        near.write_all(b"request").await.unwrap();
        near.shutdown().await.unwrap();
        let cx = Context::from_waker(Waker::noop());
        assert_eq!(far.poll_readable(&cx), Poll::Ready(true));
        let mut read = Vec::new();
        far.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"request");
        assert_eq!(far.poll_readable(&cx), Poll::Ready(false));
        assert!(near.write_all(b"more").await.is_err());
        far.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        near.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");
        assert!(near.poll_readable(&cx).is_pending());
    }

    #[tokio::test]
    async fn a_pipe_holds_memory_only_for_what_passes_through_it() {
        let (mut near, mut far) = bridge();
        assert_eq!(near.held(), [0, 0]);
        let mut buffer = vec![0; PIPE_FULL];

        // A short exchange takes the small storage, in its own direction.
        near.write_all(&pattern(0..300)).await.unwrap();
        assert_eq!(near.held(), [PIPE_SMALL, 0]);
        far.read_exact(&mut buffer[..300]).await.unwrap();
        // The first look sees that bytes passed; the second, that none did.
        assert!(near.review());
        assert_eq!(near.held(), [PIPE_SMALL, 0]);
        assert!(!near.review());
        assert_eq!(near.held(), [0, 0]);

        // More than the small storage holds takes the full one, with what
        // already waits.
        near.write_all(&pattern(0..1500)).await.unwrap();
        assert_eq!(near.held(), [PIPE_SMALL, 0]);
        near.write_all(&pattern(1500..9000)).await.unwrap();
        assert_eq!(near.held(), [PIPE_FULL, 0]);
        far.read_exact(&mut buffer[..9000]).await.unwrap();
        assert!(buffer[..9000] == pattern(0..9000));

        // A pipe that goes on carrying a little is given the small storage
        // again, once it is empty.
        assert!(near.review());
        near.write_all(&pattern(0..100)).await.unwrap();
        assert!(near.review());
        assert_eq!(near.held(), [PIPE_FULL, 0], "bytes wait in it");
        far.read_exact(&mut buffer[..100]).await.unwrap();
        assert_eq!(near.held(), [PIPE_SMALL, 0]);
        // Unless more waits again than the small one is for.
        near.write_all(&pattern(0..9000)).await.unwrap();
        far.read_exact(&mut buffer[..9000]).await.unwrap();
        assert!(near.review());
        near.write_all(&pattern(0..100)).await.unwrap();
        assert!(near.review());
        near.write_all(&pattern(100..5000)).await.unwrap();
        far.read_exact(&mut buffer[..5000]).await.unwrap();
        assert!(buffer[..5000] == pattern(0..5000));
        assert_eq!(near.held(), [PIPE_FULL, 0]);

        // The other direction is the other end's `outgoing`.
        far.write_all(b"answer").await.unwrap();
        assert_eq!(near.held(), [PIPE_FULL, PIPE_SMALL]);
        assert_eq!(far.held(), [PIPE_SMALL, PIPE_FULL]);
    }
}
