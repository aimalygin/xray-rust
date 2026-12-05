//! The pipe between a packet-up flow's writer and the worker that sends what
//! was written as POSTs.
//!
//! Xray-core's is `pipe.New(pipe.WithSizeLimit(..))`
//! (`transport/internet/splithttp/dialer.go`): writes gather in a
//! `MultiBuffer` of pooled 8 KiB buffers and the uploader's `ReadMultiBuffer`
//! takes all of it, leaving the pipe with nothing (`transport/pipe/impl.go`).
//! This one does the same with a vector. [`PacketPipeReader::take`] moves the
//! bytes written since the last POST out as the next POST's body, so they are
//! copied once, from the writer, and the pipe owns no buffer until the next
//! write. HTTP/1.1, which sends one POST at a time and gets its body back,
//! returns it with [`PacketPipeReader::recycle`] for the body after the next;
//! the pipe drops it as soon as the worker finds nothing to send.
//!
//! It replaces `tokio::io::duplex`, whose buffer grows to the pipe's capacity
//! under an upload and is freed only with the flow: `scMaxEachPostBytes`,
//! 1,000,000 bytes by default, for every flow that has ever sent a burst. The
//! worker also copied each POST out of it into a second buffer.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll, Waker};

use tokio::io::AsyncWrite;
use tokio::task::coop;

/// The smallest allocation of a POST body, the size of the buffers Xray-core's
/// pipe is made of. A body is allocated at the length of the one before it,
/// since the POSTs of an upload are alike, and one that fills doubles, up to
/// the pipe's capacity: it costs what it carries rather than
/// `scMaxEachPostBytes`, and a steady upload allocates each body once.
pub(super) const FIRST_BODY_BYTES: usize = 8 * 1024;

/// A pipe that holds at most `capacity` bytes, and at least one.
pub(super) fn packet_pipe(capacity: usize) -> (PacketPipeWriter, PacketPipeReader) {
    let shared = Arc::new(Mutex::new(State {
        body: Vec::new(),
        spare: Vec::new(),
        last_body_len: 0,
        capacity: capacity.max(1),
        writer_closed: false,
        reader_closed: false,
        reader: None,
        writer: None,
    }));
    (
        PacketPipeWriter {
            shared: Arc::clone(&shared),
        },
        PacketPipeReader { shared },
    )
}

struct State {
    /// What has been written and not taken. Unallocated while empty.
    body: Vec<u8>,
    /// The emptied buffer of a body that has been sent, for the next body.
    /// Kept only while the flow keeps writing.
    spare: Vec<u8>,
    /// The length of the body taken last, which sizes the next one.
    last_body_len: usize,
    capacity: usize,
    /// The writer was shut down or dropped: what is left is the end.
    writer_closed: bool,
    /// The reader was dropped: nothing written from now on would be sent.
    reader_closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    /// Makes room for `additional` more bytes, which fit the capacity.
    fn reserve(&mut self, additional: usize) -> io::Result<()> {
        let needed = self.body.len() + additional;
        if needed <= self.body.capacity() {
            return Ok(());
        }
        let target = if self.body.capacity() == 0 {
            let spare = std::mem::take(&mut self.spare);
            if spare.capacity() >= needed {
                self.body = spare;
                return Ok(());
            }
            needed.max(self.last_body_len).max(FIRST_BODY_BYTES)
        } else {
            needed.max(self.body.capacity().saturating_mul(2))
        }
        .min(self.capacity);
        self.body
            .try_reserve_exact(target - self.body.len())
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))
    }
}

fn lock(shared: &Mutex<State>) -> MutexGuard<'_, State> {
    // The state is plain data and every update leaves it consistent.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn remember(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(current) if current.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

/// The flow's side: accepts bytes while fewer than the capacity are waiting.
pub(super) struct PacketPipeWriter {
    shared: Arc<Mutex<State>>,
}

impl PacketPipeWriter {
    fn close(&self) {
        let reader = {
            let mut state = lock(&self.shared);
            state.writer_closed = true;
            state.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl AsyncWrite for PacketPipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        // As `tokio::io::duplex` does: a flow that never finds the pipe full
        // still yields to the tasks it shares a thread with.
        let coop = ready!(coop::poll_proceed(cx));
        let mut state = lock(&self.shared);
        if state.writer_closed || state.reader_closed {
            coop.made_progress();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let accepted = input.len().min(state.capacity - state.body.len());
        if accepted == 0 {
            if input.is_empty() {
                coop.made_progress();
                return Poll::Ready(Ok(0));
            }
            remember(&mut state.writer, cx.waker());
            return Poll::Pending;
        }
        coop.made_progress();
        if let Err(error) = state.reserve(accepted) {
            return Poll::Ready(Err(error));
        }
        state.body.extend_from_slice(&input[..accepted]);
        let reader = state.reader.take();
        drop(state);
        if let Some(reader) = reader {
            reader.wake();
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for PacketPipeWriter {
    fn drop(&mut self) {
        self.close();
    }
}

/// The worker's side.
pub(super) struct PacketPipeReader {
    shared: Arc<Mutex<State>>,
}

impl PacketPipeReader {
    /// Everything written since the last call, at most the pipe's capacity,
    /// once there is something; `None` once the writer has closed and nothing
    /// is left.
    ///
    /// It is pending only while the pipe is empty and takes nothing until it
    /// returns, so dropping the future loses no input.
    pub(super) async fn take(&mut self) -> Option<Vec<u8>> {
        poll_fn(|cx| self.poll_take(cx)).await
    }

    /// Gives back the buffer of a body that has been sent. It becomes the
    /// next body's, so an upload that keeps the pipe busy alternates between
    /// two buffers instead of allocating one for every POST; the worker's
    /// next [`Self::take`] that finds the pipe empty frees it.
    pub(super) fn recycle(&mut self, mut spent: Vec<u8>) {
        spent.clear();
        let replaced = std::mem::replace(&mut lock(&self.shared).spare, spent);
        drop(replaced);
    }

    fn poll_take(&mut self, cx: &mut Context<'_>) -> Poll<Option<Vec<u8>>> {
        let coop = ready!(coop::poll_proceed(cx));
        let mut state = lock(&self.shared);
        if state.body.is_empty() {
            // Nothing to send: the flow is idle or over, and holds no buffer.
            let spare = std::mem::take(&mut state.spare);
            let closed = state.writer_closed;
            if !closed {
                remember(&mut state.reader, cx.waker());
            }
            drop(state);
            drop(spare);
            if closed {
                coop.made_progress();
                return Poll::Ready(None);
            }
            return Poll::Pending;
        }
        coop.made_progress();
        let body = std::mem::take(&mut state.body);
        state.last_body_len = body.len();
        let writer = state.writer.take();
        drop(state);
        if let Some(writer) = writer {
            writer.wake();
        }
        Poll::Ready(Some(body))
    }
}

impl Drop for PacketPipeReader {
    fn drop(&mut self) {
        let (unsent, spare, writer) = {
            let mut state = lock(&self.shared);
            state.reader_closed = true;
            (
                std::mem::take(&mut state.body),
                std::mem::take(&mut state.spare),
                state.writer.take(),
            )
        };
        drop((unsent, spare));
        if let Some(writer) = writer {
            writer.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use tokio::io::AsyncWriteExt;

    use super::*;

    const CEILING: usize = 1_000_000;

    fn held(reader: &PacketPipeReader) -> usize {
        let state = lock(&reader.shared);
        state.body.capacity() + state.spare.capacity()
    }

    #[tokio::test]
    async fn a_body_costs_what_it_carries_and_the_pipe_keeps_nothing() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        assert_eq!(held(&reader), 0, "an unused pipe owns no buffer");

        writer.write_all(b"vless-header").await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, b"vless-header");
        assert_eq!(body.capacity(), FIRST_BODY_BYTES);
        assert_eq!(held(&reader), 0);

        // A body that fills doubles.
        let burst = vec![0x42_u8; FIRST_BODY_BYTES + 1];
        writer.write_all(&burst[..FIRST_BODY_BYTES]).await.unwrap();
        writer.write_all(&burst[FIRST_BODY_BYTES..]).await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, burst);
        assert_eq!(body.capacity(), 2 * FIRST_BODY_BYTES);

        // A write past the next doubling is allocated once, at its size.
        let burst = vec![0x42_u8; 16 * FIRST_BODY_BYTES + 1];
        writer.write_all(&burst).await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body.capacity(), burst.len());
        assert_eq!(held(&reader), 0);

        // The next body starts at that length, so an upload of like POSTs
        // allocates each once, and the one after a small body is small again.
        writer.write_all(b"tail").await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, b"tail");
        assert_eq!(body.capacity(), burst.len());
        writer.write_all(b"idle").await.unwrap();
        assert_eq!(reader.take().await.unwrap().capacity(), FIRST_BODY_BYTES);
        assert_eq!(held(&reader), 0);
    }

    #[tokio::test]
    async fn a_full_post_is_the_ceiling_and_is_handed_over_without_a_copy() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        let burst = vec![0x42_u8; CEILING + 4096];

        // The pipe takes the ceiling and makes the writer wait for the rest.
        let mut written = 0;
        while let Some(accepted) = writer.write(&burst[written..]).now_or_never() {
            written += accepted.unwrap();
        }
        assert_eq!(written, CEILING);
        let allocation = lock(&reader.shared).body.as_ptr();

        let body = reader.take().await.unwrap();
        assert_eq!(body.len(), CEILING);
        assert_eq!(body.capacity(), CEILING, "growth stops at the ceiling");
        assert_eq!(body.as_ptr(), allocation);
        assert_eq!(
            held(&reader),
            0,
            "a flow that sent a burst keeps none of it"
        );

        writer.write_all(&burst[written..]).await.unwrap();
        assert_eq!(reader.take().await.unwrap().len(), 4096);
    }

    #[tokio::test]
    async fn a_recycled_buffer_carries_the_body_after_next_and_an_idle_flow_drops_it() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        let post = vec![0x42_u8; CEILING];

        // A busy upload: the next body is gathering while one is being sent.
        writer.write_all(&post).await.unwrap();
        let first = reader.take().await.unwrap();
        let first_buffer = first.as_ptr();
        writer.write_all(&post).await.unwrap();
        reader.recycle(first);
        let second = reader.take().await.unwrap();
        assert_ne!(second.as_ptr(), first_buffer);
        writer.write_all(b"tail").await.unwrap();
        let third = reader.take().await.unwrap();
        assert_eq!(third, b"tail");
        assert_eq!(third.as_ptr(), first_buffer, "no allocation for this body");
        assert_eq!(held(&reader), 0);

        // The flow has nothing more to send: the buffer is freed, not kept.
        reader.recycle(third);
        assert_eq!(held(&reader), CEILING);
        assert!(reader.take().now_or_never().is_none());
        assert_eq!(held(&reader), 0);
        drop(second);
    }

    #[tokio::test]
    async fn a_waiting_writer_resumes_when_the_worker_takes_the_body() {
        let (mut writer, mut reader) = packet_pipe(4);
        writer.write_all(b"full").await.unwrap();
        let blocked = tokio::spawn(async move {
            writer.write_all(b"next").await.unwrap();
            writer
        });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());

        assert_eq!(reader.take().await.unwrap(), b"full");
        let _writer = blocked.await.unwrap();
        assert_eq!(reader.take().await.unwrap(), b"next");
    }

    #[tokio::test]
    async fn a_waiting_take_is_empty_handed_and_loses_nothing_when_dropped() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        assert!(reader.take().now_or_never().is_none());
        assert_eq!(held(&reader), 0);

        let waiting = tokio::spawn(async move {
            let body = reader.take().await;
            (reader, body)
        });
        tokio::task::yield_now().await;
        writer.write_all(b"late").await.unwrap();
        let (mut reader, body) = waiting.await.unwrap();
        assert_eq!(body.unwrap(), b"late");

        writer.write_all(b"kept").await.unwrap();
        assert_eq!(reader.take().await.unwrap(), b"kept");
    }

    #[tokio::test]
    async fn shutdown_and_drop_end_the_pipe_after_what_was_written() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        writer.write_all(b"last").await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            writer.write(b"more").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(reader.take().await.unwrap(), b"last");
        assert_eq!(reader.take().await, None);

        let (writer, mut reader) = packet_pipe(CEILING);
        let waiting = tokio::spawn(async move { reader.take().await });
        tokio::task::yield_now().await;
        drop(writer);
        assert_eq!(waiting.await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_dropped_worker_fails_the_writer_and_frees_what_was_unsent() {
        let (mut writer, reader) = packet_pipe(4);
        writer.write_all(b"full").await.unwrap();
        let shared = Arc::clone(&reader.shared);
        let blocked = tokio::spawn(async move { writer.write(b"next").await });
        tokio::task::yield_now().await;

        drop(reader);
        assert_eq!(lock(&shared).body.capacity(), 0);
        assert_eq!(
            blocked.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
