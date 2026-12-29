use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};

use bytes::{Buf, Bytes};
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, TryAcquireError};
use tokio::time::{sleep_until, timeout_at, Instant, Sleep};
use xray_proxy::hysteria::{
    decode_tcp_response, encode_tcp_request, TcpRequest, WireError, MAX_MESSAGE_LENGTH,
    MAX_PADDING_LENGTH,
};
use xray_routing::{Network, Target};

use super::client::{random_padding, Shared};
use super::{HysteriaClient, HysteriaError};
use crate::stream::QUIC_SEND_WINDOW_SAMPLE_BYTES;
use crate::TransportStream;

const RESPONSE_HEADER_LIMIT: usize = 1 + 8 + MAX_MESSAGE_LENGTH + 8 + MAX_PADDING_LENGTH;

struct PendingStream {
    streams: Option<(SendStream, RecvStream)>,
}
impl Drop for PendingStream {
    fn drop(&mut self) {
        if let Some((send, recv)) = &mut self.streams {
            let _ = send.reset(VarInt::from_u32(0));
            let _ = recv.stop(VarInt::from_u32(0));
        }
    }
}

/// The server's answer to the TCP request, while it is not complete.
struct PendingResponse {
    received: Vec<u8>,
    deadline: Pin<Box<Sleep>>,
    // A write that waits for credit: resetting the stream wakes nobody.
    writer: Option<Waker>,
}

impl PendingResponse {
    /// Reads the response header and returns the application bytes that came
    /// with it.
    fn poll(
        &mut self,
        recv: &mut RecvStream,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Bytes, HysteriaError>> {
        loop {
            match decode_tcp_response(&self.received) {
                Ok((response, _)) if response.status != 0 => {
                    return Poll::Ready(Err(HysteriaError::TcpRejected));
                }
                Ok((_, consumed)) => {
                    return Poll::Ready(Ok(Bytes::copy_from_slice(&self.received[consumed..])));
                }
                Err(WireError::Incomplete) if self.received.len() < RESPONSE_HEADER_LIMIT => {}
                Err(_) => return Poll::Ready(Err(HysteriaError::TcpResponse)),
            }
            let mut chunk = [0u8; 1024];
            let mut chunk = ReadBuf::new(&mut chunk);
            match AsyncRead::poll_read(Pin::new(&mut *recv), cx, &mut chunk) {
                Poll::Ready(Ok(())) if chunk.filled().is_empty() => {
                    return Poll::Ready(Err(HysteriaError::TcpResponse));
                }
                Poll::Ready(Ok(())) => self.received.extend_from_slice(chunk.filled()),
                Poll::Ready(Err(_)) => return Poll::Ready(Err(HysteriaError::Stream)),
                Poll::Pending => {
                    ready!(self.deadline.as_mut().poll(cx));
                    return Poll::Ready(Err(HysteriaError::Timeout));
                }
            }
        }
    }
}

enum Response {
    Pending(PendingResponse),
    Accepted,
    Failed(HysteriaError),
}

/// A TCP stream through the server. It takes the application's bytes as soon
/// as the request is written, as Xray-core's client does, so they do not wait
/// a round trip for the server's response. The first read waits for that
/// response, within the operation timeout; a refusal, a malformed response or
/// the timeout fails that read and everything after it with an
/// [`io::Error`] around the [`HysteriaError`].
pub struct HysteriaTcpStream {
    send: SendStream,
    recv: RecvStream,
    response: Response,
    prefix: Bytes,
    send_finished: bool,
    bytes_since_window_sample: usize,
    _connection: Arc<Shared>,
    _slot: OwnedSemaphorePermit,
}

impl HysteriaClient {
    /// Opens a stream and writes the request for `target`. The server has not
    /// answered it yet: see [`HysteriaTcpStream`].
    pub async fn open_tcp(&self, target: &Target) -> Result<HysteriaTcpStream, HysteriaError> {
        let address = super::address(target, Network::Tcp)?;
        if !self.is_live() {
            return Err(HysteriaError::Closed);
        }
        let slot = Arc::clone(&self.shared.tcp_slots)
            .try_acquire_owned()
            .map_err(|error| match error {
                TryAcquireError::Closed => HysteriaError::Closed,
                TryAcquireError::NoPermits => HysteriaError::SessionLimit,
            })?;
        let deadline = Instant::now() + self.shared.limits.operation_timeout;
        timeout_at(deadline, async {
            let streams = self
                .shared
                .connection()?
                .open_bi()
                .await
                .map_err(|_| HysteriaError::Stream)?;
            let mut pending = PendingStream {
                streams: Some(streams),
            };
            let (send, _) = pending.streams.as_mut().expect("opened stream");
            let padding = random_padding(64, 512);
            let request = encode_tcp_request(&TcpRequest {
                address: &address,
                padding: padding.as_bytes(),
            })
            .map_err(|_| HysteriaError::Target)?;
            send.write_all(&request)
                .await
                .map_err(|_| HysteriaError::Stream)?;
            let (send, recv) = pending.streams.take().expect("opened stream");
            Ok(HysteriaTcpStream {
                send,
                recv,
                response: Response::Pending(PendingResponse {
                    received: Vec::new(),
                    deadline: Box::pin(sleep_until(deadline)),
                    writer: None,
                }),
                prefix: Bytes::new(),
                send_finished: false,
                bytes_since_window_sample: 0,
                _connection: Arc::clone(&self.shared),
                _slot: slot,
            })
        })
        .await
        .map_err(|_| HysteriaError::Timeout)?
    }
}

impl HysteriaTcpStream {
    fn check_response(&self) -> io::Result<()> {
        match self.response {
            Response::Failed(error) => Err(response_error(error)),
            _ => Ok(()),
        }
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let pending = match &mut self.response {
            Response::Accepted => return Poll::Ready(Ok(())),
            Response::Failed(error) => return Poll::Ready(Err(response_error(*error))),
            Response::Pending(pending) => pending,
        };
        match ready!(pending.poll(&mut self.recv, cx)) {
            Ok(prefix) => {
                self.prefix = prefix;
                self.response = Response::Accepted;
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                if let Some(writer) = pending.writer.take() {
                    writer.wake();
                }
                let _ = self.send.reset(VarInt::from_u32(0));
                let _ = self.recv.stop(VarInt::from_u32(0));
                self.response = Response::Failed(error);
                Poll::Ready(Err(response_error(error)))
            }
        }
    }
}

impl AsyncRead for HysteriaTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        if !this.prefix.is_empty() {
            let count = output.remaining().min(this.prefix.len());
            output.put_slice(&this.prefix[..count]);
            this.prefix.advance(count);
            if this.prefix.is_empty() {
                this.prefix = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        redact_io(AsyncRead::poll_read(Pin::new(&mut this.recv), cx, output))
    }
}

impl AsyncWrite for HysteriaTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_response()?;
        let result = redact_io(AsyncWrite::poll_write(Pin::new(&mut this.send), cx, input));
        if let (Poll::Pending, Response::Pending(pending)) = (&result, &mut this.response) {
            pending.writer = Some(cx.waker().clone());
        }
        if let Poll::Ready(Ok(written)) = result {
            this.bytes_since_window_sample += written;
            if this.bytes_since_window_sample >= QUIC_SEND_WINDOW_SAMPLE_BYTES {
                this.bytes_since_window_sample = 0;
                this._connection.track_send_window();
            }
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_response()?;
        redact_io(AsyncWrite::poll_flush(Pin::new(&mut this.send), cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_response()?;
        let result = redact_io(AsyncWrite::poll_shutdown(Pin::new(&mut this.send), cx));
        if matches!(result, Poll::Ready(Ok(()))) {
            this.send_finished = true;
        }
        result
    }
}

impl TransportStream for HysteriaTcpStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl Drop for HysteriaTcpStream {
    fn drop(&mut self) {
        if !self.send_finished {
            let _ = self.send.reset(VarInt::from_u32(0));
        }
        let _ = self.recv.stop(VarInt::from_u32(0));
    }
}

fn redact_io<T>(result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) => {
            Poll::Ready(Err(io::Error::new(error.kind(), "Hysteria stream failed")))
        }
        other => other,
    }
}

fn response_error(error: HysteriaError) -> io::Error {
    let kind = match error {
        HysteriaError::TcpRejected => io::ErrorKind::ConnectionRefused,
        HysteriaError::TcpResponse => io::ErrorKind::InvalidData,
        HysteriaError::Timeout => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::ConnectionReset,
    };
    io::Error::new(kind, error)
}
