//! The xicmp client as a QUIC carrier's socket: Hysteria and XHTTP over
//! HTTP/3.
//!
//! quic-go sees a masked conn whose don't-fragment bit it cannot set, so
//! its path MTU discovery stays off; the socket reports that datagrams may
//! fragment, which keeps Quinn's off too, and an echo carries at most 4080
//! bytes of packet.
use super::XicmpClient;
use quinn::{udp, AsyncUdpSocket, UdpPoller};
use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};

/// How often a socket that loses packets to failed sends says so.
const LOSS_WARNING_PERIOD: Duration = Duration::from_secs(60);

/// The pause before a retry on a socket that reports room and has none.
const FULL_SOCKET_PAUSE: Duration = Duration::from_millis(1);

/// What a send that fails outright, not for want of room, is to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailedSend {
    /// The packet is lost, as Quinn's own UDP sockets have it. A Quinn
    /// connection whose socket reports an error stops being driven, and
    /// while more than one handle to it is held nothing closes it: it looks
    /// live, and everything opened on it waits. A phone between two networks
    /// has no route for a moment, and a full interface queue fails a send
    /// too. When sends keep failing, the connection's own idle timeout ends
    /// it.
    Loss,
    /// The caller gets the error, as a plain UDP flow's socket gives it.
    Error,
}

/// A socket over `client` whose packets report `peer` as their source, the
/// address the carrier above it expects.
pub(crate) fn socket(
    client: Arc<XicmpClient>,
    peer: SocketAddr,
    failed_send: FailedSend,
) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(XicmpSocket {
        client,
        peer,
        failed_send,
        last_warning: Mutex::new(None),
        blocked: AtomicBool::new(false),
    })
}

struct XicmpSocket {
    client: Arc<XicmpClient>,
    peer: SocketAddr,
    failed_send: FailedSend,
    last_warning: Mutex<Option<Instant>>,
    /// Only a readiness hint. A racing sender can always fill the socket
    /// again between a ready poll and the next send.
    blocked: AtomicBool,
}

impl fmt::Debug for XicmpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XicmpQuicSocket")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl XicmpSocket {
    fn warn_of_loss(&self, error: &io::Error) {
        let now = Instant::now();
        let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|last| now.saturating_duration_since(last) >= LOSS_WARNING_PERIOD) {
            tracing::warn!(%error, peer = %self.peer, "xicmp QUIC send failed");
            *last = Some(now);
        }
    }
}

/// Waits until a socket whose send had no room may take another.
///
/// Such a send clears Tokio's readiness, and the wait ends with the next
/// event. But once epoll has reported an error on a socket, as it does for an
/// ICMP error that came back before the next send, Tokio holds the socket
/// writable for good. The wait then ends at once, and Quinn, which sends again
/// right after it, would go round without yielding until the system drained
/// the socket.
async fn wait_for_room(client: Arc<XicmpClient>) -> io::Result<()> {
    let mut writable = std::pin::pin!(client.writable());
    let first = std::future::poll_fn(|cx| Poll::Ready(writable.as_mut().poll(cx))).await;
    match first {
        Poll::Ready(result) => {
            tokio::time::sleep(FULL_SOCKET_PAUSE).await;
            result
        }
        Poll::Pending => writable.await,
    }
}

type WriteReady = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct Writable {
    socket: Arc<XicmpSocket>,
    pending: Option<WriteReady>,
}

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XicmpWritable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Quinn polls before every transmit. Until a send actually blocks,
        // allow it through without creating a future or cloning an Arc.
        if !this.socket.blocked.load(Ordering::Relaxed) {
            this.pending = None;
            return Poll::Ready(Ok(()));
        }
        let pending = this.pending.get_or_insert_with(|| {
            let client = this.socket.client.clone();
            Box::pin(wait_for_room(client))
        });
        let result = ready!(pending.as_mut().poll(cx));
        this.pending = None;
        this.socket.blocked.store(false, Ordering::Relaxed);
        Poll::Ready(result)
    }
}

impl AsyncUdpSocket for XicmpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: self,
            pending: None,
        })
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        if transmit
            .segment_size
            .is_some_and(|size| transmit.contents.len() > size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xicmp sends one packet at a time",
            ));
        }
        match self.client.try_send(transmit.contents) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.blocked.store(true, Ordering::Relaxed);
                Err(error)
            }
            Err(error) if self.failed_send == FailedSend::Loss => {
                self.warn_of_loss(&error);
                Ok(())
            }
            result => result,
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let slots = bufs.len().min(meta.len());
        let mut count = 0;
        let mut next = match self.client.poll_recv(cx) {
            Poll::Ready(Some(packet)) => Some(packet),
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the xicmp client stopped",
                )))
            }
            Poll::Pending => return Poll::Pending,
        };
        while let Some(packet) = next.take() {
            // One longer than Quinn's buffer is dropped, as a truncated
            // datagram would be.
            if packet.data.len() <= bufs[count].len() {
                bufs[count][..packet.data.len()].copy_from_slice(&packet.data);
                meta[count] = udp::RecvMeta {
                    addr: self.peer,
                    len: packet.data.len(),
                    stride: packet.data.len().max(1),
                    ecn: None,
                    dst_ip: None,
                };
                count += 1;
            }
            if count < slots {
                next = self.client.try_recv();
            }
        }
        if count == 0 {
            // Everything ready was dropped; wait for more.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.peer.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        })
    }

    fn may_fragment(&self) -> bool {
        true
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests;
