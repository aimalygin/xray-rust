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
        Arc,
    },
    task::{ready, Context, Poll},
};

/// A socket over `client` whose packets report `peer` as their source, the
/// address the carrier above it expects.
pub(crate) fn socket(client: Arc<XicmpClient>, peer: SocketAddr) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(XicmpSocket {
        client,
        peer,
        blocked: AtomicBool::new(false),
    })
}

struct XicmpSocket {
    client: Arc<XicmpClient>,
    peer: SocketAddr,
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
            Box::pin(async move { client.writable().await })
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
        self.client
            .try_send(transmit.contents)
            .inspect_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    self.blocked.store(true, Ordering::Relaxed);
                }
            })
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
