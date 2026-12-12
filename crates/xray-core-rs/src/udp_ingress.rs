//! A UDP flow's datagram channel, with the datagrams that sniffing read
//! ahead put back in front.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{mpsc, watch};
use xray_config::InboundSniffingConfig;
use xray_routing::Target;

use crate::sniffing::{Sniffed, UdpSniffProgress, UdpSniffer, QUIC_MAX_CRYPTO_STREAM_SIZE};

/// Xray-core waits at most 200 ms in total for the rest of a ClientHello.
const SNIFF_WAIT: Duration = Duration::from_millis(200);

/// The payload bytes waiting in one flow's datagram queue, and in the queues
/// of every flow of the same runtime.
#[derive(Debug)]
pub(crate) struct QueuedBytes {
    flow: AtomicUsize,
    total: Arc<AtomicUsize>,
}

impl QueuedBytes {
    pub(crate) fn new(total: Arc<AtomicUsize>) -> Self {
        Self {
            flow: AtomicUsize::new(0),
            total,
        }
    }

    /// Bytes this flow's queue holds.
    pub(crate) fn flow(&self) -> usize {
        self.flow.load(Ordering::Acquire)
    }

    /// Bytes the queues of all flows hold.
    pub(crate) fn total(&self) -> usize {
        self.total.load(Ordering::Acquire)
    }

    fn add(&self, bytes: usize) {
        self.flow.fetch_add(bytes, Ordering::AcqRel);
        self.total.fetch_add(bytes, Ordering::AcqRel);
    }

    fn release(&self, bytes: usize) {
        self.flow.fetch_sub(bytes, Ordering::AcqRel);
        self.total.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// A datagram in a flow's queue. Its bytes count in [`QueuedBytes`] until it
/// is taken out of the queue, or dropped with it.
#[derive(Debug)]
pub(crate) struct QueuedDatagram {
    payload: Bytes,
    len: u32,
    kind: DatagramKind,
    queued: Arc<QueuedBytes>,
}

/// What a queued datagram carries. Only a full-cone leg gets the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatagramKind {
    /// A datagram to the flow's own destination.
    Own,
    /// A datagram to a destination that joined the leg: its address, as
    /// [`put_addr`] writes it, the generation it was registered under, and
    /// then the payload.
    To,
}

/// One item of a full-cone leg's queue.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ingress {
    Own(Bytes),
    /// A datagram to the joined destination the app knows by this address,
    /// registered under this generation.
    To(SocketAddr, u64, Bytes),
}

impl QueuedDatagram {
    pub(crate) fn new(payload: Bytes, queued: Arc<QueuedBytes>) -> Self {
        Self::with_kind(payload, DatagramKind::Own, queued)
    }

    /// A datagram to `original`, registered under `generation`, on the leg
    /// whose queue `queued` counts: one copy of `payload` behind the address
    /// and the generation.
    pub(crate) fn to(
        original: SocketAddr,
        generation: u64,
        payload: &[u8],
        queued: Arc<QueuedBytes>,
    ) -> Self {
        let mut bytes = BytesMut::with_capacity(joined_datagram_len(original, payload.len()));
        put_addr(&mut bytes, original);
        bytes.extend_from_slice(&generation.to_be_bytes());
        bytes.extend_from_slice(payload);
        debug_assert_eq!(bytes.len(), joined_datagram_len(original, payload.len()));
        Self::with_kind(bytes.freeze(), DatagramKind::To, queued)
    }

    fn with_kind(payload: Bytes, kind: DatagramKind, queued: Arc<QueuedBytes>) -> Self {
        // A datagram is under 64 KiB.
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        queued.add(len as usize);
        Self {
            payload,
            len,
            kind,
            queued,
        }
    }

    pub(crate) fn into_payload(mut self) -> Bytes {
        std::mem::take(&mut self.payload)
    }

    fn into_ingress(mut self) -> Option<Ingress> {
        let payload = std::mem::take(&mut self.payload);
        match self.kind {
            DatagramKind::Own => Some(Ingress::Own(payload)),
            DatagramKind::To => {
                let (original, rest) = take_addr(&payload)?;
                let (generation, rest) = rest.split_first_chunk::<8>()?;
                let offset = payload.len() - rest.len();
                Some(Ingress::To(
                    original,
                    u64::from_be_bytes(*generation),
                    payload.slice(offset..),
                ))
            }
        }
    }
}

impl Drop for QueuedDatagram {
    fn drop(&mut self) {
        self.queued.release(self.len as usize);
    }
}

/// Bytes one datagram to a joined destination occupies in the leg's queue:
/// the address [`put_addr`] writes, the generation, and the payload.
pub(crate) fn joined_datagram_len(original: SocketAddr, payload_len: usize) -> usize {
    let address = match original {
        SocketAddr::V4(_) => 1 + 4 + 2,
        SocketAddr::V6(_) => 1 + 16 + 2,
    };
    address + std::mem::size_of::<u64>() + payload_len
}

/// Writes `addr` as a family byte, the address and the port.
fn put_addr(bytes: &mut BytesMut, addr: SocketAddr) {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            bytes.extend_from_slice(&[4]);
            bytes.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            bytes.extend_from_slice(&[6]);
            bytes.extend_from_slice(&ip.octets());
        }
    }
    bytes.extend_from_slice(&addr.port().to_be_bytes());
}

/// Reads an address [`put_addr`] wrote, and what follows it.
fn take_addr(bytes: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&family, rest) = bytes.split_first()?;
    let (ip, rest) = match family {
        4 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (std::net::IpAddr::from(*ip), rest)
        }
        6 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (std::net::IpAddr::from(*ip), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), rest))
}

#[derive(Debug)]
enum DatagramQueue {
    Plain(mpsc::Receiver<Bytes>),
    Counted(mpsc::Receiver<QueuedDatagram>),
}

impl DatagramQueue {
    /// The next datagram to the flow's own destination; a queue that is
    /// not a full-cone leg's holds no other.
    async fn recv(&mut self) -> Option<Bytes> {
        match self {
            Self::Plain(rx) => rx.recv().await,
            Self::Counted(rx) => loop {
                let datagram = rx.recv().await?;
                if datagram.kind == DatagramKind::Own {
                    return Some(datagram.into_payload());
                }
            },
        }
    }

    async fn recv_tagged(&mut self) -> Option<Ingress> {
        match self {
            Self::Plain(rx) => rx.recv().await.map(Ingress::Own),
            Self::Counted(rx) => loop {
                if let Some(ingress) = rx.recv().await?.into_ingress() {
                    return Some(ingress);
                }
            },
        }
    }
}

/// The datagrams of one UDP flow after its first.
#[derive(Debug)]
pub(crate) struct UdpIngress {
    replay: VecDeque<Bytes>,
    rx: DatagramQueue,
}

impl From<mpsc::Receiver<Bytes>> for UdpIngress {
    fn from(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            replay: VecDeque::new(),
            rx: DatagramQueue::Plain(rx),
        }
    }
}

impl From<mpsc::Receiver<QueuedDatagram>> for UdpIngress {
    fn from(rx: mpsc::Receiver<QueuedDatagram>) -> Self {
        Self {
            replay: VecDeque::new(),
            rx: DatagramQueue::Counted(rx),
        }
    }
}

impl UdpIngress {
    /// Cancel-safe like [`mpsc::Receiver::recv`]: a replayed datagram is taken
    /// only when the future completes.
    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        match self.replay.pop_front() {
            Some(datagram) => Some(datagram),
            None => self.rx.recv().await,
        }
    }

    /// Filters the queue of a TUN destination before a relay takes it. The
    /// caller owns the only producer while this runs. Rotate the original
    /// counted items to preserve ordering, capacity, and their byte charges.
    pub(crate) fn retain_tun_payloads(
        &mut self,
        tx: &mpsc::Sender<QueuedDatagram>,
        mut keep: impl FnMut(&Bytes) -> bool,
    ) {
        self.replay.retain(&mut keep);
        let DatagramQueue::Counted(rx) = &mut self.rx else {
            unreachable!("TUN destinations have counted queues")
        };
        for _ in 0..rx.len() {
            let datagram = rx.try_recv().expect("queued TUN datagram");
            if keep(&datagram.payload) {
                tx.try_send(datagram).expect("space freed by dequeue");
            }
        }
    }

    /// Takes every datagram already here, in order, without waiting: what a
    /// flow holds when it joins a full-cone leg.
    pub(crate) fn drain_ready(&mut self, mut take: impl FnMut(Bytes)) {
        for datagram in self.replay.drain(..) {
            take(datagram);
        }
        match &mut self.rx {
            DatagramQueue::Plain(rx) => {
                while let Ok(datagram) = rx.try_recv() {
                    take(datagram);
                }
            }
            DatagramQueue::Counted(rx) => {
                while let Ok(datagram) = rx.try_recv() {
                    if datagram.kind == DatagramKind::Own {
                        take(datagram.into_payload());
                    }
                }
            }
        }
    }

    /// [`Self::recv`] for a full-cone leg, whose queue also carries the
    /// datagrams of the destinations that join it. Cancel-safe
    /// the same way.
    pub(crate) async fn recv_tagged(&mut self) -> Option<Ingress> {
        match self.replay.pop_front() {
            Some(datagram) => Some(Ingress::Own(datagram)),
            None => self.rx.recv_tagged().await,
        }
    }
}

/// Sniffs a UDP flow from its first datagram, reading later ones while a QUIC
/// ClientHello continues across datagrams.
///
/// Like Xray-core, it waits at most [`SNIFF_WAIT`] in total and buffers at
/// most as many bytes as a reassembled ClientHello may hold. Shutdown, a
/// closed channel or either limit ends the wait with nothing named. Every
/// datagram read here is replayed, in order, by the returned ingress.
pub(crate) async fn sniff_udp_flow(
    config: &InboundSniffingConfig,
    original: &Target,
    first: &[u8],
    rx: impl Into<UdpIngress>,
    shutdown: &mut watch::Receiver<bool>,
) -> (Option<Sniffed>, UdpIngress) {
    let mut ingress = rx.into();
    let mut sniffer = UdpSniffer::new(config, original);
    let deadline = tokio::time::Instant::now() + SNIFF_WAIT;
    let mut buffered = first.len();
    let mut progress = sniffer.feed(first);
    while matches!(progress, UdpSniffProgress::NeedMore) && buffered < QUIC_MAX_CRYPTO_STREAM_SIZE {
        let next = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            next = tokio::time::timeout_at(deadline, ingress.rx.recv()) => next,
        };
        let Ok(Some(datagram)) = next else {
            break;
        };
        buffered += datagram.len();
        progress = sniffer.feed(&datagram);
        ingress.replay.push_back(datagram);
    }
    let sniffed = match progress {
        UdpSniffProgress::Done(sniffed) => sniffed,
        UdpSniffProgress::NeedMore => None,
    };
    (sniffed, ingress)
}

#[cfg(test)]
mod tests {
    use xray_config::SniffingDestination;
    use xray_routing::{Network, TargetAddr};

    use super::*;

    fn config() -> InboundSniffingConfig {
        InboundSniffingConfig {
            enabled: true,
            dest_override: vec![SniffingDestination::Quic],
            metadata_only: false,
            route_only: true,
            ..Default::default()
        }
    }

    fn original() -> Target {
        Target::new(
            TargetAddr::Ip("127.0.0.1".parse().unwrap()),
            443,
            Network::Udp,
        )
    }

    /// One ClientHello for `chrome-parrot.example` in two datagrams.
    fn split_client_hello() -> [Bytes; 2] {
        let mut datagrams =
            include_str!("../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex")
                .lines()
                .map(|line| {
                    (0..line.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                        .collect::<Bytes>()
                });
        [datagrams.next().unwrap(), datagrams.next().unwrap()]
    }

    fn sniffed_domain(sniffed: Option<Sniffed>) -> Option<String> {
        sniffed
            .and_then(|sniffed| sniffed.target)
            .map(|sniffed| match sniffed.route_target.addr {
                TargetAddr::Domain(domain) => domain,
                other => panic!("sniffing produced a non-domain target {other:?}"),
            })
    }

    #[tokio::test(start_paused = true)]
    async fn reads_ahead_until_the_client_hello_completes_and_replays_in_order() {
        let [first, second] = split_client_hello();
        let (tx, rx) = mpsc::channel(4);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        tx.send(second.clone()).await.unwrap();
        tx.send(Bytes::from_static(b"later")).await.unwrap();

        let started = tokio::time::Instant::now();
        let (sniffed, mut ingress) =
            sniff_udp_flow(&config(), &original(), &first, rx, &mut shutdown).await;
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(
            sniffed_domain(sniffed).as_deref(),
            Some("chrome-parrot.example")
        );
        // The datagram read for sniffing comes back first; nothing more was read.
        assert_eq!(ingress.recv().await, Some(second));
        assert_eq!(ingress.recv().await, Some(Bytes::from_static(b"later")));
        drop(tx);
        assert_eq!(ingress.recv().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_after_the_wait_shutdown_or_a_closed_channel() {
        let [first, second] = split_client_hello();

        let (tx, rx) = mpsc::channel(4);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let (sniffed, mut ingress) =
            sniff_udp_flow(&config(), &original(), &first, rx, &mut shutdown).await;
        assert_eq!(started.elapsed(), SNIFF_WAIT);
        assert!(sniffed.is_none());
        // A datagram that arrives after the wait is still delivered.
        tx.send(second.clone()).await.unwrap();
        assert_eq!(ingress.recv().await, Some(second));

        let (_tx, rx) = mpsc::channel::<Bytes>(4);
        let (shutdown_tx, mut shutdown) = watch::channel(false);
        let (sniffing, target) = (config(), original());
        let started = tokio::time::Instant::now();
        let (sniffed, _) = tokio::join!(
            sniff_udp_flow(&sniffing, &target, &first, rx, &mut shutdown),
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                shutdown_tx.send_replace(true);
            },
        )
        .0;
        assert_eq!(started.elapsed(), Duration::from_millis(20));
        assert!(sniffed.is_none());

        let (tx, rx) = mpsc::channel::<Bytes>(4);
        drop(tx);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let (sniffed, _) = sniff_udp_flow(&config(), &original(), &first, rx, &mut shutdown).await;
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(sniffed.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_wait_or_read_ahead_for_other_traffic() {
        let (tx, rx) = mpsc::channel(4);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        tx.send(Bytes::from_static(b"second")).await.unwrap();
        let started = tokio::time::Instant::now();
        let (sniffed, mut ingress) =
            sniff_udp_flow(&config(), &original(), b"not QUIC", rx, &mut shutdown).await;
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(sniffed.is_none());
        assert!(ingress.replay.is_empty());
        assert_eq!(ingress.recv().await, Some(Bytes::from_static(b"second")));
    }

    #[tokio::test]
    async fn queued_bytes_count_until_a_datagram_leaves_the_queue() {
        let total = Arc::new(AtomicUsize::new(0));
        let first = Arc::new(QueuedBytes::new(Arc::clone(&total)));
        let second = Arc::new(QueuedBytes::new(Arc::clone(&total)));
        let (tx, rx) = mpsc::channel(4);
        tx.try_send(QueuedDatagram::new(
            Bytes::from_static(b"one"),
            Arc::clone(&first),
        ))
        .unwrap();
        tx.try_send(QueuedDatagram::new(
            Bytes::from_static(b"three"),
            Arc::clone(&first),
        ))
        .unwrap();
        let other = QueuedDatagram::new(Bytes::from_static(b"other"), Arc::clone(&second));
        assert_eq!((first.flow(), second.flow(), first.total()), (8, 5, 13));

        let mut ingress = UdpIngress::from(rx);
        assert_eq!(ingress.recv().await, Some(Bytes::from_static(b"one")));
        assert_eq!((first.flow(), first.total()), (5, 10));

        // A queue dropped with datagrams in it gives their bytes back.
        drop(ingress);
        drop(tx);
        assert_eq!((first.flow(), first.total()), (0, 5));
        assert_eq!(other.into_payload(), Bytes::from_static(b"other"));
        assert_eq!((second.flow(), total.load(Ordering::Acquire)), (0, 0));
    }

    /// A full-cone leg waits on its queue beside its session's receive, and
    /// drops the queue's future whenever the session wins. A wait dropped at
    /// any point loses no datagram, of its own destination or a joined one,
    /// and the queue's byte count follows.
    #[tokio::test]
    async fn a_cancelled_wait_on_a_leg_queue_loses_nothing() {
        let total = Arc::new(AtomicUsize::new(0));
        let queued = Arc::new(QueuedBytes::new(Arc::clone(&total)));
        let (tx, rx) = mpsc::channel(8);
        let mut ingress = UdpIngress::from(rx);
        let joined: SocketAddr = "192.0.2.7:3478".parse().unwrap();
        const GENERATION: u64 = 9;
        let sent = [
            QueuedDatagram::new(Bytes::from_static(b"own"), Arc::clone(&queued)),
            QueuedDatagram::to(joined, GENERATION, b"joined", Arc::clone(&queued)),
            QueuedDatagram::new(Bytes::from_static(b"own again"), Arc::clone(&queued)),
        ];
        let mut received = Vec::new();
        for datagram in sent {
            // Cancelled while it waits on an empty queue ...
            assert!(
                tokio::time::timeout(Duration::from_millis(1), ingress.recv_tagged())
                    .await
                    .is_err()
            );
            tx.try_send(datagram).unwrap();
            // ... and dropped after a first poll with one queued.
            let mut wait = std::pin::pin!(ingress.recv_tagged());
            let first = futures_util::poll!(wait.as_mut());
            match first {
                std::task::Poll::Ready(item) => received.push(item.unwrap()),
                std::task::Poll::Pending => unreachable!("a queued item is ready"),
            }
        }
        assert_eq!(
            received,
            vec![
                Ingress::Own(Bytes::from_static(b"own")),
                Ingress::To(joined, GENERATION, Bytes::from_static(b"joined")),
                Ingress::Own(Bytes::from_static(b"own again")),
            ]
        );
        assert_eq!(total.load(Ordering::Acquire), 0);
        // A wait cancelled while two items are queued, never polled, takes
        // neither.
        tx.try_send(QueuedDatagram::new(
            Bytes::from_static(b"a"),
            Arc::clone(&queued),
        ))
        .unwrap();
        tx.try_send(QueuedDatagram::to(
            joined,
            GENERATION,
            b"b",
            Arc::clone(&queued),
        ))
        .unwrap();
        tokio::select! {
            biased;
            () = std::future::ready(()) => {}
            _ = ingress.recv_tagged() => unreachable!("the ready branch goes first"),
        }
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::Own(Bytes::from_static(b"a")))
        );
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::To(joined, GENERATION, Bytes::from_static(b"b")))
        );
    }

    /// The generation travels with the datagram, and the queue counts the
    /// address and the generation as well as the payload.
    #[tokio::test]
    async fn a_joined_datagram_carries_its_generation_and_counts_its_bytes() {
        let total = Arc::new(AtomicUsize::new(0));
        let queued = Arc::new(QueuedBytes::new(Arc::clone(&total)));
        let v4: SocketAddr = "192.0.2.7:3478".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:3478".parse().unwrap();
        let generation = 0x0102_0304_0506_0708;
        let v4_len = joined_datagram_len(v4, 6);
        let v6_len = joined_datagram_len(v6, 1);
        assert_eq!(v4_len, 7 + 8 + 6);
        assert_eq!(v6_len, 19 + 8 + 1);
        let (tx, rx) = mpsc::channel(2);
        tx.try_send(QueuedDatagram::to(
            v4,
            generation,
            b"joined",
            Arc::clone(&queued),
        ))
        .unwrap();
        assert_eq!(queued.flow(), v4_len);
        tx.try_send(QueuedDatagram::to(
            v6,
            generation,
            b"j",
            Arc::clone(&queued),
        ))
        .unwrap();
        assert_eq!(
            (queued.flow(), queued.total()),
            (v4_len + v6_len, v4_len + v6_len)
        );

        let mut ingress = UdpIngress::from(rx);
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::To(v4, generation, Bytes::from_static(b"joined")))
        );
        assert_eq!(queued.flow(), v6_len);
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::To(v6, generation, Bytes::from_static(b"j")))
        );
        assert_eq!((queued.flow(), total.load(Ordering::Acquire)), (0, 0));
        // An own datagram still counts its payload alone.
        let own = QueuedDatagram::new(Bytes::from_static(b"own"), Arc::clone(&queued));
        assert_eq!(queued.flow(), 3);
        drop(own);
        assert_eq!(queued.flow(), 0);
    }
}
