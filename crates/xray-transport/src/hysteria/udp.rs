use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::Connection;
use tokio::sync::{mpsc, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xray_proxy::hysteria::{
    decode_udp_message, encode_udp_message, fragment_udp_message, Reassembler, UdpMessage,
};
use xray_routing::{Network, Target};

use super::client::Shared;
use super::{HysteriaClient, HysteriaError, HysteriaLimits};

pub struct HysteriaDatagram {
    pub source: Target,
    pub payload: Vec<u8>,
}

struct Queued {
    packet: HysteriaDatagram,
    _bytes: OwnedSemaphorePermit,
}
struct RetryDelivery {
    sender: mpsc::Sender<Queued>,
    queued: Queued,
}
struct Sink {
    sender: mpsc::Sender<Queued>,
    reassembly: Reassembler,
    activity: Arc<Activity>,
}
struct Entries {
    closed: bool,
    next_id: u64,
    sessions: HashMap<u32, Sink>,
}

/// A session's last send or receive, in milliseconds since its registry's
/// epoch, or `EVICTED` once the registry closed it to admit a new flow.
struct Activity(AtomicU64);

impl Activity {
    const EVICTED: u64 = u64::MAX;

    fn at(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    /// Records activity; false once the session is evicted.
    fn touch(&self, now: u64) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                (at != Self::EVICTED).then_some(at.max(now))
            })
            .is_ok()
    }
    fn evict(&self) {
        self.0.store(Self::EVICTED, Ordering::Relaxed);
    }
}

pub(super) struct Registry {
    entries: Mutex<Entries>,
    queued_bytes: Arc<Semaphore>,
    limits: HysteriaLimits,
    epoch: Instant,
    evicted: AtomicU64,
}

impl Registry {
    pub fn new(limits: HysteriaLimits) -> Self {
        Self {
            entries: Mutex::new(Entries {
                closed: false,
                next_id: 1,
                sessions: HashMap::new(),
            }),
            queued_bytes: Arc::new(Semaphore::new(limits.udp_queue_bytes)),
            limits,
            epoch: Instant::now(),
            evicted: AtomicU64::new(0),
        }
    }
    fn tick(&self, now: Instant) -> u64 {
        // Saturates far below `Activity::EVICTED` for any real connection.
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(Activity::EVICTED - 1)
            .min(Activity::EVICTED - 1)
    }
    /// Sessions closed so that a new flow could open.
    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }
    pub fn close(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.closed = true;
        entries.sessions.clear();
        self.queued_bytes.close();
    }
    fn register(&self) -> Result<(u32, mpsc::Receiver<Queued>, Arc<Activity>), HysteriaError> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.closed {
            return Err(HysteriaError::Closed);
        }
        // Never reuse IDs on a connection: delayed server packets must not be
        // delivered to a different flow. Reconnect on exhaustion.
        let id = u32::try_from(entries.next_id).map_err(|_| HysteriaError::SessionLimit)?;
        let (sender, receiver) = mpsc::channel(self.limits.udp_queue_packets);
        let reassembly = Reassembler::new(
            id,
            self.limits.udp_payload_bytes,
            self.limits.fragment_timeout,
        )
        .map_err(|_| HysteriaError::Configuration)?;
        if entries.sessions.len() >= self.limits.max_udp_sessions {
            // UDP has no close: a flow whose client is done keeps its session
            // until the runtime's idle timeout. Xray-core's client keeps no
            // cap; this one closes the least recently active session, as a
            // NAT table does, instead of refusing every new flow until then.
            // Its receiver ends, so the runtime closes that flow.
            let oldest = entries
                .sessions
                .iter()
                .min_by_key(|(id, sink)| (sink.activity.at(), **id))
                .map(|(id, _)| *id);
            if let Some(sink) = oldest.and_then(|id| entries.sessions.remove(&id)) {
                sink.activity.evict();
                self.evicted.fetch_add(1, Ordering::Relaxed);
            }
        }
        entries.next_id += 1;
        let activity = Arc::new(Activity(AtomicU64::new(self.tick(Instant::now()))));
        entries.sessions.insert(
            id,
            Sink {
                sender,
                reassembly,
                activity: Arc::clone(&activity),
            },
        );
        Ok((id, receiver, activity))
    }
    fn remove(&self, id: u32) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .remove(&id);
    }
    fn expire(&self, now: Instant) {
        for sink in self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .values_mut()
        {
            sink.reassembly.expire(now);
        }
    }
    fn feed(&self, bytes: &[u8], now: Instant) -> Option<RetryDelivery> {
        let Ok(message) = decode_udp_message(bytes) else {
            return None;
        };
        let tick = self.tick(now);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let sink = entries.sessions.get_mut(&message.session_id)?;
        sink.activity.touch(tick);
        let Ok(Some(packet)) = sink.reassembly.feed(&message, now) else {
            return None;
        };
        let Ok(source) = super::parse_udp_source(&packet.address) else {
            return None;
        };
        let Ok(permit) =
            Arc::clone(&self.queued_bytes).try_acquire_many_owned(packet.payload.len() as u32)
        else {
            return None;
        };
        let queued = Queued {
            packet: HysteriaDatagram {
                source,
                payload: packet.payload,
            },
            _bytes: permit,
        };
        match sink.sender.try_send(queued) {
            Err(mpsc::error::TrySendError::Full(queued)) => Some(RetryDelivery {
                sender: sink.sender.clone(),
                queued,
            }),
            _ => None,
        }
    }

    async fn deliver(&self, bytes: &[u8], now: Instant) {
        if let Some(retry) = self.feed(bytes, now) {
            // A socket receive batch can fill a small queue before its ready
            // consumer runs. Offer it a scheduling opportunity, without holding the
            // registry lock or waiting for capacity on a slow session. The
            // single pending packet still owns its global byte-budget permit.
            tokio::task::yield_now().await;
            // If it is still full, retain UDP's bounded drop policy. Never
            // block every other session behind this consumer.
            let _ = retry.sender.try_send(retry.queued);
        }
    }
}

pub(super) fn spawn_receiver(connection: Connection, registry: Arc<Registry>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                packet = connection.read_datagram() => match packet {
                    Ok(bytes) => registry.deliver(&bytes, Instant::now()).await,
                    Err(_) => break,
                },
                _ = cleanup.tick() => registry.expire(Instant::now()),
            }
        }
        registry.close();
    })
}

pub struct HysteriaUdpSession {
    shared: Arc<Shared>,
    id: u32,
    receiver: AsyncMutex<mpsc::Receiver<Queued>>,
    packet_id: AsyncMutex<u16>,
    activity: Arc<Activity>,
}

impl HysteriaClient {
    /// Opens a UDP session. At `max_udp_sessions` this closes the least
    /// recently active session, whose `recv` then returns `Closed`.
    pub fn open_udp(&self) -> Result<HysteriaUdpSession, HysteriaError> {
        if !self.is_live() {
            return Err(HysteriaError::Closed);
        }
        if !self.shared.udp_enabled || self.shared.connection()?.max_datagram_size().is_none() {
            return Err(HysteriaError::UdpUnsupported);
        }
        let (id, receiver, activity) = self.shared.udp.register()?;
        Ok(HysteriaUdpSession {
            shared: Arc::clone(&self.shared),
            id,
            receiver: AsyncMutex::new(receiver),
            packet_id: AsyncMutex::new(0),
            activity,
        })
    }
}

impl HysteriaUdpSession {
    pub fn session_id(&self) -> u32 {
        self.id
    }

    pub async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), HysteriaError> {
        let address = super::address(target, Network::Udp)?;
        if payload.is_empty() {
            // Every Hysteria parser, Xray's and the reference server's,
            // requires a data byte and skips such a message, so the flow
            // stays up as in Xray-core without sending it.
            return Ok(());
        }
        if payload.len() > self.shared.limits.udp_payload_bytes {
            return Err(HysteriaError::DatagramSize);
        }
        if !self.shared.is_live() || !self.activity.touch(self.shared.udp.tick(Instant::now())) {
            return Err(HysteriaError::Closed);
        }
        timeout(self.shared.limits.operation_timeout, async {
            let connection = self.shared.connection()?;
            // Serialize fragments for a flow while letting its receiver progress.
            let mut packet_id = self.packet_id.lock().await;
            *packet_id = packet_id.wrapping_add(1);
            let message = UdpMessage {
                session_id: self.id,
                packet_id: *packet_id,
                fragment_id: 0,
                fragment_count: 1,
                address: &address,
                payload,
            };
            let max_size = connection
                .max_datagram_size()
                .ok_or(HysteriaError::UdpUnsupported)?;
            let fragments = fragment_udp_message(&message, max_size)
                .map_err(|_| HysteriaError::DatagramSize)?;
            for fragment in fragments {
                let wire =
                    encode_udp_message(&fragment).map_err(|_| HysteriaError::DatagramSize)?;
                connection
                    .send_datagram_wait(Bytes::from(wire))
                    .await
                    .map_err(|_| HysteriaError::DatagramSend)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| HysteriaError::Timeout)?
    }

    /// Cancel-safe: timing out or dropping this future does not close the flow
    /// or discard a packet before it is returned. Receive has no idle deadline;
    /// the runtime owns flow idle policy and explicit cancellation.
    pub async fn recv(&self) -> Result<HysteriaDatagram, HysteriaError> {
        if !self.shared.is_live() {
            return Err(HysteriaError::Closed);
        }
        let queued = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(HysteriaError::Closed)?;
        Ok(queued.packet)
    }
}

impl Drop for HysteriaUdpSession {
    fn drop(&mut self) {
        self.shared.udp.remove(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(id: u32, payload: &[u8]) -> Vec<u8> {
        encode_udp_message(&UdpMessage {
            session_id: id,
            packet_id: 1,
            fragment_id: 0,
            fragment_count: 1,
            address: "127.0.0.1:53",
            payload,
        })
        .unwrap()
    }

    #[test]
    fn default_queue_absorbs_a_short_burst_and_retains_its_memory_bound() {
        let limits = HysteriaLimits::default();
        assert_eq!(limits.udp_queue_packets, 16);
        assert_eq!(limits.udp_queue_bytes, 1024 * 1024);
        let registry = Registry::new(limits);
        let (id, mut receiver, _) = registry.register().unwrap();
        // A receive burst may finish before the ready relay is scheduled.
        for sequence in 0..16 {
            drop(registry.feed(&wire(id, &[sequence]), Instant::now()));
        }
        drop(registry.feed(&wire(id, b"excess"), Instant::now()));
        for sequence in 0..16 {
            assert_eq!(receiver.try_recv().unwrap().packet.payload, [sequence]);
        }
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            registry.queued_bytes.available_permits(),
            limits.udp_queue_bytes
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ready_consumer_receives_a_burst_larger_than_its_queue() {
        let registry = Registry::new(HysteriaLimits {
            udp_queue_packets: 4,
            ..HysteriaLimits::default()
        });
        let (id, mut receiver, _) = registry.register().unwrap();
        let consumer = tokio::spawn(async move {
            let mut received = Vec::new();
            while let Some(packet) = receiver.recv().await {
                received.push(packet.packet.payload[0]);
            }
            received
        });
        // Quinn can return an entire socket receive batch without Pending.
        // A ready consumer must get a scheduling turn before this burst drops.
        for sequence in 0..32 {
            registry
                .deliver(&wire(id, &[sequence]), Instant::now())
                .await;
        }
        registry.close();
        assert_eq!(consumer.await.unwrap(), (0..32).collect::<Vec<u8>>());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stalled_consumer_does_not_block_other_sessions_or_retain_retry_budget() {
        let registry = Registry::new(HysteriaLimits {
            udp_queue_packets: 1,
            udp_queue_bytes: 8,
            ..HysteriaLimits::default()
        });
        let (slow, mut slow_rx, _) = registry.register().unwrap();
        let (fast, mut fast_rx, _) = registry.register().unwrap();
        timeout(Duration::from_secs(2), async {
            registry.deliver(&wire(slow, b"one"), Instant::now()).await;
            for _ in 0..32 {
                registry.deliver(&wire(slow, b"drop"), Instant::now()).await;
                // The dropped retry must release four bytes; otherwise this
                // unrelated session cannot acquire its three-byte budget.
                registry.deliver(&wire(fast, b"two"), Instant::now()).await;
                assert_eq!(fast_rx.recv().await.unwrap().packet.payload, b"two");
            }
        })
        .await
        .expect("a full session must not hold up the shared receive driver");
        assert_eq!(slow_rx.try_recv().unwrap().packet.payload, b"one");
        assert!(slow_rx.try_recv().is_err());
        assert_eq!(registry.queued_bytes.available_permits(), 8);
    }

    #[tokio::test]
    async fn global_queue_budget_is_shared_released_and_unknown_ids_are_ignored() {
        let registry = Registry::new(HysteriaLimits {
            udp_queue_bytes: 8,
            ..HysteriaLimits::default()
        });
        let (a, mut rx_a, _) = registry.register().unwrap();
        let (b, mut rx_b, _) = registry.register().unwrap();
        drop(registry.feed(&wire(999, b"xxxx"), Instant::now()));
        drop(registry.feed(&wire(a, b"12345678"), Instant::now()));
        drop(registry.feed(&wire(b, b"xxxx"), Instant::now()));
        assert!(rx_b.try_recv().is_err());
        drop(rx_a.try_recv().unwrap());
        drop(registry.feed(&wire(b, b"xxxx"), Instant::now()));
        assert_eq!(rx_b.try_recv().unwrap().packet.payload, b"xxxx");
        assert_eq!(registry.queued_bytes.available_permits(), 8);
    }

    #[test]
    fn per_session_queue_and_id_allocation_are_bounded() {
        let registry = Registry::new(HysteriaLimits {
            max_udp_sessions: 1,
            udp_queue_packets: 1,
            ..HysteriaLimits::default()
        });
        let (id, mut rx, _) = registry.register().unwrap();
        drop(registry.feed(&wire(id, b"one"), Instant::now()));
        drop(registry.feed(&wire(id, b"two"), Instant::now()));
        assert_eq!(rx.try_recv().unwrap().packet.payload, b"one");
        assert!(rx.try_recv().is_err());
        registry.remove(id);
        let (next, _, _) = registry.register().unwrap();
        assert_ne!(id, next);
        // At the cap the new session takes the old one's place, never its ID.
        let (third, _, _) = registry.register().unwrap();
        assert!(third > next);
        assert_eq!(registry.len(), 1);
        registry.close();
        assert!(matches!(registry.register(), Err(HysteriaError::Closed)));
    }

    fn at(registry: &Registry, millis: u64) -> Instant {
        registry.epoch + Duration::from_millis(millis)
    }

    #[test]
    fn activity_never_moves_backwards_or_revives_an_evicted_session() {
        let activity = Activity(AtomicU64::new(0));
        assert!(activity.touch(30));
        assert!(activity.touch(20));
        assert_eq!(activity.at(), 30);
        activity.evict();
        assert!(!activity.touch(40));
        assert_eq!(activity.at(), Activity::EVICTED);
    }

    #[test]
    fn a_full_registry_closes_the_least_recently_active_session() {
        let registry = Registry::new(HysteriaLimits {
            max_udp_sessions: 3,
            ..HysteriaLimits::default()
        });
        let (a, mut rx_a, activity_a) = registry.register().unwrap();
        let (b, mut rx_b, activity_b) = registry.register().unwrap();
        let (c, _rx_c, activity_c) = registry.register().unwrap();
        // A send touches its session; so does a server datagram.
        assert!(activity_a.touch(30));
        assert!(activity_b.touch(10));
        drop(registry.feed(&wire(b, b"queued"), at(&registry, 15)));
        assert!(activity_c.touch(20));

        let (d, _rx_d, activity_d) = registry.register().unwrap();
        assert!(activity_d.touch(40));
        assert_eq!(registry.len(), 3);
        assert_eq!(registry.evicted(), 1);
        // b was the least recently active: it keeps what was queued, then ends.
        assert_eq!(rx_b.try_recv().unwrap().packet.payload, b"queued");
        assert!(matches!(
            rx_b.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(!activity_b.touch(50));
        // Its late server datagrams reach no one.
        drop(registry.feed(&wire(b, b"late"), at(&registry, 50)));
        assert!(rx_b.try_recv().is_err());

        // A received datagram keeps c; a, idle since 30, goes next.
        drop(registry.feed(&wire(c, b"keep"), at(&registry, 100)));
        let (e, _rx_e, _) = registry.register().unwrap();
        assert!(matches!(
            rx_a.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(!activity_a.touch(110));
        assert!(activity_c.touch(110));
        assert_eq!(registry.evicted(), 2);
        assert_eq!(registry.len(), 3);
        assert!(a < b && b < c && c < d && d < e);
    }

    #[test]
    fn equally_idle_sessions_go_oldest_first() {
        let registry = Registry::new(HysteriaLimits {
            max_udp_sessions: 2,
            ..HysteriaLimits::default()
        });
        let (_, mut first, activity_first) = registry.register().unwrap();
        let (_, mut second, activity_second) = registry.register().unwrap();
        assert!(activity_first.touch(5));
        assert!(activity_second.touch(5));
        let _third = registry.register().unwrap();
        assert!(matches!(
            first.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(matches!(
            second.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn evicting_is_bounded_by_the_cap_however_many_flows_churn() {
        let limits = HysteriaLimits::default();
        assert_eq!(limits.max_udp_sessions, 128);
        let registry = Registry::new(limits);
        let mut receivers = Vec::new();
        for flow in 0..1000_u64 {
            let (_, receiver, activity) = registry.register().unwrap();
            assert!(activity.touch(flow));
            receivers.push(receiver);
        }
        assert_eq!(registry.len(), 128);
        assert_eq!(registry.evicted(), 1000 - 128);
        let open = receivers
            .iter_mut()
            .map(|receiver| {
                !matches!(
                    receiver.try_recv(),
                    Err(mpsc::error::TryRecvError::Disconnected)
                )
            })
            .collect::<Vec<_>>();
        // Exactly the 128 most recent flows remain.
        assert!(open[..1000 - 128].iter().all(|open| !open));
        assert!(open[1000 - 128..].iter().all(|open| *open));
    }
}
