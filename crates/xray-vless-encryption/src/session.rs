use crate::{crypto_error, CipherSuite, ClientConfig, EncryptedStream};
use std::{
    fmt, io,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};
use zeroize::Zeroizing;

/// Persistent client for one server, user, key chain and outer security
/// identity. Clones share one bounded in-memory ticket; separate clients never
/// share session state. Do not reuse a client for a different endpoint.
#[derive(Clone)]
pub struct Client {
    pub(crate) config: ClientConfig,
    pub(crate) cache: Cache,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessEncryptionClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            cache: Cache::default(),
        }
    }

    /// Forget the ticket when the caller changes the remote security identity.
    /// Existing streams retain their own keys; late handshakes cannot refill
    /// a cache cleared after they began.
    pub fn clear_session_cache(&self) {
        self.cache.clear();
    }

    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<EncryptedStream<S>> {
        self.connect_with_cipher(stream, CipherSuite::default())
            .await
    }

    pub async fn connect_with_cipher<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        suite: CipherSuite,
    ) -> io::Result<EncryptedStream<S>> {
        self.config
            .connect_cached(stream, suite, Some(&self.cache))
            .await
    }
}

#[derive(Clone, Default)]
pub(crate) struct Cache(Arc<Mutex<State>>);
#[derive(Default)]
struct State {
    epoch: Arc<()>,
    session: Option<Cached>,
}
struct Cached {
    pfs: Zeroizing<[u8; 64]>,
    ticket: Zeroizing<[u8; 16]>,
    expires: Expiry,
    id: Arc<()>,
}

/// The end of a ticket's life, on two clocks.
///
/// The server drops its tickets by the wall clock. The monotonic clock stops
/// while a phone sleeps, so alone it would offer a ticket the server no longer
/// has, and the connection made with it would fail. The wall clock can be set
/// back, so alone it could do the same. The ticket ends at whichever comes
/// first.
#[derive(Clone, Copy)]
pub(crate) struct Expiry {
    monotonic: Instant,
    wall: SystemTime,
}

impl Expiry {
    fn after(lifetime: Duration) -> Self {
        Self {
            monotonic: Instant::now() + lifetime,
            wall: SystemTime::now() + lifetime,
        }
    }

    /// What is left of the ticket's life; zero once either clock is past it.
    fn remaining(&self) -> Duration {
        let wall = self
            .wall
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        self.monotonic
            .saturating_duration_since(Instant::now())
            .min(wall)
    }

    fn passed(&self) -> bool {
        self.remaining().is_zero()
    }

    /// The ticket's end as a deadline for a timer started now.
    pub(crate) fn deadline(&self) -> Instant {
        Instant::now() + self.remaining()
    }
}

pub(crate) enum Prepared {
    Fresh(Arc<()>),
    Resume(Resumption),
}

pub(crate) struct Resumption {
    pub(crate) pfs: Zeroizing<[u8; 64]>,
    pub(crate) ticket: Zeroizing<[u8; 16]>,
    pub(crate) lease: Lease,
    pub(crate) expires: Expiry,
}

impl Cache {
    pub(crate) fn prepare(&self) -> io::Result<Prepared> {
        let mut state = self.0.lock().map_err(|_| crypto_error())?;
        if state.session.as_ref().is_some_and(|s| s.expires.passed()) {
            state.session = None;
            state.epoch = Arc::new(());
        }
        Ok(match &state.session {
            Some(session) => Prepared::Resume(Resumption {
                pfs: session.pfs.clone(),
                ticket: session.ticket.clone(),
                lease: Lease {
                    cache: self.clone(),
                    id: Some(Arc::clone(&session.id)),
                },
                expires: session.expires,
            }),
            None => Prepared::Fresh(Arc::clone(&state.epoch)),
        })
    }

    fn clear(&self) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        state.session = None;
        state.epoch = Arc::new(());
    }
}

// A ticket is published only after authenticated peer padding is consumed.
// Concurrent cold handshakes can populate once; stale candidates cannot
// overwrite a newer ticket or undo explicit invalidation.
pub(crate) struct Candidate {
    cache: Cache,
    epoch: Arc<()>,
    session: Cached,
}
impl Candidate {
    pub(crate) fn new(
        cache: Cache,
        epoch: Arc<()>,
        pfs: Zeroizing<[u8; 64]>,
        ticket: [u8; 16],
        seconds: u16,
    ) -> Self {
        Self {
            cache,
            epoch,
            session: Cached {
                pfs,
                ticket: Zeroizing::new(ticket),
                expires: Expiry::after(Duration::from_secs(u64::from(seconds))),
                id: Arc::new(()),
            },
        }
    }
    pub(crate) fn publish(self) {
        let mut state = self.cache.0.lock().unwrap_or_else(|p| p.into_inner());
        if Arc::ptr_eq(&self.epoch, &state.epoch) && !self.session.expires.passed() {
            state.session = Some(self.session);
            state.epoch = Arc::new(());
        }
    }
}

// Retain identity, never a second cached PFS/ticket copy, while waiting for
// the first authenticated resumed record. Failure, cancellation and drop all
// invalidate only the session used by this connection.
pub(crate) struct Lease {
    cache: Cache,
    id: Option<Arc<()>>,
}
impl Lease {
    pub(crate) fn confirm(mut self) {
        self.id = None;
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut state = self.cache.0.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .session
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.id, &id))
        {
            state.session = None;
            state.epoch = Arc::new(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish(cache: &Cache, seconds: u16) {
        let Prepared::Fresh(epoch) = cache.prepare().unwrap() else {
            panic!("cache must be empty")
        };
        Candidate::new(
            cache.clone(),
            epoch,
            Zeroizing::new([7; 64]),
            [9; 16],
            seconds,
        )
        .publish();
    }

    #[tokio::test(start_paused = true)]
    async fn leases_expiry_and_explicit_clear_fail_closed() {
        let cache = Cache::default();
        publish(&cache, 10);

        let Prepared::Resume(confirmed) = cache.prepare().unwrap() else {
            panic!("ticket must be available")
        };
        confirmed.lease.confirm();
        let Prepared::Resume(still_available) = cache.prepare().unwrap() else {
            panic!("confirmed ticket must remain available")
        };
        still_available.lease.confirm();

        // Dropping an unconfirmed resumption consumes the cached ticket.
        let Prepared::Resume(unconfirmed) = cache.prepare().unwrap() else {
            panic!("ticket must be available")
        };
        drop(unconfirmed);
        assert!(matches!(cache.prepare().unwrap(), Prepared::Fresh(_)));

        publish(&cache, 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(cache.prepare().unwrap(), Prepared::Fresh(_)));

        // Explicit invalidation also prevents an older in-flight cold
        // handshake from publishing its candidate afterward.
        let Prepared::Fresh(epoch) = cache.prepare().unwrap() else {
            panic!("cache must be empty")
        };
        let stale = Candidate::new(cache.clone(), epoch, Zeroizing::new([3; 64]), [4; 16], 10);
        cache.clear();
        stale.publish();
        assert!(matches!(cache.prepare().unwrap(), Prepared::Fresh(_)));
    }

    /// Moves the cached ticket's end on the wall clock alone, as time passing
    /// while the device sleeps does: the monotonic clock stands still.
    fn pass_wall_time(cache: &Cache, elapsed: Duration) {
        let mut state = cache.0.lock().unwrap();
        state.session.as_mut().unwrap().expires.wall -= elapsed;
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_that_ran_out_during_sleep_is_not_offered() {
        let cache = Cache::default();
        publish(&cache, 600);

        pass_wall_time(&cache, Duration::from_secs(300));
        let Prepared::Resume(resumption) = cache.prepare().unwrap() else {
            panic!("half of the ticket's life is left")
        };
        // A connection resumed now has until the wall clock's end, not the
        // monotonic one's ten minutes.
        let left = resumption.expires.deadline() - Instant::now();
        assert!(left <= Duration::from_secs(300), "{left:?}");
        assert!(left > Duration::from_secs(240), "{left:?}");
        resumption.lease.confirm();

        pass_wall_time(&cache, Duration::from_secs(301));
        assert!(matches!(cache.prepare().unwrap(), Prepared::Fresh(_)));
        // It is gone, not skipped: a clock set back does not revive it.
        assert!(cache.0.lock().unwrap().session.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_set_back_does_not_extend_a_ticket() {
        let cache = Cache::default();
        publish(&cache, 600);

        cache
            .0
            .lock()
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .expires
            .wall += Duration::from_secs(3600);
        tokio::time::advance(Duration::from_secs(601)).await;
        assert!(matches!(cache.prepare().unwrap(), Prepared::Fresh(_)));
    }
}
