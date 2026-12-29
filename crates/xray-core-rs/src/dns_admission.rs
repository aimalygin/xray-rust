//! The places for the DNS operations a core runs at once.

use std::io;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

/// A number of operations that run at once and a bounded queue behind them.
///
/// An operation past the places used to be refused at once, which a TUN
/// answers with SERVFAIL. A phone asks for dozens of names in one moment when
/// its network changes or its tunnel starts, the moments when the operations
/// before them are slow, and a system resolver keeps a SERVFAIL for the name:
/// iOS for half a minute and more.
pub(crate) struct DnsAdmission {
    places: Arc<Semaphore>,
    /// The places in the queue for `places`.
    waiters: Semaphore,
}

impl DnsAdmission {
    /// `places` operations at once, and `waiters_per_place` waiting for each.
    pub(crate) fn new(places: usize, waiters_per_place: usize) -> Self {
        let places = places.max(1);
        Self {
            places: Arc::new(Semaphore::new(places)),
            waiters: Semaphore::new(places.saturating_mul(waiters_per_place)),
        }
    }

    /// Takes a place, waiting for one in turn when all are taken, for as long
    /// as the caller's deadline lets it. Refused only when the queue is full.
    pub(crate) async fn reserve(&self) -> io::Result<OwnedSemaphorePermit> {
        if let Some(place) = self.free_place()? {
            return Ok(place);
        }
        let _waiter = self.waiters.try_acquire().map_err(|_| full())?;
        Arc::clone(&self.places)
            .acquire_owned()
            .await
            .map_err(io::Error::other)
    }

    /// Takes a place only if one is free.
    pub(crate) fn try_reserve(&self) -> io::Result<OwnedSemaphorePermit> {
        self.free_place()?.ok_or_else(full)
    }

    fn free_place(&self) -> io::Result<Option<OwnedSemaphorePermit>> {
        match Arc::clone(&self.places).try_acquire_owned() {
            Ok(place) => Ok(Some(place)),
            Err(TryAcquireError::NoPermits) => Ok(None),
            Err(error @ TryAcquireError::Closed) => Err(io::Error::other(error)),
        }
    }
}

fn full() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "DNS operation limit reached")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn a_waiter_that_gives_up_leaves_the_queue() {
        let admission = Arc::new(DnsAdmission::new(1, 1));
        let running = admission.reserve().await.unwrap();
        let wait = |admission: &Arc<DnsAdmission>| {
            let admission = Arc::clone(admission);
            tokio::spawn(async move { admission.reserve().await })
        };

        let given_up = wait(&admission);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let refused = admission.reserve().await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        given_up.abort();
        assert!(given_up.await.unwrap_err().is_cancelled());

        // Its place in the queue is free, and the turn is not lost on it.
        let waiting = wait(&admission);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!waiting.is_finished());
        drop(running);
        assert!(waiting.await.unwrap().is_ok());
    }
}
