//! VLESS `testpre`: carrier connections opened ahead of the requests that
//! take them, as Xray-core's VLESS outbound keeps them.
//!
//! On its first request the outbound starts `testpre` dialers. Each opens one
//! carrier connection (TCP, then TLS or REALITY and the transport's own
//! handshake), holds it until a request takes it, waits 200 ms and opens the
//! next. A request takes the first connection held; one held longer than two
//! minutes is closed and the next taken. Xray-core retries a failed dial at
//! once and lets a request wait for as long as it takes; here a failed dial
//! waits before the next, doubling up to ten seconds, and a request gives up
//! after sixteen seconds, the time Xray-core's system dialer allows a dial.
//!
//! A network change ([`PreConnections::network_changed`]) closes the
//! connections held and stops the dialers, since both the connections and
//! the addresses they were dialed to belong to the network that went away.
//! The next request starts new dialers with its own addresses, as the first
//! request did. A request waiting across the change takes a connection from
//! those and never one opened before it.
use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, PoisonError,
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};
use xray_transport::{BoxedTransportStream, TransportDialer};

use crate::CoreError;

/// How long a connection opened ahead may wait for a request.
const LIFETIME: Duration = Duration::from_secs(120);
/// The pause after a dialer hands its connection over.
const REFILL_DELAY: Duration = Duration::from_millis(200);
/// The first and the longest pause after a failed dial.
const RETRY_FIRST: Duration = Duration::from_millis(200);
const RETRY_MAX: Duration = Duration::from_secs(10);
/// How long a request waits for a connection.
const WAIT: Duration = Duration::from_secs(16);

/// Where the next connection goes: the server and download candidates and
/// the dialer of the latest request, so a dialer follows DNS changes and the
/// request's chain.
pub(super) struct DialSpec {
    pub(super) server: Vec<SocketAddr>,
    pub(super) download: super::ResolvedDownload,
    pub(super) dialer: TransportDialer,
}

/// Opens one carrier connection, or `None` once the outbound is gone.
#[async_trait]
pub(super) trait Opener: Send + Sync + 'static {
    async fn open(&self, spec: &DialSpec) -> Option<Result<BoxedTransportStream, CoreError>>;
}

struct Ready {
    stream: BoxedTransportStream,
    expires: Instant,
}

type Request = oneshot::Sender<Ready>;

enum State {
    Idle,
    Running {
        spec: watch::Sender<Arc<DialSpec>>,
        requests: mpsc::UnboundedSender<Request>,
        dialers: Vec<JoinHandle<()>>,
    },
    Closed,
}

pub(super) struct PreConnections {
    dialers: u32,
    state: Mutex<State>,
    /// Network changes seen so far. Written and read only under `state`
    /// where a request must not miss one.
    epoch: AtomicU64,
    /// Dialers stopped by [`Self::close`] or a network change, for
    /// [`Self::join`].
    stopped: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for PreConnections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreConnections")
            .field("dialers", &self.dialers)
            .finish_non_exhaustive()
    }
}

impl PreConnections {
    /// `dialers` connections kept ahead; `None` for zero, which keeps none.
    pub(super) fn new(dialers: u32) -> Option<Self> {
        (dialers > 0).then(|| Self {
            dialers,
            state: Mutex::new(State::Idle),
            epoch: AtomicU64::new(0),
            stopped: Mutex::new(Vec::new()),
        })
    }

    /// A connection opened ahead. The first call, and the first after a
    /// network change, starts the dialers with the opener `start` makes;
    /// every call hands them its `spec`.
    pub(super) async fn take(
        &self,
        spec: DialSpec,
        start: impl Fn() -> Arc<dyn Opener>,
    ) -> Result<BoxedTransportStream, CoreError> {
        let spec = Arc::new(spec);
        let deadline = Instant::now() + WAIT;
        loop {
            let (requests, epoch) = self.dialers(&spec, &start)?;
            let stream = loop {
                let (request, response) = oneshot::channel();
                if requests.send(request).is_err() {
                    break None;
                }
                match tokio::time::timeout_at(deadline, response).await {
                    Ok(Ok(ready)) => {
                        // Opened before a network change: it closes as it
                        // drops, and the dialers that made it are gone.
                        if self.epoch.load(Ordering::Acquire) != epoch {
                            break None;
                        }
                        // An expired connection closes as it drops.
                        if Instant::now() < ready.expires {
                            break Some(ready.stream);
                        }
                    }
                    Ok(Err(_)) => break None,
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "no VLESS testpre connection opened in time",
                        )
                        .into())
                    }
                }
            };
            match stream {
                Some(stream) => return Ok(stream),
                // The dialers went away with the request. After a network
                // change the next ones take it; otherwise the outbound is
                // closed or gone.
                None if self.epoch.load(Ordering::Acquire) != epoch => {}
                None => return Err(closed()),
            }
        }
    }

    /// The running dialers' request queue and the network epoch they belong
    /// to, starting them when there are none.
    fn dialers(
        &self,
        spec: &Arc<DialSpec>,
        start: &impl Fn() -> Arc<dyn Opener>,
    ) -> Result<(mpsc::UnboundedSender<Request>, u64), CoreError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let epoch = self.epoch.load(Ordering::Acquire);
        let requests = match &mut *state {
            State::Closed => return Err(closed()),
            State::Running {
                spec: latest,
                requests,
                ..
            } => {
                latest.send_replace(Arc::clone(spec));
                requests.clone()
            }
            State::Idle => {
                let (latest, spec) = watch::channel(Arc::clone(spec));
                let (requests, queue) = mpsc::unbounded_channel();
                let queue = Arc::new(tokio::sync::Mutex::new(queue));
                let opener = start();
                let dialers = (0..self.dialers)
                    .map(|_| {
                        tokio::spawn(dial(spec.clone(), Arc::clone(&queue), Arc::clone(&opener)))
                    })
                    .collect();
                let sender = requests.clone();
                *state = State::Running {
                    spec: latest,
                    requests,
                    dialers,
                };
                sender
            }
        };
        Ok((requests, epoch))
    }

    /// The network changed: closes the connections held and stops the
    /// dialers, also those in the middle of a dial. The next request starts
    /// new ones. Needs no async context.
    pub(super) fn network_changed(&self) {
        let dialers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            self.epoch.fetch_add(1, Ordering::AcqRel);
            if !matches!(*state, State::Running { .. }) {
                return;
            }
            match std::mem::replace(&mut *state, State::Idle) {
                State::Running { dialers, .. } => dialers,
                State::Idle | State::Closed => return,
            }
        };
        for dialer in &dialers {
            dialer.abort();
        }
        let mut stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        // Repeated changes must not pile up handles of dialers long gone.
        stopped.retain(|dialer| !dialer.is_finished());
        stopped.extend(dialers);
    }

    /// Stops the dialers and closes the connections they hold.
    pub(super) fn close(&self) {
        let state = std::mem::replace(
            &mut *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            State::Closed,
        );
        if let State::Running { dialers, .. } = state {
            for dialer in &dialers {
                dialer.abort();
            }
            self.stopped
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(dialers);
        }
    }

    /// Waits for the dialers [`Self::close`] stopped.
    pub(super) async fn join(&self) {
        let stopped =
            std::mem::take(&mut *self.stopped.lock().unwrap_or_else(PoisonError::into_inner));
        for dialer in stopped {
            let _ = dialer.await;
        }
    }
}

impl Drop for PreConnections {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let State::Running { dialers, .. } = state {
            for dialer in dialers {
                dialer.abort();
            }
        }
    }
}

fn closed() -> CoreError {
    io::Error::new(io::ErrorKind::NotConnected, "the VLESS outbound is closed").into()
}

/// One dialer: open a connection, hand it to the next request, pause, again.
async fn dial(
    spec: watch::Receiver<Arc<DialSpec>>,
    queue: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Request>>>,
    opener: Arc<dyn Opener>,
) {
    let mut retry = RETRY_FIRST;
    loop {
        let current = Arc::clone(&spec.borrow());
        let stream = match opener.open(&current).await {
            None => return,
            Some(Ok(stream)) => stream,
            Some(Err(_)) => {
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(RETRY_MAX);
                continue;
            }
        };
        retry = RETRY_FIRST;
        let mut ready = Ready {
            stream,
            expires: Instant::now() + LIFETIME,
        };
        loop {
            let request = queue.lock().await.recv().await;
            let Some(request) = request else {
                return;
            };
            // A request that gave up hands the connection back.
            match request.send(ready) {
                Ok(()) => break,
                Err(back) => ready = back,
            }
        }
        tokio::time::sleep(REFILL_DELAY).await;
    }
}

#[cfg(test)]
mod tests;
