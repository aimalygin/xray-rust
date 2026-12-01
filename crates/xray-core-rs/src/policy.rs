use std::io;
use std::time::Duration;

use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use xray_config::CoreConfig;

use crate::connection::ConnectionTraffic;

mod relay_buffer;
#[cfg(target_os = "linux")]
mod splice;
mod split_relay;
#[cfg(target_os = "linux")]
pub(crate) use splice::copy_bidirectional_with_splice;
pub(crate) use split_relay::copy_split_with_idle_timeout;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_UPLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_COPY_BUFFER_SIZE: usize = 128 * 1024;
const INITIAL_COPY_BUFFER_SIZE: usize = 4 * 1024;
const MIN_COPY_BUFFER_SIZE: usize = 1024;
const MAX_COPY_BUFFER_SIZE: usize = 1024 * 1024;
const COPY_FLUSH_THRESHOLD: usize = 64 * 1024;
const COPY_FLUSH_INTERVAL: Duration = Duration::from_millis(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectivePolicy {
    pub handshake: Duration,
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    pub buffer_size: Option<usize>,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            handshake: DEFAULT_HANDSHAKE_TIMEOUT,
            conn_idle: DEFAULT_CONN_IDLE_TIMEOUT,
            uplink_only: DEFAULT_UPLINK_ONLY_TIMEOUT,
            downlink_only: DEFAULT_DOWNLINK_ONLY_TIMEOUT,
            buffer_size: None,
        }
    }
}

impl EffectivePolicy {
    /// Like the `connIdle` bound, each half-close phase takes the shorter of
    /// the inbound and outbound levels.
    pub(crate) fn relay_timeouts(self, outbound: Self) -> RelayTimeouts {
        RelayTimeouts {
            conn_idle: self.conn_idle.min(outbound.conn_idle),
            uplink_only: self.uplink_only.min(outbound.uplink_only),
            downlink_only: self.downlink_only.min(outbound.downlink_only),
        }
    }

    pub(crate) fn relay_buffer_size(self) -> usize {
        self.buffer_size
            .map(|size_kib| size_kib.saturating_mul(1024))
            .unwrap_or(DEFAULT_COPY_BUFFER_SIZE)
            .clamp(MIN_COPY_BUFFER_SIZE, MAX_COPY_BUFFER_SIZE)
    }
}

/// Inactivity bounds of one relayed stream. As in Xray-core's outbound
/// handlers, `conn_idle` applies while both directions are open; once the
/// client finished sending, the timer switches to `downlink_only`, and once
/// the server finished sending, to `uplink_only`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayTimeouts {
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
}

impl RelayTimeouts {
    #[cfg(test)]
    pub(crate) fn uniform(timeout: Duration) -> Self {
        Self {
            conn_idle: timeout,
            uplink_only: timeout,
            downlink_only: timeout,
        }
    }
}

const ACCEPT_BACKOFF_INITIAL_DELAY: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX_DELAY: Duration = Duration::from_secs(1);

// A client that resets while queued in the backlog surfaces ECONNABORTED from
// accept(); that is not resource exhaustion, so pausing the listener for it
// would stall unrelated clients (Go's poller retries it silently).
pub(crate) fn accept_error_wants_backoff(kind: io::ErrorKind) -> bool {
    kind != io::ErrorKind::ConnectionAborted
}

// Accept errors such as EMFILE stay hot until fds free up; retrying without a
// pause turns the listener loop into a busy spin that starves the process.
#[derive(Debug, Default)]
pub(crate) struct AcceptBackoff {
    delay: Option<Duration>,
}

impl AcceptBackoff {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.delay.unwrap_or(ACCEPT_BACKOFF_INITIAL_DELAY);
        self.delay = Some((delay * 2).min(ACCEPT_BACKOFF_MAX_DELAY));
        delay
    }

    pub(crate) fn reset(&mut self) {
        self.delay = None;
    }

    pub(crate) fn is_backing_off(&self) -> bool {
        self.delay.is_some()
    }
}

pub(crate) fn effective_policy_for_level(
    config: &CoreConfig,
    level: Option<u32>,
) -> EffectivePolicy {
    let level = level.unwrap_or(0);
    let Some(policy) = config.policy.levels.get(&level) else {
        return EffectivePolicy::default();
    };
    let defaults = EffectivePolicy::default();
    EffectivePolicy {
        handshake: policy.handshake.map(seconds).unwrap_or(defaults.handshake),
        conn_idle: policy.conn_idle.map(seconds).unwrap_or(defaults.conn_idle),
        uplink_only: policy
            .uplink_only
            .map(seconds)
            .unwrap_or(defaults.uplink_only),
        downlink_only: policy
            .downlink_only
            .map(seconds)
            .unwrap_or(defaults.downlink_only),
        buffer_size: policy
            .buffer_size
            .and_then(|size| usize::try_from(size).ok())
            .filter(|size| *size > 0),
    }
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

#[cfg(test)]
pub(crate) async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    timeouts: RelayTimeouts,
    buffer_size: usize,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_idle_timeout_inner(a, b, timeouts, buffer_size, None).await
}

pub(crate) async fn copy_bidirectional_with_idle_timeout_and_traffic<A, B>(
    a: &mut A,
    b: &mut B,
    timeouts: RelayTimeouts,
    buffer_size: usize,
    traffic: &ConnectionTraffic,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_idle_timeout_inner(a, b, timeouts, buffer_size, Some(traffic)).await
}

async fn copy_bidirectional_with_idle_timeout_inner<A, B>(
    a: &mut A,
    b: &mut B,
    timeouts: RelayTimeouts,
    buffer_size: usize,
    traffic: Option<&ConnectionTraffic>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = split(a);
    let (mut b_read, mut b_write) = split(b);
    let (activity_tx, activity_rx) = mpsc::channel(1);
    let a_to_b_eof = std::sync::atomic::AtomicBool::new(false);
    let b_to_a_eof = std::sync::atomic::AtomicBool::new(false);
    let a_to_b = copy_direction_with_counter(
        &mut a_read,
        &mut b_write,
        SignalActivity {
            tx: activity_tx.clone(),
            eof: &a_to_b_eof,
        },
        buffer_size,
        traffic.map(|traffic| &traffic.uplink_bytes),
    );
    let b_to_a = copy_direction_with_counter(
        &mut b_read,
        &mut a_write,
        SignalActivity {
            tx: activity_tx,
            eof: &b_to_a_eof,
        },
        buffer_size,
        traffic.map(|traffic| &traffic.downlink_bytes),
    );
    relay_until_done_or_idle(
        a_to_b,
        b_to_a,
        activity_rx,
        &a_to_b_eof,
        &b_to_a_eof,
        timeouts,
    )
    .await
}

/// Runs the two directions of a relay to their ends under its inactivity
/// bounds. Each direction reports what it moved on `activity_rx` and records
/// reader EOF flags so a backpressure-stalled writer does not mask a half-close.
pub(super) async fn relay_until_done_or_idle(
    a_to_b: impl std::future::Future<Output = io::Result<u64>>,
    b_to_a: impl std::future::Future<Output = io::Result<u64>>,
    mut activity_rx: mpsc::Receiver<()>,
    a_to_b_eof: &std::sync::atomic::AtomicBool,
    b_to_a_eof: &std::sync::atomic::AtomicBool,
    timeouts: RelayTimeouts,
) -> io::Result<(u64, u64)> {
    use std::sync::atomic::Ordering::Acquire;

    tokio::pin!(a_to_b, b_to_a);
    let mut a_to_b_result = None;
    let mut b_to_a_result = None;
    let mut idle = timeouts.conn_idle;
    let mut phase = (false, false);
    let idle_sleep = tokio::time::sleep(idle);
    tokio::pin!(idle_sleep);

    loop {
        if let (Some(a_to_b), Some(b_to_a)) = (a_to_b_result, b_to_a_result) {
            return Ok((a_to_b, b_to_a));
        }

        let half_closed = (
            a_to_b_result.is_some() || a_to_b_eof.load(Acquire),
            b_to_a_result.is_some() || b_to_a_eof.load(Acquire),
        );
        if half_closed != phase {
            phase = half_closed;
            idle = match phase {
                (true, true) => timeouts.downlink_only.min(timeouts.uplink_only),
                (true, false) => timeouts.downlink_only,
                (false, true) => timeouts.uplink_only,
                (false, false) => timeouts.conn_idle,
            };
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + idle);
        }

        tokio::select! {
            result = &mut a_to_b, if a_to_b_result.is_none() => {
                a_to_b_result = Some(result?);
            }
            result = &mut b_to_a, if b_to_a_result.is_none() => {
                b_to_a_result = Some(result?);
            }
            activity = activity_rx.recv() => {
                if activity.is_some() {
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle);
                }
            }
            () = &mut idle_sleep => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connection idle timeout"));
            }
        }
    }
}

#[cfg(test)]
async fn copy_direction<R, W>(
    reader: &mut ReadHalf<R>,
    writer: &mut WriteHalf<W>,
    activity: mpsc::Sender<()>,
    buffer_size: usize,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_direction_with_counter(reader, writer, activity, buffer_size, None).await
}

trait CopyActivity {
    fn record(&mut self, bytes: usize);
    fn reader_eof(&mut self) {}
}

pub(super) struct SignalActivity<'a> {
    pub(super) tx: mpsc::Sender<()>,
    pub(super) eof: &'a std::sync::atomic::AtomicBool,
}

impl CopyActivity for SignalActivity<'_> {
    #[inline]
    fn record(&mut self, _: usize) {
        let _ = self.tx.try_send(());
    }

    #[inline]
    fn reader_eof(&mut self) {
        self.eof.store(true, std::sync::atomic::Ordering::Release);
        let _ = self.tx.try_send(());
    }
}

impl CopyActivity for mpsc::Sender<()> {
    #[inline]
    fn record(&mut self, _: usize) {
        let _ = self.try_send(());
    }
}

#[derive(Default)]
struct ReaderWatch {
    lookahead: Option<u8>,
    eof: bool,
}

fn poll_watch_reader<R, A>(
    cx: &mut std::task::Context<'_>,
    reader: &mut R,
    watch: &mut ReaderWatch,
    activity: &mut A,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    A: CopyActivity,
{
    if watch.eof || watch.lookahead.is_some() {
        return Ok(());
    }
    let mut byte = [0u8; 1];
    let mut read_buf = tokio::io::ReadBuf::new(&mut byte);
    if let std::task::Poll::Ready(result) =
        std::pin::Pin::new(&mut *reader).poll_read(cx, &mut read_buf)
    {
        match result {
            Ok(()) if read_buf.filled().is_empty() => {
                watch.eof = true;
                activity.reader_eof();
            }
            Ok(()) => {
                watch.lookahead = Some(byte[0]);
            }
            Err(error) => {
                activity.reader_eof();
                return Err(error);
            }
        }
    }
    Ok(())
}

async fn write_all_watching_reader<R, W, A>(
    reader: &mut R,
    writer: &mut W,
    data: &[u8],
    watch: &mut ReaderWatch,
    activity: &mut A,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    A: CopyActivity,
{
    let mut written = 0usize;
    std::future::poll_fn(|cx| {
        while written < data.len() {
            match std::pin::Pin::new(&mut *writer).poll_write(cx, &data[written..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    written += n;
                    activity.record(n);
                }
                std::task::Poll::Ready(Err(error)) => return std::task::Poll::Ready(Err(error)),
                std::task::Poll::Pending => {
                    poll_watch_reader(cx, reader, watch, activity)?;
                    return std::task::Poll::Pending;
                }
            }
        }
        std::task::Poll::Ready(Ok(()))
    })
    .await
}

async fn flush_watching_reader<R, W, A>(
    reader: &mut R,
    writer: &mut W,
    watch: &mut ReaderWatch,
    activity: &mut A,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    A: CopyActivity,
{
    std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *writer).poll_flush(cx) {
        std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
        std::task::Poll::Pending => {
            poll_watch_reader(cx, reader, watch, activity)?;
            std::task::Poll::Pending
        }
    })
    .await
}

async fn copy_direction_with_counter<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut activity: impl CopyActivity,
    buffer_size: usize,
    counter: Option<&std::sync::atomic::AtomicU64>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;
    let mut unflushed = 0usize;
    // Start small so idle/chatty connections stay cheap; reads double toward
    // the cap only while they keep filling (bulk transfers), in a buffer the
    // process lends for as long as data keeps coming (`relay_buffer`).
    let buffer_cap = buffer_size.clamp(MIN_COPY_BUFFER_SIZE, MAX_COPY_BUFFER_SIZE);
    let mut buffer = relay_buffer::RelayBuffer::new(buffer_cap, &relay_buffer::PROCESS_POOL);
    let mut watch = ReaderWatch::default();
    let flush_deadline = tokio::time::sleep(COPY_FLUSH_INTERVAL);
    tokio::pin!(flush_deadline);

    loop {
        if watch.eof && watch.lookahead.is_none() {
            if unflushed > 0 {
                writer.flush().await?;
            }
            writer.shutdown().await?;
            return Ok(total);
        }

        tokio::select! {
            read = async {
                let mut hit_eof = false;
                let len = std::future::poll_fn(|cx| {
                    buffer.poll_read_prefixed(
                        cx,
                        std::pin::Pin::new(&mut *reader),
                        &mut watch.lookahead,
                        &mut hit_eof,
                    )
                })
                .await?;
                if hit_eof && len > 0 {
                    watch.eof = true;
                    activity.reader_eof();
                }
                Ok::<usize, io::Error>(len)
            } => {
                let len = read?;
                if len == 0 {
                    activity.reader_eof();
                    if unflushed > 0 {
                        writer.flush().await?;
                    }
                    writer.shutdown().await?;
                    return Ok(total);
                }

                write_all_watching_reader(
                    reader,
                    writer,
                    buffer.filled(len),
                    &mut watch,
                    &mut activity,
                )
                .await?;
                total = total.saturating_add(len as u64);
                if let Some(counter) = counter {
                    counter.fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
                }
                let was_clean = unflushed == 0;
                unflushed = unflushed.saturating_add(len);

                if unflushed >= COPY_FLUSH_THRESHOLD {
                    flush_watching_reader(reader, writer, &mut watch, &mut activity).await?;
                    unflushed = 0;
                } else if was_clean {
                    flush_deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + COPY_FLUSH_INTERVAL);
                }
            }
            () = &mut flush_deadline, if unflushed > 0 => {
                flush_watching_reader(reader, writer, &mut watch, &mut activity).await?;
                unflushed = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::pin::Pin;
    use std::sync::{atomic::Ordering, Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::sync::mpsc;
    use xray_config::{
        CoreConfig, OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig,
        StreamSecurity, StreamSettings, StreamTransport,
    };

    use super::{
        copy_bidirectional_with_idle_timeout, copy_direction, effective_policy_for_level,
        AcceptBackoff, RelayTimeouts,
    };

    #[derive(Default)]
    struct RecordingWriteState {
        bytes_written: usize,
        write_lengths: Vec<usize>,
        flushes: usize,
        shutdowns: usize,
    }

    struct RecordingIo {
        state: Arc<Mutex<RecordingWriteState>>,
    }

    struct ChunkedReadIo {
        remaining: usize,
        chunk_size: usize,
    }

    impl AsyncRead for ChunkedReadIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let len = self.remaining.min(self.chunk_size).min(buf.remaining());
            buf.initialize_unfilled_to(len).fill(0);
            buf.advance(len);
            self.remaining -= len;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ChunkedReadIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for RecordingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut state = self.state.lock().unwrap();
            state.bytes_written += buf.len();
            state.write_lengths.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.state.lock().unwrap().flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.state.lock().unwrap().shutdowns += 1;
            Poll::Ready(Ok(()))
        }
    }

    fn config_with_policy(level: u32, policy: PolicyLevelConfig) -> CoreConfig {
        CoreConfig {
            inbounds: Vec::new(),
            outbounds: vec![OutboundConfig {
                mux: None,
                tag: Some("direct".to_owned()),
                proxy_settings: None,
                stream: StreamSettings {
                    network: xray_config::Network::Tcp,
                    transport: StreamTransport::Raw,
                    security: StreamSecurity::None,
                    quic_params: None,
                    tcp_fragment: None,
                    tcp_header_custom: None,
                    udp_header_custom: None,
                    tcp_sudoku: None,
                    tcp_xmc: None,
                    udp_xdns: None,
                    udp_realm: None,
                    udp_xicmp: None,
                    udp_salamander: None,
                    raw_http_header: None,
                    udp_sudoku: None,
                    udp_noise: None,
                    socket_options: None,
                },
                settings: OutboundSettings::Freedom(Default::default()),
            }],
            default_outbound_tag: Some("direct".to_owned()),
            routing: Default::default(),
            observatory: None,
            burst_observatory: None,
            dns: Default::default(),
            policy: PolicyConfig {
                levels: BTreeMap::from([(level, policy)]),
                system: Default::default(),
            },
        }
    }

    #[test]
    fn effective_policy_uses_configured_level_values() {
        let config = config_with_policy(
            7,
            PolicyLevelConfig {
                handshake: Some(3),
                conn_idle: Some(4),
                uplink_only: Some(5),
                downlink_only: Some(6),
                buffer_size: Some(8),
                ..Default::default()
            },
        );

        let policy = effective_policy_for_level(&config, Some(7));

        assert_eq!(policy.handshake, Duration::from_secs(3));
        assert_eq!(policy.conn_idle, Duration::from_secs(4));
        assert_eq!(policy.uplink_only, Duration::from_secs(5));
        assert_eq!(policy.downlink_only, Duration::from_secs(6));
        assert_eq!(policy.buffer_size, Some(8));
    }

    #[test]
    fn effective_policy_defaults_missing_level_to_compatible_values() {
        let config = config_with_policy(1, PolicyLevelConfig::default());

        let policy = effective_policy_for_level(&config, Some(9));

        assert_eq!(policy.handshake, Duration::from_secs(10));
        assert_eq!(policy.conn_idle, Duration::from_secs(300));
        // Xray-core features/policy SessionDefault: both half-close timeouts are 1 s.
        assert_eq!(policy.uplink_only, Duration::from_secs(1));
        assert_eq!(policy.downlink_only, Duration::from_secs(1));
        assert_eq!(policy.buffer_size, None);
    }

    #[test]
    fn relay_timeouts_take_the_shorter_level_in_each_phase() {
        let config = config_with_policy(
            1,
            PolicyLevelConfig {
                conn_idle: Some(30),
                uplink_only: Some(7),
                downlink_only: Some(0),
                ..Default::default()
            },
        );
        let inbound = effective_policy_for_level(&config, Some(0));
        let outbound = effective_policy_for_level(&config, Some(1));

        assert_eq!(
            inbound.relay_timeouts(outbound),
            RelayTimeouts {
                conn_idle: Duration::from_secs(30),
                uplink_only: Duration::from_secs(1),
                downlink_only: Duration::ZERO,
            }
        );
    }

    fn half_close_timeouts() -> RelayTimeouts {
        RelayTimeouts {
            conn_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(5),
            downlink_only: Duration::from_secs(2),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_uses_downlink_only_after_client_finishes_sending() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (mut right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut left, &mut right, half_close_timeouts(), 4096)
                .await
        });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");

        // Response activity keeps refreshing the downlink-only deadline.
        tokio::time::advance(Duration::from_millis(1900)).await;
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(101)).await;
        // The paused clock would auto-advance to connIdle; the deadline is already due.
        let relayed = tokio::time::timeout(Duration::from_millis(1), relay)
            .await
            .expect("half-close timeout");
        assert_eq!(
            relayed.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_uses_uplink_only_after_server_finishes_sending() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (mut right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut left, &mut right, half_close_timeouts(), 4096)
                .await
        });
        server.write_all(b"banner").await.unwrap();
        server.shutdown().await.unwrap();
        let mut banner = Vec::new();
        client.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"banner");

        tokio::time::advance(Duration::from_millis(4900)).await;
        client.write_all(b"upload").await.unwrap();
        let mut upload = [0; 6];
        server.read_exact(&mut upload).await.unwrap();
        tokio::time::advance(Duration::from_millis(4900)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(101)).await;
        // The paused clock would auto-advance to connIdle; the deadline is already due.
        let relayed = tokio::time::timeout(Duration::from_millis(1), relay)
            .await
            .expect("half-close timeout");
        assert_eq!(
            relayed.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn copy_bidirectional_returns_idle_timeout() {
        let (mut left, _right_peer) = tokio::io::duplex(64);
        let (mut right, _left_peer) = tokio::io::duplex(64);

        let error = copy_bidirectional_with_idle_timeout(
            &mut left,
            &mut right,
            RelayTimeouts::uniform(Duration::from_millis(1)),
            8 * 1024,
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_activity_in_either_direction_extends_idle_deadline() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (mut right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                &mut right,
                RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
            )
            .await
        });
        tokio::task::yield_now().await;
        for reverse in [false, true, false, true] {
            tokio::time::advance(Duration::from_secs(4)).await;
            let (sender, receiver) = if reverse {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            sender.write_all(b"active").await.unwrap();
            let mut received = [0; 6];
            receiver.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"active");
            assert!(!relay.is_finished());
        }
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn relay_preserves_half_close_backpressure_and_traffic_counts() {
        let (mut left, mut client) = tokio::io::duplex(16);
        let (mut right, mut server) = tokio::io::duplex(16);
        let traffic = Arc::new(crate::connection::ConnectionTraffic::default());
        let relay_traffic = traffic.clone();
        let relay = tokio::spawn(async move {
            super::copy_bidirectional_with_idle_timeout_and_traffic(
                &mut left,
                &mut right,
                RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
                &relay_traffic,
            )
            .await
        });
        let client = async move {
            client.write_all(&[7; 1024]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, vec![9; 2048]);
        };
        let server = async move {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, vec![7; 1024]);
            server.write_all(&[9; 2048]).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let ((), (), copied) = tokio::join!(client, server, relay);
        assert_eq!(copied.unwrap().unwrap(), (1024, 2048));
        assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), 1024);
        assert_eq!(traffic.downlink_bytes.load(Ordering::Relaxed), 2048);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_blocked_write_allows_reverse_traffic_then_times_out() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (mut right, mut server) = tokio::io::duplex(1);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                &mut right,
                RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
            )
            .await
        });
        client.write_all(&[1; 64]).await.unwrap();
        // No server read: forwarding the request must block on the tiny buffer.
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn copy_direction_flushes_after_forwarding_chunk() {
        let (reader_io, mut reader_peer) = tokio::io::duplex(64);
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let (activity_tx, _activity_rx) = mpsc::channel(1);

        reader_peer.write_all(b"hello").await.unwrap();
        reader_peer.shutdown().await.unwrap();
        let copied = copy_direction(&mut reader, &mut writer, activity_tx, 8 * 1024)
            .await
            .unwrap();

        let state = state.lock().unwrap();
        assert_eq!(copied, 5);
        assert_eq!(state.bytes_written, 5);
        assert_eq!(state.flushes, 1);
        assert_eq!(state.shutdowns, 1);
    }

    #[tokio::test]
    async fn copy_direction_coalesces_flushes_and_activity_notifications() {
        let reader_io = ChunkedReadIo {
            remaining: 128 * 1024,
            chunk_size: 8 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let (activity_tx, mut activity_rx) = mpsc::channel(1);

        let copied = copy_direction(&mut reader, &mut writer, activity_tx, 8 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 128 * 1024);
        assert_eq!(state.lock().unwrap().flushes, 2);
        assert!(activity_rx.try_recv().is_ok());
        assert!(activity_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn copy_direction_grows_buffer_toward_cap_on_full_reads() {
        let reader_io = ChunkedReadIo {
            remaining: 1024 * 1024,
            chunk_size: 1024 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let (activity_tx, _activity_rx) = mpsc::channel(1);

        let copied = copy_direction(&mut reader, &mut writer, activity_tx, 128 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 1024 * 1024);
        let state = state.lock().unwrap();
        assert_eq!(
            state.write_lengths[..6],
            [
                4 * 1024,
                8 * 1024,
                16 * 1024,
                32 * 1024,
                64 * 1024,
                128 * 1024
            ]
        );
        let (last, steady) = state.write_lengths[6..].split_last().unwrap();
        assert!(steady.iter().all(|len| *len == 128 * 1024));
        assert!(*last <= 128 * 1024);
    }

    #[tokio::test]
    async fn copy_direction_keeps_buffer_at_configured_cap_when_small() {
        let reader_io = ChunkedReadIo {
            remaining: 8 * 1024,
            chunk_size: 8 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let (activity_tx, _activity_rx) = mpsc::channel(1);

        let copied = copy_direction(&mut reader, &mut writer, activity_tx, 4 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 8 * 1024);
        let state = state.lock().unwrap();
        assert!(state.write_lengths.iter().all(|len| *len <= 4 * 1024));
    }

    #[tokio::test]
    #[ignore = "manual relay throughput microbenchmark"]
    async fn relay_copy_microbenchmark() {
        const BYTES: usize = 64 * 1024 * 1024;
        let reader_io = ChunkedReadIo {
            remaining: BYTES,
            chunk_size: 32 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let (activity_tx, _activity_rx) = mpsc::channel(1);
        let started = std::time::Instant::now();

        let copied = copy_direction(&mut reader, &mut writer, activity_tx, 32 * 1024)
            .await
            .expect("relay benchmark should complete");
        let elapsed = started.elapsed();
        let mib_per_second = copied as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

        eprintln!(
            "relay_copy_microbenchmark bytes={copied} elapsed_ms={} mib_per_second={mib_per_second:.1}",
            elapsed.as_millis()
        );
        assert_eq!(copied as usize, BYTES);
    }

    #[test]
    fn accept_error_backoff_skips_connection_aborted() {
        use std::io;

        assert!(!super::accept_error_wants_backoff(
            io::ErrorKind::ConnectionAborted
        ));
        assert!(super::accept_error_wants_backoff(io::ErrorKind::Other));
        assert!(super::accept_error_wants_backoff(io::ErrorKind::WouldBlock));
    }

    #[test]
    fn accept_backoff_escalates_delays_up_to_the_cap() {
        let mut backoff = AcceptBackoff::new();

        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(20));
        assert_eq!(backoff.next_delay(), Duration::from_millis(40));

        let mut last = Duration::ZERO;
        for _ in 0..16 {
            last = backoff.next_delay();
        }
        assert_eq!(last, Duration::from_secs(1));
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn accept_backoff_reset_returns_to_the_initial_delay() {
        let mut backoff = AcceptBackoff::new();
        assert!(!backoff.is_backing_off());

        backoff.next_delay();
        backoff.next_delay();
        assert!(backoff.is_backing_off());

        backoff.reset();
        assert!(!backoff.is_backing_off());
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }

    #[test]
    fn relay_buffer_size_interprets_policy_value_as_kibibytes() {
        let policy = super::EffectivePolicy {
            buffer_size: Some(32),
            ..Default::default()
        };

        assert_eq!(policy.relay_buffer_size(), 32 * 1024);
    }

    #[test]
    fn relay_buffer_size_caps_untrusted_configuration() {
        let policy = super::EffectivePolicy {
            buffer_size: Some(usize::MAX),
            ..Default::default()
        };

        assert_eq!(policy.relay_buffer_size(), 1024 * 1024);
    }

    struct ErrorAfterInitReader {
        sent_init: bool,
    }

    impl AsyncRead for ErrorAfterInitReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if !self.sent_init {
                self.sent_init = true;
                buf.put_slice(b"init");
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset,
            )))
        }
    }

    impl AsyncWrite for ErrorAfterInitReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PendingWriteIo {
        write_attempts: Arc<std::sync::atomic::AtomicU64>,
    }

    impl AsyncRead for PendingWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PendingWriteIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.write_attempts.fetch_add(1, Ordering::Relaxed);
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_stalled_write_switches_to_downlink_only_when_client_half_closes() {
        let (mut client, mut inbound) = tokio::io::duplex(64);
        let (mut outbound, _server) = tokio::io::duplex(1);
        let timeouts = half_close_timeouts();

        client.write_all(&[0xab; 64]).await.unwrap();
        client.shutdown().await.unwrap();

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut inbound, &mut outbound, timeouts, 4 * 1024)
                .await
        });
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(
            !relay.is_finished(),
            "relay must stay alive until downlink_only (2s) elapses"
        );

        tokio::time::advance(Duration::from_millis(101)).await;
        let result = tokio::time::timeout(Duration::from_millis(1), relay)
            .await
            .expect("relay did not switch from 300s conn_idle to 2s downlink_only")
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_stalled_write_preserves_buffered_data_when_server_drains_before_downlink_only() {
        let (mut client, mut inbound) = tokio::io::duplex(64);
        let (mut outbound, server) = tokio::io::duplex(1);
        let timeouts = half_close_timeouts();

        let payload: Vec<u8> = (0u8..64).collect();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut inbound, &mut outbound, timeouts, 4 * 1024)
                .await
        });
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());

        let (mut srv_read, mut srv_write) = tokio::io::split(server);
        let (received, _) = tokio::join!(
            async {
                let mut buf = Vec::new();
                srv_read.read_to_end(&mut buf).await.unwrap();
                buf
            },
            async {
                srv_write.write_all(b"ok").await.unwrap();
                srv_write.shutdown().await.unwrap();
            }
        );
        assert_eq!(received, payload);

        let mut client_resp = Vec::new();
        client.read_to_end(&mut client_resp).await.unwrap();
        assert_eq!(client_resp, b"ok");
        assert_eq!(relay.await.unwrap().unwrap(), (64, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_stalled_write_preserves_lookahead_byte_order_under_backpressure() {
        let (mut client, mut inbound) = tokio::io::duplex(256);
        let (mut outbound, mut server) = tokio::io::duplex(1);
        let timeouts = half_close_timeouts();

        let first: Vec<u8> = (0u8..64).collect();
        let second: Vec<u8> = (64u8..74).collect();
        client.write_all(&first).await.unwrap();

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut inbound, &mut outbound, timeouts, 4 * 1024)
                .await
        });
        tokio::task::yield_now().await;

        // Write follow-up bytes while writer is stalled so lookahead captures a byte.
        client.write_all(&second).await.unwrap();
        client.shutdown().await.unwrap();
        tokio::task::yield_now().await;

        let mut received = Vec::new();
        let drain_srv = async {
            server.read_to_end(&mut received).await.unwrap();
            server.shutdown().await.unwrap();
        };
        drain_srv.await;
        let expected: Vec<u8> = (0u8..74).collect();
        assert_eq!(received, expected);
        assert_eq!(relay.await.unwrap().unwrap(), (74, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_stalled_write_aborts_immediately_on_reader_error() {
        let mut reader_io = ErrorAfterInitReader { sent_init: false };
        let write_attempts = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut stalled_writer = PendingWriteIo {
            write_attempts: Arc::clone(&write_attempts),
        };
        let timeouts = half_close_timeouts();

        let err = tokio::time::timeout(
            Duration::from_millis(50),
            copy_bidirectional_with_idle_timeout(
                &mut reader_io,
                &mut stalled_writer,
                timeouts,
                4 * 1024,
            ),
        )
        .await
        .expect("stalled writer did not abort on reader reset")
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(
            write_attempts.load(Ordering::Relaxed) >= 1,
            "stalled writer path must be entered before catching reader reset"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_stalled_write_completes_when_slow_drain_exceeds_downlink_only() {
        let (mut client, mut inbound) = tokio::io::duplex(256);
        let (mut outbound, mut server) = tokio::io::duplex(16);
        let timeouts = half_close_timeouts();

        let payload = vec![0x5a; 80];
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut inbound, &mut outbound, timeouts, 4 * 1024)
                .await
        });
        tokio::task::yield_now().await;

        let mut received = Vec::new();
        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(750)).await;
            tokio::task::yield_now().await;
            assert!(
                !relay.is_finished(),
                "relay prematurely timed out while outbound write was still making progress"
            );
            let mut chunk = [0u8; 16];
            server.read_exact(&mut chunk).await.unwrap();
            received.extend_from_slice(&chunk);
        }
        assert_eq!(server.read_to_end(&mut received).await.unwrap(), 0);
        server.shutdown().await.unwrap();
        assert_eq!(received, payload);
        assert_eq!(relay.await.unwrap().unwrap(), (80, 0));
    }
}
