use std::io;
use std::time::Duration;

use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::io::{ReadHalf, WriteHalf};
use xray_config::CoreConfig;

use crate::connection::ConnectionTraffic;
use crate::outbound::TcpOutbound;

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

/// Policy for a pending TCP open. The tunnel outbounds treat a zero
/// handshake as no policy deadline and keep their own transport limits.
pub(crate) fn tcp_outbound_policy(
    config: &CoreConfig,
    inbound: EffectivePolicy,
    outbound: &TcpOutbound,
) -> (Option<Duration>, EffectivePolicy) {
    let outbound = outbound.primary();
    let level = match outbound {
        TcpOutbound::Freedom(_) => return (Some(inbound.handshake), inbound),
        TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_) | TcpOutbound::Masque(_) => 0,
        TcpOutbound::Trojan(outbound) => outbound.level(),
        TcpOutbound::Socks(outbound) => outbound.level(),
        TcpOutbound::Http(outbound) => outbound.level(),
        TcpOutbound::Vmess(outbound) => outbound.level(),
        TcpOutbound::Shadowsocks2022(outbound) => outbound.level(),
        TcpOutbound::Vless(outbound) => outbound.user().level,
        TcpOutbound::Chained { .. } => unreachable!("primary outbound is never a chain wrapper"),
    };
    let policy = effective_policy_for_level(config, Some(level));
    let handshake = policy.handshake;
    let open_timeout = match outbound {
        TcpOutbound::Masque(_) => {
            (!handshake.is_zero()).then(|| crate::outbound::masque::open_timeout(handshake))
        }
        TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_) => {
            (!handshake.is_zero()).then_some(handshake)
        }
        _ => Some(handshake),
    };
    (open_timeout, policy)
}

/// `future` under `timeout`, or to its end without one: `None` when the
/// timeout ran out first.
///
/// What it returns is `future` itself with the timer beside it. An `async fn`
/// here held `future` twice, as its argument and where it awaited it, and
/// every flow kept the largest future it passes through here at that size.
pub(crate) fn await_with_optional_timeout<F>(
    timeout: Option<Duration>,
    future: F,
) -> impl std::future::Future<Output = Option<F::Output>>
where
    F: std::future::Future,
{
    use futures_util::future::Either;
    use futures_util::FutureExt as _;

    match timeout {
        Some(timeout) => Either::Left(tokio::time::timeout(timeout, future).map(Result::ok)),
        None => Either::Right(future.map(Some)),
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

/// The relay itself, not a future around it: a second one would hold the
/// arguments again for as long as the connection lives.
pub(crate) fn copy_bidirectional_with_idle_timeout_and_traffic<'a, A, B>(
    a: &'a mut A,
    b: &'a mut B,
    timeouts: RelayTimeouts,
    buffer_size: usize,
    traffic: &'a ConnectionTraffic,
) -> impl std::future::Future<Output = io::Result<(u64, u64)>> + 'a
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_idle_timeout_inner(a, b, timeouts, buffer_size, Some(traffic))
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
    let activity = RelayActivity::default();
    let a_to_b = std::pin::pin!(copy_direction_with_counter(
        &mut a_read,
        &mut b_write,
        &activity,
        buffer_size,
        traffic.map(|traffic| &traffic.uplink_bytes),
    ));
    let b_to_a = std::pin::pin!(copy_direction_with_counter(
        &mut b_read,
        &mut a_write,
        &activity,
        buffer_size,
        traffic.map(|traffic| &traffic.downlink_bytes),
    ));
    relay_until_done_or_idle(a_to_b, b_to_a, &activity, timeouts).await
}

/// Whether a direction of a relay has moved bytes since the relay's idle
/// timer last asked.
///
/// The directions and the timer are parts of one future, polled by one task:
/// a direction moves bytes only while that future is being polled, and the
/// future asks after it has polled them. So a mark is enough, where a channel
/// between the directions and the timer cost every connection its own
/// allocations and woke the task once more for every burst it relayed.
#[derive(Default)]
struct RelayActivity(std::sync::atomic::AtomicBool);

impl RelayActivity {
    /// Whether a direction recorded bytes since the last call.
    fn take(&self) -> bool {
        // One task polls the directions and asks: nothing runs between the
        // load and the store.
        let moved = self.0.load(std::sync::atomic::Ordering::Relaxed);
        if moved {
            self.0.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        moved
    }
}

/// Runs the two directions of a relay to their ends under its inactivity
/// bounds. Each direction marks what it moved on `activity`.
///
/// The directions are pinned where their relay made them. Taken by value they
/// would be held twice for as long as the relay runs, once as this function
/// received them and once where it pinned them: two more of the largest
/// things a connection that carries nothing keeps.
async fn relay_until_done_or_idle(
    mut a_to_b: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<u64>>>,
    mut b_to_a: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<u64>>>,
    activity: &RelayActivity,
    timeouts: RelayTimeouts,
) -> io::Result<(u64, u64)> {
    use std::future::Future;
    use std::task::Poll;

    let mut a_to_b_result = None;
    let mut b_to_a_result = None;
    let mut idle = timeouts.conn_idle;
    let idle_sleep = tokio::time::sleep(idle);
    tokio::pin!(idle_sleep);
    // The direction polled first changes with every poll. A direction with
    // bytes always at hand could otherwise spend the whole of the task's
    // budget on each of them and leave the other none.
    let mut a_first = false;

    std::future::poll_fn(|cx| {
        a_first = !a_first;
        // A direction that ends changes which bound applies, and the bound
        // counts from that moment, as it does from any byte moved.
        let mut restart = false;
        for a_turn in [a_first, !a_first] {
            if a_turn && a_to_b_result.is_none() {
                match a_to_b.as_mut().poll(cx) {
                    Poll::Ready(Ok(total)) => {
                        a_to_b_result = Some(total);
                        idle = timeouts.downlink_only;
                        restart = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
            if !a_turn && b_to_a_result.is_none() {
                match b_to_a.as_mut().poll(cx) {
                    Poll::Ready(Ok(total)) => {
                        b_to_a_result = Some(total);
                        idle = timeouts.uplink_only;
                        restart = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
        }
        if let (Some(a_to_b), Some(b_to_a)) = (a_to_b_result, b_to_a_result) {
            return Poll::Ready(Ok((a_to_b, b_to_a)));
        }
        // Asked before the timer is, so bytes moved in this poll keep a
        // timer that came due during it from ending the relay.
        if activity.take() || restart {
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + idle);
        }
        idle_sleep.as_mut().poll(cx).map(|()| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection idle timeout",
            ))
        })
    })
    .await
}

#[cfg(test)]
async fn copy_direction<R, W>(
    reader: &mut ReadHalf<R>,
    writer: &mut WriteHalf<W>,
    activity: &RelayActivity,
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
}
impl CopyActivity for &RelayActivity {
    #[inline]
    fn record(&mut self, _: usize) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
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
    let flush_deadline = tokio::time::sleep(COPY_FLUSH_INTERVAL);
    tokio::pin!(flush_deadline);

    loop {
        tokio::select! {
            read = std::future::poll_fn(|cx| buffer.poll_read(cx, std::pin::Pin::new(&mut *reader))) => {
                let len = read?;
                if len == 0 {
                    if unflushed > 0 {
                        writer.flush().await?;
                    }
                    writer.shutdown().await?;
                    return Ok(total);
                }

                writer.write_all(buffer.filled(len)).await?;
                total = total.saturating_add(len as u64);
                if let Some(counter) = counter {
                    counter.fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
                }
                let was_clean = unflushed == 0;
                unflushed = unflushed.saturating_add(len);
                activity.record(len);

                if unflushed >= COPY_FLUSH_THRESHOLD {
                    writer.flush().await?;
                    unflushed = 0;
                } else if was_clean {
                    flush_deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + COPY_FLUSH_INTERVAL);
                }
            }
            () = &mut flush_deadline, if unflushed > 0 => {
                writer.flush().await?;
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
    use xray_config::{
        CoreConfig, OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig,
        StreamSecurity, StreamSettings, StreamTransport,
    };

    use super::{
        copy_bidirectional_with_idle_timeout, copy_direction, effective_policy_for_level,
        AcceptBackoff, RelayActivity, RelayTimeouts,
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
                    tcp_proxy_protocol: None,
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

    #[tokio::test(start_paused = true)]
    async fn tunnel_tcp_opens_skip_only_the_zero_policy_deadline() {
        use serde_json::json;

        let wireguard = json!({
            "protocol": "wireguard",
            "settings": {
                "secretKey": "4242424242424242424242424242424242424242424242424242424242424242",
                "address": ["10.44.0.2/32"],
                "peers": [{
                    "publicKey": "5353535353535353535353535353535353535353535353535353535353535353",
                    "endpoint": "server.example:51820",
                    "allowedIPs": ["0.0.0.0/0"]
                }]
            }
        });
        let hysteria = json!({
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "server.example", "port": 443},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"serverName": "server.example", "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": "synthetic-example-auth"}
            }
        });
        let masque = json!({
            "protocol": "masque",
            "settings": {"address": "server.example", "port": 443},
            "streamSettings": {"network": "masque", "security": "tls"}
        });
        let freedom = json!({"protocol": "freedom"});
        for (outbound, zero_timeout, positive_seconds) in [
            (wireguard, None, 4),
            (hysteria, None, 4),
            (masque, None, 14),
            (freedom, Some(Duration::ZERO), 4),
        ] {
            let config = json!({
                "policy": {"levels": {"0": {"handshake": 0}}},
                "outbounds": [outbound],
            });
            let mut config = xray_config::parse_xray_json(&config.to_string())
                .unwrap()
                .config;
            let outbound = crate::OutboundRouter::new(Arc::new(config.clone()))
                .select_tcp_outbound()
                .unwrap();
            let inbound = effective_policy_for_level(&config, Some(0));
            let (open_timeout, _, _) = crate::socks::tcp_relay_policy(&config, &inbound, &outbound);
            assert_eq!(open_timeout, zero_timeout);
            let delay = tokio::time::sleep(Duration::from_secs(1));
            assert_eq!(
                super::await_with_optional_timeout(open_timeout, delay).await,
                zero_timeout.is_none().then_some(()),
            );

            config.policy.levels.get_mut(&0).unwrap().handshake = Some(4);
            let inbound = effective_policy_for_level(&config, Some(0));
            let (open_timeout, _) = super::tcp_outbound_policy(&config, inbound, &outbound);
            assert_eq!(open_timeout, Some(Duration::from_secs(positive_seconds)));
            assert_eq!(
                super::await_with_optional_timeout(open_timeout, std::future::pending::<()>())
                    .await,
                None,
            );
        }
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

    #[tokio::test(start_paused = true)]
    async fn relay_polls_its_directions_first_in_turn() {
        // Each direction notes that it was polled, asks to be polled again,
        // and ends at its fourth poll.
        let polled = Mutex::new(Vec::new());
        let direction = |name: char| {
            let polled = &polled;
            let mut polls = 0;
            std::future::poll_fn(move |cx: &mut Context<'_>| {
                polled.lock().unwrap().push(name);
                polls += 1;
                if polls == 4 {
                    return Poll::Ready(Ok(u64::from(name)));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
        };
        let up = std::pin::pin!(direction('u'));
        let down = std::pin::pin!(direction('d'));
        let activity = RelayActivity::default();

        let relayed = super::relay_until_done_or_idle(
            up,
            down,
            &activity,
            RelayTimeouts::uniform(Duration::from_secs(10)),
        )
        .await
        .unwrap();

        assert_eq!(relayed, (u64::from('u'), u64::from('d')));
        assert_eq!(
            *polled.lock().unwrap(),
            ['u', 'd', 'd', 'u', 'u', 'd', 'd', 'u']
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_counts_its_idle_bound_from_the_bytes_a_poll_moved() {
        // The download marks bytes at every poll until it is told to stop;
        // the upload never moves any.
        let moving = std::sync::atomic::AtomicBool::new(true);
        let activity = RelayActivity::default();
        let up = std::pin::pin!(std::future::pending::<std::io::Result<u64>>());
        let down = std::pin::pin!(std::future::poll_fn(|_| {
            if moving.load(Ordering::Relaxed) {
                super::CopyActivity::record(&mut &activity, 1);
            }
            Poll::<std::io::Result<u64>>::Pending
        }));
        let relay = super::relay_until_done_or_idle(
            up,
            down,
            &activity,
            RelayTimeouts::uniform(Duration::from_secs(10)),
        );
        let mut relay = std::pin::pin!(relay);
        // Whether one poll of the relay ended it.
        let mut ended = |cx: &mut Context<'_>| {
            Poll::Ready(std::future::Future::poll(relay.as_mut(), cx).is_ready())
        };

        assert!(!std::future::poll_fn(&mut ended).await);
        // Polled a second short of the bound, with bytes moved: it starts over.
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        // Nothing moves any more, and the bound runs out ten seconds after
        // the last bytes.
        moving.store(false, Ordering::Relaxed);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert!(
            std::future::poll_fn(&mut ended).await,
            "idle for ten seconds"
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
        let activity = RelayActivity::default();

        reader_peer.write_all(b"hello").await.unwrap();
        reader_peer.shutdown().await.unwrap();
        let copied = copy_direction(&mut reader, &mut writer, &activity, 8 * 1024)
            .await
            .unwrap();

        let state = state.lock().unwrap();
        assert_eq!(copied, 5);
        assert_eq!(state.bytes_written, 5);
        assert_eq!(state.flushes, 1);
        assert_eq!(state.shutdowns, 1);
    }

    #[tokio::test]
    async fn copy_direction_coalesces_flushes_and_marks_its_activity() {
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
        let activity = RelayActivity::default();
        assert!(!activity.take(), "nothing has moved yet");

        let copied = copy_direction(&mut reader, &mut writer, &activity, 8 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 128 * 1024);
        assert_eq!(state.lock().unwrap().flushes, 2);
        assert!(activity.take());
        assert!(!activity.take(), "asking clears the mark");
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
        let activity = RelayActivity::default();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 128 * 1024)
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
        let activity = RelayActivity::default();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 4 * 1024)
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
        let activity = RelayActivity::default();
        let started = std::time::Instant::now();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 32 * 1024)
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
}
