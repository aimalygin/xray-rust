//! Freedom's `firewall`, once `finalRules`, applied as Xray-core v26.12.22's
//! freedom applies it: the first rule that applies to an address decides, and
//! a blocked connection gets the rule's reply and is held open, discarding
//! what the client sends, until the client is done or the rule's block delay
//! passes.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use xray_config::{
    deciding_final_rule, FreedomFinalReply, FreedomFinalRule, FreedomRuleAction, Network,
};
use xray_routing::{Target, TargetAddr};
use xray_transport::{DnsResolver, TransportError, TransportStream};

/// Xray-core's block delay when a rule sets none, in seconds.
const DEFAULT_BLOCK_DELAY_SECS: (u32, u32) = (30, 90);

/// The rule that blocks one of `addresses`: Xray-core blocks the whole
/// connection when the rule deciding any one of them blocks.
pub(crate) fn blocking_rule(
    rules: &[FreedomFinalRule],
    network: Network,
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Option<&FreedomFinalRule> {
    addresses.into_iter().find_map(|address| {
        deciding_final_rule(rules, network, address.ip(), address.port())
            .filter(|rule| rule.action == FreedomRuleAction::Block)
    })
}

/// Whether the rule deciding `address` blocks it.
pub(crate) fn blocks(rules: &[FreedomFinalRule], network: Network, address: SocketAddr) -> bool {
    blocking_rule(rules, network, [address]).is_some()
}

/// The address that stands for the domain `target` when the first rule blocks
/// every destination: Xray-core blocks the connection then without looking
/// the domain up.
pub(crate) fn blocked_unresolved(
    rules: &[FreedomFinalRule],
    target: &Target,
) -> Option<SocketAddr> {
    let rule = rules.first()?;
    let blocks_all = rule.action == FreedomRuleAction::Block
        && rule.port_ranges.is_none()
        && rule.ip_matchers.is_none()
        && rule.networks.as_ref().is_none_or(|networks| {
            networks.contains(&Network::Tcp) && networks.contains(&Network::Udp)
        });
    (blocks_all && matches!(target.addr, TargetAddr::Domain(_)))
        .then(|| SocketAddr::from(([0, 0, 0, 0], target.port)))
}

/// Resolves a freedom UDP destination to the address its datagrams go to.
/// With `rules`, the second value holds every address the destination has,
/// since Xray-core checks them all before it dials; otherwise it is empty.
pub(crate) async fn resolve_udp_destination(
    target: &Target,
    resolver: &dyn DnsResolver,
    rules: &[FreedomFinalRule],
) -> Result<(SocketAddr, Vec<SocketAddr>), TransportError> {
    let checked = !rules.is_empty();
    if let Some(blocked) = blocked_unresolved(rules, target) {
        return Ok((blocked, vec![blocked]));
    }
    match &target.addr {
        TargetAddr::Ip(ip) => {
            let address = SocketAddr::new(*ip, target.port);
            Ok((address, if checked { vec![address] } else { Vec::new() }))
        }
        TargetAddr::Domain(domain) if checked => {
            let addresses = resolver
                .resolve_all(domain, target.port)
                .await?
                .socket_addrs()
                .to_vec();
            let first = addresses
                .first()
                .copied()
                .ok_or_else(|| TransportError::NoResolvedAddress(domain.clone(), target.port))?;
            Ok((first, addresses))
        }
        TargetAddr::Domain(domain) => {
            Ok((resolver.resolve(domain, target.port).await?, Vec::new()))
        }
    }
}

/// How long `rule` holds a blocked connection: whole seconds drawn uniformly
/// from its range.
pub(crate) fn block_delay(rule: &FreedomFinalRule) -> Duration {
    let (min, max) = rule.block_delay.map_or(DEFAULT_BLOCK_DELAY_SECS, |delay| {
        (delay.min_secs, delay.max_secs)
    });
    Duration::from_secs(rand::thread_rng().gen_range(min..=max).into())
}

/// The size of Xray-core's `buf.Buffer`.
const REPLY_DATAGRAM_LEN: usize = 8192;

/// Xray-core's fixed HTTP/1.1 403 response for a firewall reply of type
/// `http`, byte for byte as Go's `http.Response.Write` emits it.
const HTTP_403_REPLY: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// What a blocked UDP flow answers first: the rule's reply in Xray-core's
/// buffers, a datagram for each.
pub(crate) fn reply_datagrams(rule: &FreedomFinalRule) -> Vec<Bytes> {
    let reply = Bytes::from(reply_bytes(rule));
    (0..reply.len())
        .step_by(REPLY_DATAGRAM_LEN)
        .map(|start| reply.slice(start..reply.len().min(start + REPLY_DATAGRAM_LEN)))
        .collect()
}

/// The bytes a blocked connection sends before it starts discarding.
pub(crate) fn reply_bytes(rule: &FreedomFinalRule) -> Vec<u8> {
    match &rule.reply {
        FreedomFinalReply::None => Vec::new(),
        FreedomFinalReply::Http => HTTP_403_REPLY.to_vec(),
        FreedomFinalReply::Custom(bytes) => bytes.clone(),
    }
}

/// A TCP connection a final rule blocked, standing in for the outbound
/// stream. A configured `reply` is read first; after it, writes are
/// discarded. Reads end once the client half-closes, and fail when the block
/// delay passes, which closes the whole connection as Xray-core interrupts
/// both directions then.
pub(crate) struct BlockedStream {
    delay: Pin<Box<Sleep>>,
    reply: Vec<u8>,
    reply_offset: usize,
    client_done: bool,
    reader: Option<Waker>,
}

impl BlockedStream {
    pub(crate) fn new(delay: Duration) -> Self {
        Self::with_reply(delay, Vec::new())
    }

    pub(crate) fn with_reply(delay: Duration, reply: Vec<u8>) -> Self {
        Self {
            delay: Box::pin(tokio::time::sleep_until(
                Instant::now().checked_add(delay).unwrap_or_else(far_future),
            )),
            reply,
            reply_offset: 0,
            client_done: false,
            reader: None,
        }
    }
}

/// tokio's own fallback for a deadline it cannot represent.
fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86_400 * 365 * 30)
}

impl AsyncRead for BlockedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.reply_offset < self.reply.len() {
            let remaining = &self.reply[self.reply_offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.reply_offset += count;
            return Poll::Ready(Ok(()));
        }
        if self.client_done {
            return Poll::Ready(Ok(()));
        }
        if self.delay.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "blocked by a freedom final rule",
            )));
        }
        self.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for BlockedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.client_done = true;
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl TransportStream for BlockedStream {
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

#[cfg(test)]
mod tests;
