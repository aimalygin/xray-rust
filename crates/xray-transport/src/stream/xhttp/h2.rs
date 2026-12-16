//! HTTP/2 wire engine for outbound XHTTP.
//!
//! The XHTTP mode layer composes request URIs and headers. This module owns
//! one reusable HTTP/2 connection plus the flow-controlled request and
//! response bodies opened on it. A streaming exchange is deliberately split
//! into independently pollable halves. Dropping either half before its clean
//! end cancels that exchange, while a shared reset handle keeps the reset
//! scoped to that stream and returns reserved capacity to the connection.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use h2::client::{self, ResponseFuture, SendRequest};
use h2::{FlowControl, Ping, PingPong, Reason, RecvStream, SendStream};
use http::{HeaderMap, Method, Request, StatusCode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};

use super::read_gate::{self, ConnectionStreams, FrameCounter, ReadGate, StreamUnread};
use crate::stream::h2_bdp::{BdpEstimator, BdpPings, BdpSampler};
use crate::{BoxedTransportStream, MemoryClass};

use super::config::{
    h2_stream_receive_window, XhttpConfig, XhttpConfigError, DEFAULT_H2_STREAM_RECEIVE_WINDOW,
    H2_CONNECTION_RECEIVE_WINDOW,
};

/// Matches x/net/http2's default stream receive credit. The HTTP/2 default
/// (65,535 bytes) limits a download to about 4.6 Mbit/s at RTT 113 ms even
/// when the connection window is larger (issue #28). Credit is replenished
/// only as the caller reads; this does not eagerly allocate a 4 MiB buffer.
const STREAM_WINDOW_SIZE: u32 = DEFAULT_H2_STREAM_RECEIVE_WINDOW;

/// Aggregate unread DATA credit remains bounded at 16 MiB per connection.
/// At the 4 MiB default, three full unread responses leave a complete stream
/// window for other traffic. Four can exhaust it until a consumer reads or cancels;
/// this is not an RSS bound (TLS, framing and application buffers add to it).
/// A constrained host's gated connections keep it on top of what their
/// streams hold and withhold (see `read_gate`).
const CONNECTION_WINDOW_SIZE: u32 = H2_CONNECTION_RECEIVE_WINDOW;

/// Stream credit goes back once a sixteenth of the opening window has been
/// read, so the sender keeps at least 15/16 of it. h2 alone waits for half the
/// remaining window, about 1.4 MB of a 4 MiB one, and at 113 ms that left our
/// downloads 28% behind Go's (`docs/issue28-client-comparison.md`). Go's
/// client returns credit every 4 KiB, x/net/http2's `inflowMinRefresh` and the
/// floor here, but a WINDOW_UPDATE for every read cost a fast download 16% of
/// its throughput.
const STREAM_WINDOW_UPDATE_FRACTION: u32 = 16;
const MIN_STREAM_WINDOW_UPDATE: u32 = 4 * 1024;

/// The stream window an adaptive connection without a read gate opens
/// with: a quarter of Go's, so that eight stalled downloads pin 8 MiB rather
/// than 32. A reader that keeps up grows it back to [`STREAM_WINDOW_SIZE`]
/// within two round trips. A constrained host's connections, which have a
/// gate, open every stream at the protocol's window instead (see
/// `read_gate`).
const CONSTRAINED_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;

/// Go's client never pings to grow a window, and a CDN sees every PING, so
/// sampling also stops once three samples in a row leave the window alone.
const BDP_IDLE_SAMPLES: u32 = 3;

/// The stream receive window an XHTTP H2 connection opens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2ReceiveWindow {
    /// Fixed credit per stream: Go's 4 MiB, or the configured value.
    Fixed(u32),
    /// Stream windows that follow their readers, up to `max`.
    ///
    /// With a read gate (a constrained host's connections), each stream
    /// opens at the protocol's 65,535 bytes, which the connection's SETTINGS
    /// carry, plus a share of an opening budget; its window grows by grants
    /// while its reader keeps up and shrinks while its queue stands, and the
    /// connection window is `connection` on top of what the streams hold
    /// unread and withhold (see `read_gate`). The gate, which pauses the
    /// connection's socket reads, is a backstop behind them.
    ///
    /// Without a gate, streams open at `initial` and grow as grpc-go's BDP
    /// estimator grows a window, on a connection window of `connection`.
    Adaptive {
        initial: u32,
        max: u32,
        connection: u32,
    },
}

impl H2ReceiveWindow {
    /// A configured window stays as configured. Otherwise a constrained host
    /// gets stream windows that follow their readers, up to the default.
    pub(crate) fn for_config(config: &XhttpConfig, class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained if !config.h2_stream_receive_window_configured => {
                Self::constrained(config.h2_stream_receive_window)
            }
            _ => Self::Fixed(config.h2_stream_receive_window),
        }
    }

    /// Connections without XHTTP settings use the same host policy as XHTTP
    /// with the window omitted. On constrained hosts each stream starts at
    /// 65,535 bytes and receives additional credit after the response headers.
    pub(crate) fn for_host(class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained => Self::constrained(STREAM_WINDOW_SIZE),
            MemoryClass::Standard => Self::Fixed(STREAM_WINDOW_SIZE),
        }
    }

    fn constrained(stream_window: u32) -> Self {
        Self::Adaptive {
            initial: CONSTRAINED_STREAM_WINDOW_SIZE.min(stream_window),
            max: stream_window,
            connection: CONNECTION_WINDOW_SIZE,
        }
    }

    /// The connection window: what a connection without a gate opens with
    /// and keeps, and what a gated adaptive one gives on top of what its
    /// streams hold unread and withhold.
    fn connection(self) -> u32 {
        match self {
            Self::Fixed(_) => CONNECTION_WINDOW_SIZE,
            Self::Adaptive { connection, .. } => connection,
        }
    }

    /// The most window a stream may have.
    fn max(self) -> u32 {
        match self {
            Self::Fixed(window) | Self::Adaptive { max: window, .. } => window,
        }
    }

    fn initial(self) -> u32 {
        match self {
            Self::Fixed(window)
            | Self::Adaptive {
                initial: window, ..
            } => window,
        }
    }

    /// The read credit a stream gathers before it goes back to the peer.
    fn update_threshold(self) -> u32 {
        (self.initial() / STREAM_WINDOW_UPDATE_FRACTION).max(MIN_STREAM_WINDOW_UPDATE)
    }
}

/// x/net/http2's `initialMaxConcurrentStreams`: the streams Go's client assumes
/// it may open before the server's SETTINGS arrive. Assuming one made the
/// first upload of a packet-up flow dial a second connection, a whole TLS
/// round trip, while the download held the only stream of a fresh one.
const INITIAL_MAX_SEND_STREAMS: usize = 100;

/// x/net/http2's `defaultMaxReadFrameSize`, which Xray's `http2.Transport`
/// (no `MaxReadFrameSize` set, `transport/internet/splithttp/dialer.go`)
/// advertises as `SETTINGS_MAX_FRAME_SIZE`.
const GO_MAX_READ_FRAME_SIZE: u32 = 1 << 20;

/// x/net/http2's `Transport.maxHeaderListSize` default (10 MiB), advertised as
/// `SETTINGS_MAX_HEADER_LIST_SIZE`.
const GO_MAX_HEADER_LIST_SIZE: u32 = 10 << 20;

/// Bounds the copy made by one [`AsyncWrite::poll_write`] call.
const MAX_UPLOAD_DATA_BYTES: usize = 16 * 1024;

/// x/net/http2's default `Transport.PingTimeout`.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/2 connection, request, and response failures.
#[derive(Debug, Error)]
pub enum H2Error {
    #[error(transparent)]
    Configuration(#[from] XhttpConfigError),
    #[error("HTTP/2 {context}: {source}")]
    Protocol {
        context: &'static str,
        #[source]
        source: h2::Error,
    },
    #[error("XHTTP HTTP/2 server returned status {status}")]
    UnexpectedStatus { status: StatusCode },
    #[error("HTTP/2 stream state lock is poisoned")]
    StatePoisoned,
    #[error("HTTP/2 response was already consumed")]
    ResponseConsumed,
    #[error("HTTP/2 request body is already closed")]
    RequestBodyClosed,
    #[error("HTTP/2 request stream is reset")]
    RequestBodyReset,
    #[error("HTTP/2 granted zero bytes of upload capacity")]
    ZeroCapacityGrant,
}

impl H2Error {
    pub(crate) fn is_remote_goaway_before_request_commit(&self) -> bool {
        matches!(
            self,
            Self::Protocol { context, source }
                if matches!(
                    *context,
                    "connection is not ready" | "request HEADERS could not be sent"
                ) && source.is_go_away()
                    && source.is_remote()
        )
    }
}

/// A reusable HTTP/2 client connection.
///
/// Clones share the underlying connection. Each request clones the h2
/// `SendRequest` handle again before waiting for readiness, which gives every
/// concurrent request its own pending slot.
#[derive(Clone, Debug)]
pub struct H2Client {
    send_request: SendRequest<Bytes>,
    driver: Arc<H2ConnectionDriver>,
    /// Where responses count the DATA they read, for an adaptive window.
    bdp: Option<Arc<BdpSampler>>,
    /// The streams whose DATA counts against a shared read gate.
    streams: Option<Arc<ConnectionStreams>>,
}

#[derive(Debug)]
struct H2ConnectionDriver {
    task: JoinHandle<Result<(), h2::Error>>,
}

impl H2Client {
    /// Whether the connection driver is still running.
    ///
    /// A graceful GOAWAY completes the driver successfully but still makes
    /// the connection unusable, so completion rather than failure is the
    /// retirement signal.
    pub fn is_live(&self) -> bool {
        !self.driver.task.is_finished()
    }

    /// The peer's currently advertised concurrent request-stream limit.
    ///
    /// Before the peer SETTINGS frame is processed this returns the
    /// conservative value installed by [`connect_h2_with_keepalive`]. Pool
    /// checkout uses it together with an atomic activity reservation so a
    /// request never waits behind a persistent stream on a saturated
    /// connection.
    pub fn current_max_send_streams(&self) -> usize {
        self.send_request.current_max_send_streams()
    }

    /// Sends one fixed request body and opens its status-200 response.
    ///
    /// An empty body sets END_STREAM on the request HEADERS. A non-empty body
    /// ends on its final DATA frame; no empty DATA frame is appended.
    pub async fn send_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2ResponseBody, H2Error> {
        if body.is_empty() {
            return self.start_fixed(request, body).await?.open().await;
        }

        let (mut upload, response) = self.open_request(request, false, Carries::Download).await?;

        // Poll the response while the fixed body is flowing. Servers may
        // reject a request before consuming it; observing that status here
        // prevents a large upload from waiting forever for a window the peer
        // deliberately stopped opening.
        let (_, response) = tokio::try_join!(upload.send_owned(body), response.open())?;
        Ok(response)
    }

    /// Sends one complete fixed request body without waiting for response
    /// HEADERS.
    ///
    /// Empty bodies set END_STREAM on the request HEADERS. Non-empty bodies
    /// return only after their final DATA frame carries END_STREAM. The caller
    /// can then wait for and validate the response through
    /// [`H2PendingResponse::open`]. Cancelling this future while a
    /// flow-controlled upload is pending resets only this request stream.
    pub async fn start_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2PendingResponse, H2Error> {
        self.start_fixed_as(request, body, Carries::Download).await
    }

    /// [`Self::start_fixed`] for an upload whose response is a status only.
    /// On a constrained host its stream takes no opening window: the
    /// response may come only once the upload ends, and carries nothing.
    pub async fn start_fixed_upload(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2PendingResponse, H2Error> {
        self.start_fixed_as(request, body, Carries::Status).await
    }

    async fn start_fixed_as(
        &self,
        request: Request<()>,
        body: Bytes,
        carries: Carries,
    ) -> Result<H2PendingResponse, H2Error> {
        let end_on_headers = body.is_empty();
        let (mut upload, response) = self.open_request(request, end_on_headers, carries).await?;
        if !end_on_headers {
            upload.send_owned(body).await?;
        }
        Ok(response)
    }

    /// Starts a streaming request and returns its independently pollable
    /// upload and response halves.
    ///
    /// Both halves must end cleanly. Dropping the upload before
    /// [`AsyncWrite::poll_shutdown`] or dropping the response before EOF
    /// sends `RST_STREAM(CANCEL)` and causes the sibling half to fail.
    pub async fn start_streaming(
        &self,
        request: Request<()>,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        self.open_request(request, false, Carries::Download).await
    }

    /// [`Self::start_streaming`] for an upload whose response is a status
    /// only, as [`Self::start_fixed_upload`].
    pub async fn start_streaming_upload(
        &self,
        request: Request<()>,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        self.open_request(request, false, Carries::Status).await
    }

    async fn open_request(
        &self,
        request: Request<()>,
        end_on_headers: bool,
        carries: Carries,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        let response_is_bodyless = request.method() == Method::HEAD;
        let mut send_request = self
            .send_request
            .clone()
            .ready()
            .await
            .map_err(|source| protocol_error("connection is not ready", source))?;
        let (response, send) = send_request
            .send_request(request, end_on_headers)
            .map_err(|source| protocol_error("request HEADERS could not be sent", source))?;

        // Counted from before the response can arrive.
        let id = response.stream_id().as_u32();
        let unread = self.streams.as_ref().map(|streams| match carries {
            Carries::Download => streams.register(id),
            Carries::Status => streams.register_status_only(id),
        });
        let shared = Arc::new(SharedSend::new(send, end_on_headers));
        Ok((
            H2Upload {
                shared: Arc::clone(&shared),
            },
            H2PendingResponse {
                response: Some(response),
                shared,
                response_is_bodyless,
                cancel_on_drop: true,
                bdp: self.bdp.clone(),
                unread,
            },
        ))
    }
}

/// What a request's response carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carries {
    /// A download: on a constrained host its stream opens with a share of
    /// the opening budget once the response headers arrive.
    Download,
    /// A status only, an upload's: its stream keeps the protocol's window.
    Status,
}

/// Completes the HTTP/2 handshake on an already secured stream and starts its
/// connection driver.
pub async fn connect_h2(io: BoxedTransportStream) -> Result<H2Client, H2Error> {
    connect_h2_with_keepalive(io, None).await
}

/// Completes the HTTP/2 handshake and optionally probes a read-idle peer.
///
/// The interval is measured from the last bytes read from the secured stream,
/// not from the previous timer wake. A zero interval disables keepalive, just
/// like x/net/http2's zero `ReadIdleTimeout`. An unanswered PING retires the
/// entire connection after x/net/http2's 15-second `PingTimeout`.
pub async fn connect_h2_with_keepalive(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
) -> Result<H2Client, H2Error> {
    connect_h2_with_receive_window(io, read_idle, STREAM_WINDOW_SIZE).await
}

/// Opens H2 with fixed per-stream receive credit and optional keepalive.
/// Invalid windows fail before any handshake; connection credit stays 16 MiB.
pub async fn connect_h2_with_receive_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    stream_receive_window: u32,
) -> Result<H2Client, H2Error> {
    let stream_receive_window = h2_stream_receive_window(Some(stream_receive_window))?;
    connect_h2_with_window(io, read_idle, H2ReceiveWindow::Fixed(stream_receive_window)).await
}

/// Opens H2 with `window` and optional keepalive. A fixed window keeps
/// 16 MiB of connection credit. An adaptive one's connections share the
/// constrained host's read gate, and their streams' windows follow their
/// readers (see `read_gate`).
pub async fn connect_h2_with_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
) -> Result<H2Client, H2Error> {
    let gate = matches!(window, H2ReceiveWindow::Adaptive { .. }).then(ReadGate::constrained);
    connect_h2_with_gate(io, read_idle, window, gate).await
}

/// [`connect_h2_with_window`] whose reads pause while the connections
/// sharing `gate` hold its limit of response DATA unread. With an adaptive
/// window its streams' windows follow their readers.
pub async fn connect_h2_with_gate(
    mut io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
    gate: Option<Arc<ReadGate>>,
) -> Result<H2Client, H2Error> {
    // XHTTP cannot use Vision direct mode, so retaining TLS record boundaries
    // after the stream has moved into h2 is pure overhead.
    io.release_record_alignment();

    let read_idle = read_idle.filter(|duration| !duration.is_zero());
    // A gated adaptive window's streams regulate their own windows (see
    // `read_gate`).
    let streams = gate.map(|gate| match window {
        H2ReceiveWindow::Adaptive { connection, .. } => {
            ConnectionStreams::with_stream_windows(gate, connection as usize, window.max())
        }
        H2ReceiveWindow::Fixed(_) => ConnectionStreams::new(gate),
    });
    let connection_window = window.connection();
    // Regulated streams open with the protocol's window and are granted
    // more one by one (see `read_gate`); nothing is left for SETTINGS or the
    // BDP estimator to set.
    let regulated = streams.as_ref().is_some_and(|streams| streams.regulates());
    let stream_window = if regulated {
        read_gate::PROTOCOL_WINDOW as u32
    } else {
        window.initial()
    };
    let (io, last_read) = WatchedIo::new(io, read_idle.is_some(), streams.clone());
    let windows = streams
        .as_ref()
        .filter(|streams| streams.regulates())
        .cloned();
    // The opening SETTINGS frame carries what x/net/http2's
    // `Transport.newClientConn` writes, in the same order: ENABLE_PUSH=0,
    // INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE. h2 encodes
    // set values in identifier order, which is Go's order here.
    let mut builder = client::Builder::new();
    builder
        .enable_push(false)
        .max_frame_size(GO_MAX_READ_FRAME_SIZE)
        .max_header_list_size(GO_MAX_HEADER_LIST_SIZE)
        .initial_window_size(stream_window)
        .initial_connection_window_size(connection_window)
        .stream_window_update_threshold(window.update_threshold())
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS);
    let (send_request, mut connection) = builder
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|source| protocol_error("handshake failed", source))?;

    // `PingPong` is a single-take handle owned by `Connection`, so it must be
    // extracted before the connection moves into its driver task. The
    // keepalive and the BDP loop share it: h2 allows one user PING in flight.
    let ping_pong = connection
        .ping_pong()
        .map(|ping_pong| Arc::new(tokio::sync::Mutex::new(ping_pong)));
    let keepalive = read_idle.zip(last_read).zip(ping_pong.clone()).map(
        |((read_idle, last_read), ping_pong)| H2Keepalive {
            ping_pong,
            read_idle,
            last_read,
        },
    );
    let bdp = match window {
        _ if regulated => None,
        H2ReceiveWindow::Fixed(_) => None,
        H2ReceiveWindow::Adaptive { initial, max, .. } => ping_pong.map(|ping_pong| BdpPings {
            sampler: Arc::default(),
            ping_pong,
            estimator: BdpEstimator::new(initial, max),
            idle_limit: Some(BDP_IDLE_SAMPLES),
        }),
    };
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));

    let driver = Arc::new(H2ConnectionDriver {
        task: tokio::spawn(drive_connection(connection, keepalive, bdp, windows)),
    });
    Ok(H2Client {
        send_request,
        driver,
        bdp: sampler,
        streams,
    })
}

async fn drive_connection(
    mut connection: client::Connection<WatchedIo, Bytes>,
    keepalive: Option<H2Keepalive>,
    bdp: Option<BdpPings>,
    windows: Option<Arc<ConnectionStreams>>,
) -> Result<(), h2::Error> {
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));
    let connection = poll_fn(move |cx| {
        if let Some(target) = windows
            .as_ref()
            .and_then(|windows| windows.take_target(cx.waker()))
        {
            // The connection window plus what the streams hold and
            // withhold: a higher target goes to the peer at once, a lower one
            // takes effect as readers return what they took.
            connection.set_target_window_size(target);
        }
        if let Some(sampler) = &sampler {
            if let Some(window) = sampler.take_window(cx.waker()) {
                // h2 refuses a SETTINGS while our previous one is
                // unacknowledged. Reading its ACK polls this again.
                if connection.set_initial_window_size(window).is_err() {
                    sampler.defer_window(window);
                }
            }
        }
        Pin::new(&mut connection).poll(cx)
    });
    let keepalive = async move {
        match keepalive {
            Some(keepalive) => keepalive.run().await,
            None => std::future::pending().await,
        }
    };
    let bdp = async move {
        match bdp {
            Some(bdp) => bdp.run().await,
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        outcome = connection => outcome,
        () = keepalive => Ok(()),
        () = bdp => Ok(()),
    }
}

#[derive(Debug)]
struct LastRead {
    opened: Instant,
    nanos_since_opened: AtomicU64,
}

impl LastRead {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            nanos_since_opened: AtomicU64::new(0),
        }
    }

    fn mark(&self) {
        let elapsed = self.opened.elapsed().as_nanos();
        self.nanos_since_opened.store(
            u64::try_from(elapsed).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn at(&self) -> Instant {
        self.opened + Duration::from_nanos(self.nanos_since_opened.load(Ordering::Relaxed))
    }
}

struct WatchedIo {
    io: BoxedTransportStream,
    last_read: Option<Arc<LastRead>>,
    /// The streams whose DATA counts against the read gate, and the frame
    /// counter that follows the reads.
    gate: Option<(Arc<ConnectionStreams>, FrameCounter)>,
}

impl WatchedIo {
    fn new(
        io: BoxedTransportStream,
        enabled: bool,
        streams: Option<Arc<ConnectionStreams>>,
    ) -> (Self, Option<Arc<LastRead>>) {
        let last_read = enabled.then(|| Arc::new(LastRead::new()));
        (
            Self {
                io,
                last_read: last_read.clone(),
                gate: streams.map(|streams| (streams, FrameCounter::default())),
            },
            last_read,
        )
    }
}

impl AsyncRead for WatchedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Between frames, a closed gate stops the read; within one, the read
        // takes no more than the rest of the frame while the gate is closed.
        let mut frame_left = None;
        if let Some((streams, counter)) = &this.gate {
            let left = counter.frame_left();
            if left > 0 {
                frame_left = streams.gate().is_closed().then_some(left);
            } else if !streams.gate().poll_open(cx) {
                // A closed gate is not a silent peer: the read-idle clock
                // starts again once the gate opens.
                if let Some(last_read) = &this.last_read {
                    last_read.mark();
                }
                return Poll::Pending;
            }
        }
        let before = output.filled().len();
        let polled = match frame_left {
            Some(left) if left < output.remaining() => {
                // A read buffer over the next `left` bytes of `output`,
                // initialized first so that no `unsafe` is needed; this runs
                // only while the gate is closed.
                let mut limited = ReadBuf::new(output.initialize_unfilled_to(left));
                let polled = Pin::new(&mut this.io).poll_read(cx, &mut limited);
                let read = limited.filled().len();
                output.advance(read);
                polled
            }
            _ => Pin::new(&mut this.io).poll_read(cx, output),
        };
        if matches!(polled, Poll::Ready(Ok(()))) && output.filled().len() > before {
            if let Some(last_read) = &this.last_read {
                last_read.mark();
            }
            if let Some((streams, counter)) = &mut this.gate {
                counter.observe(streams, &output.filled()[before..]);
            }
        }
        polled
    }
}

impl AsyncWrite for WatchedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

struct H2Keepalive {
    ping_pong: Arc<tokio::sync::Mutex<PingPong>>,
    read_idle: Duration,
    last_read: Arc<LastRead>,
}

impl H2Keepalive {
    async fn run(self) {
        let mut previous_read = self.last_read.at();
        loop {
            tokio::time::sleep_until(previous_read + self.read_idle).await;

            let last_read = self.last_read.at();
            if last_read > previous_read {
                previous_read = last_read;
                continue;
            }

            let pong = tokio::time::timeout(PING_TIMEOUT, async {
                self.ping_pong.lock().await.ping(Ping::opaque()).await
            });
            if !matches!(pong.await, Ok(Ok(_))) {
                return;
            }
            previous_read = self.last_read.at();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendPhase {
    Open,
    Ended,
    Reset,
}

#[derive(Debug)]
struct SendState {
    stream: SendStream<Bytes>,
    phase: SendPhase,
}

#[derive(Debug)]
struct SharedSend {
    state: Mutex<SendState>,
}

impl SharedSend {
    fn new(stream: SendStream<Bytes>, ended: bool) -> Self {
        Self {
            state: Mutex::new(SendState {
                stream,
                phase: if ended {
                    SendPhase::Ended
                } else {
                    SendPhase::Open
                },
            }),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, SendState>, H2Error> {
        self.state.lock().map_err(|_| H2Error::StatePoisoned)
    }

    fn cancel(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Reset {
            return;
        }

        state.stream.reserve_capacity(0);
        state.stream.send_reset(Reason::CANCEL);
        state.phase = SendPhase::Reset;
    }

    fn cancel_if_open(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Open {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
        }
    }
}

/// Flow-controlled request body for one streaming HTTP/2 request.
///
/// No borrowed caller buffer is retained across `Poll::Pending`. Capacity is
/// reserved first and bytes are copied only after h2 grants a non-zero slice,
/// so a cancelled write has not silently consumed input.
///
/// Dropping this handle before a successful shutdown resets the exchange.
#[derive(Debug)]
pub struct H2Upload {
    shared: Arc<SharedSend>,
}

impl H2Upload {
    pub(crate) async fn send_owned(&mut self, mut body: Bytes) -> Result<(), H2Error> {
        while !body.is_empty() {
            poll_fn(|cx| {
                let mut state = match self.shared.lock() {
                    Ok(state) => state,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                match state.phase {
                    SendPhase::Open => {}
                    SendPhase::Ended => {
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                    SendPhase::Reset => {
                        return Poll::Ready(Err(H2Error::RequestBodyReset));
                    }
                }

                let wanted = body.len().min(MAX_UPLOAD_DATA_BYTES);
                state.stream.reserve_capacity(wanted);
                let granted = match ready!(state.stream.poll_capacity(cx)) {
                    Some(Ok(granted)) => granted.min(wanted),
                    Some(Err(source)) => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(protocol_error(
                            "request body flow control failed",
                            source,
                        )));
                    }
                    None => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                };
                if granted == 0 {
                    state.stream.reserve_capacity(0);
                    state.stream.send_reset(Reason::CANCEL);
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(H2Error::ZeroCapacityGrant));
                }

                let chunk = body.split_to(granted);
                let end_of_stream = body.is_empty();
                if let Err(source) = state.stream.send_data(chunk, end_of_stream) {
                    state.stream.reserve_capacity(0);
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(protocol_error(
                        "request DATA could not be sent",
                        source,
                    )));
                }
                if end_of_stream {
                    state.stream.reserve_capacity(0);
                    state.phase = SendPhase::Ended;
                }
                Poll::Ready(Ok(()))
            })
            .await?;
        }
        Ok(())
    }
}

impl Drop for H2Upload {
    fn drop(&mut self) {
        self.shared.cancel_if_open();
    }
}

impl AsyncWrite for H2Upload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Open => {}
            SendPhase::Ended => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body is already closed",
                )));
            }
            SendPhase::Reset => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP/2 request stream is reset",
                )));
            }
        }

        let wanted = input.len().min(MAX_UPLOAD_DATA_BYTES);
        state.stream.reserve_capacity(wanted);
        let granted = match ready!(state.stream.poll_capacity(cx)) {
            Some(Ok(granted)) => granted.min(wanted),
            Some(Err(source)) => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                return Poll::Ready(Err(h2_io_error("request body flow control failed", source)));
            }
            None => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body closed before the write",
                )));
            }
        };
        if granted == 0 {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                H2Error::ZeroCapacityGrant,
            )));
        }

        if let Err(source) = state
            .stream
            .send_data(Bytes::copy_from_slice(&input[..granted]), false)
        {
            state.stream.reserve_capacity(0);
            state.phase = SendPhase::Reset;
            return Poll::Ready(Err(h2_io_error("request DATA could not be sent", source)));
        }
        Poll::Ready(Ok(granted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        if state.phase == SendPhase::Reset {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 request stream is reset",
            )))
        } else {
            // DATA is owned by h2 once `poll_write` returns. The connection
            // driver, rather than this adapter, owns socket flushing. Keep a
            // bounded outstanding capacity request intact: the read half of a
            // split XHTTP stream may flush while its write half is waiting for
            // flow control, and cancelling that reservation would strand the
            // pending writer without a wakeup.
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Ended => Poll::Ready(Ok(())),
            SendPhase::Reset => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 request stream is reset",
            ))),
            SendPhase::Open => {
                state.stream.reserve_capacity(0);
                if let Err(source) = state.stream.send_data(Bytes::new(), true) {
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(h2_io_error(
                        "request END_STREAM could not be sent",
                        source,
                    )));
                }
                state.phase = SendPhase::Ended;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Response HEADERS that have not arrived yet.
///
/// Dropping this value cancels the request, including a live upload half.
#[derive(Debug)]
pub struct H2PendingResponse {
    response: Option<ResponseFuture>,
    shared: Arc<SharedSend>,
    response_is_bodyless: bool,
    cancel_on_drop: bool,
    bdp: Option<Arc<BdpSampler>>,
    unread: Option<StreamUnread>,
}

impl H2PendingResponse {
    /// Waits for and validates the final response HEADERS.
    pub async fn open(mut self) -> Result<H2ResponseBody, H2Error> {
        let Some(response) = self.response.take() else {
            self.cancel_on_drop = false;
            return Err(H2Error::ResponseConsumed);
        };
        let response = match response.await {
            Ok(response) => response,
            Err(source) => {
                self.shared.cancel();
                self.cancel_on_drop = false;
                return Err(protocol_error("response HEADERS failed", source));
            }
        };

        let (parts, recv) = response.into_parts();
        if parts.status != StatusCode::OK {
            self.shared.cancel();
            self.cancel_on_drop = false;
            return Err(H2Error::UnexpectedStatus {
                status: parts.status,
            });
        }

        self.cancel_on_drop = false;
        if self.response_is_bodyless || recv.is_end_stream() {
            // Dropping RecvStream clears any illegal DATA already queued for a
            // HEAD response and returns its receive capacity to h2. For an
            // ordinary END_STREAM-on-HEADERS response it also records clean
            // EOF before a caller can drop the body without polling it.
            drop(recv);
            return Ok(H2ResponseBody::new(
                parts.headers,
                None,
                self.shared.clone(),
                None,
            ));
        }

        let mut body = H2ResponseBody::new(
            parts.headers,
            Some(recv),
            self.shared.clone(),
            self.bdp.take(),
        );
        body.unread = self.unread.take();
        if let (Some(unread), Some(flow)) = (&body.unread, body.flow.as_mut()) {
            // A regulated stream opens with its share of the opening budget.
            let grant = unread.opening_grant();
            if grant > 0 {
                let _ = flow.grant_capacity(grant);
            }
        }

        if let (Some(unread), Some(received)) = (&body.unread, &body.received) {
            // A gate that resets this stream, because its reader took nothing
            // while others waited, drops what it holds unread and fails the
            // reader.
            let received = Arc::clone(received);
            let shared = Arc::clone(&body.shared);
            let mut flow = body.flow.clone();
            unread.on_reset(Box::new(move |withheld| {
                {
                    let mut guard = lock_received(&received);
                    // The connection gets back the credit of what is dropped
                    // here, and of what the stream withheld: the reader that
                    // would have returned it may never read again.
                    let dropped: usize = guard.chunks.iter().map(Bytes::len).sum();
                    if let Some(flow) = flow.as_mut() {
                        let _ = flow.release_capacity(dropped + withheld);
                    }
                    guard.chunks.clear();
                    guard.block = BytesMut::new();
                    guard.end = Some(ReceivedEnd::Failed(
                        "HTTP/2 response reset: its reader took nothing while the read gate was closed"
                            .to_owned(),
                    ));
                    if let Some(reader) = guard.reader.take() {
                        reader.wake();
                    }
                }
                shared.cancel();
            }));
        }
        Ok(body)
    }
}

impl Drop for H2PendingResponse {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.shared.cancel();
        }
    }
}

/// Flow-controlled response body for one HTTP/2 request.
///
/// Dropping the body before EOF cancels the request, including a live upload
/// half. Successful completion consumes optional response trailers before it
/// reports EOF.
#[derive(Debug)]
pub struct H2ResponseBody {
    headers: HeaderMap,
    /// Absent for a response that ended with its HEADERS.
    received: Option<Arc<Mutex<ReceivedBody>>>,
    flow: Option<FlowControl>,
    drain: Option<JoinHandle<()>>,
    pending: Bytes,
    trailers: Option<HeaderMap>,
    eof: bool,
    failure: Option<String>,
    shared: Arc<SharedSend>,
    bdp: Option<Arc<BdpSampler>>,
    /// This response's DATA as a read gate counts it.
    unread: Option<StreamUnread>,
}

/// How large the blocks are that DATA waiting for a reader is copied into.
///
/// A copy of its own for every waiting frame (several KiB each, freed in the
/// order readers take them) left the allocator about half again as much
/// dirty but unused memory as the frames held, interleaved with the TUN's
/// short-lived packets: each MiB of receive window cost about 2.3 MiB of
/// process footprint on a phone profile, as measured on macOS. Frames copied end to end into
/// blocks of one size need fewer allocations, which the allocator reuses.
const RECEIVED_BLOCK_SIZE: usize = 16 * 1024;

/// DATA received for one response and not yet read, filled by
/// [`drain_response`].
#[derive(Debug, Default)]
struct ReceivedBody {
    chunks: VecDeque<Bytes>,
    /// The rest of the block the last waiting frame was copied into; empty
    /// whenever nothing waits, so an idle response holds no block.
    block: BytesMut,
    end: Option<ReceivedEnd>,
    reader: Option<Waker>,
}

impl ReceivedBody {
    /// Queues a frame for the reader. One that has to wait behind others is
    /// copied out of h2's read buffer, end to end into shared blocks.
    fn push(&mut self, chunk: Bytes) {
        if self.chunks.is_empty() {
            self.chunks.push_back(chunk);
            return;
        }
        let mut data = &chunk[..];
        while !data.is_empty() {
            if self.block.capacity() == self.block.len() {
                self.block = BytesMut::with_capacity(RECEIVED_BLOCK_SIZE);
            }
            let take = (self.block.capacity() - self.block.len()).min(data.len());
            self.block.extend_from_slice(&data[..take]);
            data = &data[take..];
            self.chunks.push_back(self.block.split().freeze());
        }
    }

    /// The next frame for the reader. With nothing left waiting, the block
    /// goes too: the frames still in it keep it only as long as they live.
    fn pop(&mut self) -> Option<Bytes> {
        let chunk = self.chunks.pop_front();
        if self.chunks.is_empty() {
            self.block = BytesMut::new();
        }
        chunk
    }
}

#[derive(Debug)]
enum ReceivedEnd {
    Trailers(Option<HeaderMap>),
    Failed(String),
}

fn lock_received(received: &Mutex<ReceivedBody>) -> MutexGuard<'_, ReceivedBody> {
    received
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Moves response DATA out of h2 as it arrives.
///
/// h2 keeps every received frame as a slice of its shared read buffer, so
/// frames queued behind a slow or paused reader pin roughly twice their size:
/// eight stalled streams held about 60 MiB for 32 MiB of window. A frame that
/// has to wait is therefore copied (see [`ReceivedBody::push`]); a frame the
/// reader takes at once is passed through. Flow control is unchanged: credit returns
/// to the peer only as the reader consumes bytes.
async fn drain_response(mut recv: RecvStream, received: Arc<Mutex<ReceivedBody>>) {
    let end = loop {
        let Some(first) = recv.data().await else {
            break match recv.trailers().await {
                Ok(trailers) => ReceivedEnd::Trailers(trailers),
                Err(source) => {
                    ReceivedEnd::Failed(format!("HTTP/2 response trailers failed: {source}"))
                }
            };
        };
        let mut next = Some(first);
        let mut failure = None;
        let mut guard = lock_received(&received);
        while let Some(data) = next.take() {
            match data {
                Ok(chunk) if chunk.is_empty() => {}
                // A response its gate reset keeps nothing more, and gives
                // the connection back the credit of what it drops.
                Ok(chunk) if guard.end.is_some() => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                Ok(chunk) => guard.push(chunk),
                Err(source) => {
                    failure = Some(format!("HTTP/2 response DATA failed: {source}"));
                    break;
                }
            }
            // Take frames that are already buffered without yielding, so the
            // reader is woken once per burst. A Pending result here leaves a
            // no-op waker that the next real poll replaces before it waits.
            next = recv.data().now_or_never().flatten();
        }
        if let Some(reader) = guard.reader.take() {
            reader.wake();
        }
        drop(guard);
        if let Some(failure) = failure {
            break ReceivedEnd::Failed(failure);
        }
    };
    let mut guard = lock_received(&received);
    guard.end = Some(end);
    if let Some(reader) = guard.reader.take() {
        reader.wake();
    }
}

impl H2ResponseBody {
    fn new(
        headers: HeaderMap,
        recv: Option<RecvStream>,
        shared: Arc<SharedSend>,
        bdp: Option<Arc<BdpSampler>>,
    ) -> Self {
        let Some(mut recv) = recv else {
            return Self {
                headers,
                received: None,
                flow: None,
                drain: None,
                pending: Bytes::new(),
                trailers: None,
                eof: true,
                failure: None,
                shared,
                bdp,
                unread: None,
            };
        };
        let flow = recv.flow_control().clone();
        let received = Arc::new(Mutex::new(ReceivedBody::default()));
        let drain = tokio::spawn(drain_response(recv, Arc::clone(&received)));
        Self {
            headers,
            received: Some(received),
            flow: Some(flow),
            drain: Some(drain),
            pending: Bytes::new(),
            trailers: None,
            eof: false,
            failure: None,
            shared,
            bdp,
            unread: None,
        }
    }

    /// Response headers excluding the HTTP/2 pseudo-headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Trailers received after the response body reached EOF.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// Releases to h2 the credit this stream withheld.
    fn release_withheld(&mut self) {
        if let (Some(unread), Some(flow)) = (&self.unread, self.flow.as_mut()) {
            let withheld = unread.take_withheld();
            if withheld > 0 {
                let _ = flow.release_capacity(withheld);
            }
        }
    }

    fn fail(&mut self, message: String) -> io::Error {
        self.failure = Some(message.clone());
        self.shared.cancel();
        io::Error::new(io::ErrorKind::ConnectionReset, message)
    }
}

impl Drop for H2ResponseBody {
    fn drop(&mut self) {
        // h2 releases a closed stream's credit only once every handle to it
        // is gone, and the upload half may outlive this.
        self.release_withheld();
        if !self.eof {
            self.shared.cancel();
        }
        // Dropping the receive stream with the flow-control handle returns
        // any unread credit to the connection.
        if let Some(drain) = self.drain.take() {
            drain.abort();
        }
    }
}

impl AsyncRead for H2ResponseBody {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(failure) = &this.failure {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                failure.clone(),
            )));
        }

        let mut copied = 0;
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(output.remaining());
                output.put_slice(&this.pending[..take]);
                this.pending = this.pending.slice(take..);
                copied += take;
                if output.remaining() == 0 {
                    break;
                }
                continue;
            }
            let Some(received) = this.received.as_ref() else {
                this.eof = true;
                break;
            };
            let mut guard = lock_received(received);
            if let Some(chunk) = guard.pop() {
                drop(guard);
                this.pending = chunk;
                continue;
            }
            if copied > 0 {
                break;
            }
            match guard.end.take() {
                Some(ReceivedEnd::Trailers(trailers)) => {
                    drop(guard);
                    this.release_withheld();
                    this.trailers = trailers;
                    this.received = None;
                    this.flow = None;
                    this.unread = None;
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Some(ReceivedEnd::Failed(message)) => {
                    drop(guard);
                    return Poll::Ready(Err(this.fail(message)));
                }
                None => {
                    guard.reader = Some(cx.waker().clone());
                    drop(guard);
                    if let Some(unread) = &this.unread {
                        unread.ran_dry();
                    }
                    return Poll::Pending;
                }
            }
        }

        if copied > 0 {
            // The stream may withhold part of what was read, or get back
            // what it withheld (see `read_gate::regulate`).
            let (returned, grant) = match &this.unread {
                Some(unread) => unread.consumed(copied),
                None => (copied, 0),
            };
            let release = match this.flow.as_mut() {
                Some(flow) => {
                    let released = if returned > 0 {
                        flow.release_capacity(returned)
                    } else {
                        Ok(())
                    };
                    if grant > 0 {
                        let _ = flow.grant_capacity(grant);
                    }
                    released
                }
                None => Ok(()),
            };
            if let Err(source) = release {
                return Poll::Ready(Err(
                    this.fail(format!("HTTP/2 response flow control failed: {source}"))
                ));
            }
            if let Some(bdp) = &this.bdp {
                bdp.record_data(copied);
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn protocol_error(context: &'static str, source: h2::Error) -> H2Error {
    H2Error::Protocol { context, source }
}

fn h2_io_error(context: &'static str, source: h2::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        protocol_error(context, source),
    )
}

fn state_io_error() -> io::Error {
    io::Error::other(H2Error::StatePoisoned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::XhttpConfigInput;

    #[test]
    fn waiting_frames_share_blocks_and_an_idle_body_keeps_none() {
        let mut body = ReceivedBody::default();
        let frames: Vec<Vec<u8>> = (0..6u8).map(|i| vec![i; 7 * 1024]).collect();
        for frame in &frames {
            body.push(Bytes::copy_from_slice(frame));
        }
        // The first frame passes through; the next five (35 KiB) are copied
        // end to end into three 16 KiB blocks, two of them split at a block's
        // end.
        let copied: Vec<Bytes> = body.chunks.iter().skip(1).cloned().collect();
        assert_eq!(copied.len(), 7);
        assert_eq!(
            copied[1].as_ptr(),
            copied[0].as_ptr().wrapping_add(7 * 1024),
            "frames share a block"
        );
        let mut read = Vec::new();
        while let Some(chunk) = body.pop() {
            read.extend_from_slice(&chunk);
        }
        assert_eq!(read, frames.concat());
        assert_eq!(body.block.capacity(), 0, "an idle body holds no block");
        // A frame larger than a block is split over blocks.
        body.push(Bytes::from_static(b"first"));
        body.push(Bytes::from(vec![9u8; 40 * 1024]));
        assert_eq!(body.chunks.len(), 1 + 3);
        assert!(body.chunks.iter().all(|c| c.len() <= RECEIVED_BLOCK_SIZE));
    }

    fn config(window: Option<u32>) -> XhttpConfig {
        XhttpConfig::normalize(XhttpConfigInput {
            h2_stream_receive_window: window,
            ..XhttpConfigInput::default()
        })
        .unwrap()
    }

    #[test]
    fn a_standard_host_keeps_gos_fixed_window() {
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Standard),
            H2ReceiveWindow::Fixed(4 << 20)
        );
    }

    #[test]
    fn a_constrained_host_opens_smaller_and_grows_to_the_default() {
        let default = H2ReceiveWindow::Adaptive {
            initial: 1 << 20,
            max: 4 << 20,
            connection: 16 << 20,
        };
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Constrained),
            default
        );
        assert_eq!(H2ReceiveWindow::for_host(MemoryClass::Constrained), default);
        assert_eq!(H2ReceiveWindow::Fixed(4 << 20).connection(), 16 << 20);
    }

    #[test]
    fn a_configured_window_stays_fixed_on_every_host() {
        for class in [MemoryClass::Standard, MemoryClass::Constrained] {
            // Explicitly setting the adaptive ceiling also opts out of adaptation.
            for bytes in [4 << 20, 8 << 20] {
                assert_eq!(
                    H2ReceiveWindow::for_config(&config(Some(bytes)), class),
                    H2ReceiveWindow::Fixed(bytes)
                );
            }
        }
    }
}
