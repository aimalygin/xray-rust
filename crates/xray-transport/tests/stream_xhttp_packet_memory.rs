//! Heap an XHTTP packet-up flow keeps.
//!
//! A counting allocator tracks the bytes live on the heap of the test
//! process, which holds the client transport and an in-process server. Each
//! test runs at the default `scMaxEachPostBytes` of 1,000,000 and measures one
//! of three things:
//!
//! - what an open flow holds while it has nothing to send, before its first
//!   uplink byte and after one small POST has been answered;
//! - what a POST still holds once its body is uploaded and its response has
//!   not arrived. A stream collects up to `scMaxBufferedPosts` of those while
//!   the server answers slower than the client uploads;
//! - what a flow holds after an upload burst of full POSTs has been answered.
//!
//! All three used to cost the POST ceiling: every H2/H3 flow allocated a
//! worker buffer of `scMaxEachPostBytes` when it opened, every POST kept its
//! body until its response had been read, and the pipe between a flow and its
//! worker grew to the ceiling under a burst and stayed that large until the
//! flow closed, as did the HTTP/1.1 worker's body buffer. The limits below
//! are a few times what the transport measures now and a small fraction of
//! that ceiling. The server's share of a flow or a POST is counted too, so
//! they are not exact figures for the client; [`SERVER_STREAM_WINDOW`] keeps
//! the HTTP/3 server's share from depending on how far it fell behind. The
//! tests measure one at a time.
//!
//! The measurement is printed with `--nocapture`:
//!
//! ```text
//! cargo test -p xray-transport --test stream_xhttp_packet_memory -- --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use rand::rngs::mock::StepRng;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

use xray_transport::stream::xhttp_composer_test_only::{
    NormalizedRange, XhttpConfig, XhttpConfigInput, XhttpEndpoint, XhttpModeSelection, XhttpRange,
    XhttpScheme,
};
use xray_transport::stream::xhttp_h3_test_only::{connect_h3, H3ConnectConfig, H3QuicConfig};
use xray_transport::stream::xhttp_transport_test_only::{
    XhttpDial, XhttpH3Dial, XhttpHttpVersion, XhttpTransport, XhttpXmuxPolicy,
};
use xray_transport::BoxedTransportStream;

struct CountingAllocator;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

// SAFETY: every method forwards to `System` unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            LIVE_BYTES.fetch_add(
                new_size as isize - layout.size() as isize,
                Ordering::Relaxed,
            );
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn live_bytes() -> isize {
    LIVE_BYTES.load(Ordering::Relaxed)
}

/// Held by a test while it measures, so another's allocations do not count.
static MEASURING: Mutex<()> = Mutex::new(());

const DEADLINE: Duration = Duration::from_secs(10);

/// The default `scMaxEachPostBytes`, which is also the size of a full POST.
const POST_CEILING: usize = 1_000_000;

/// Flows opened for the idle measurement, after one that pays for the
/// connection.
const IDLE_FLOWS: usize = 16;

/// POSTs left unanswered for the stalled-response measurement, after one that
/// pays for the connection's buffers growing to a full POST.
const UNANSWERED_POSTS: usize = 8;

/// Flows that each upload a burst, after one that pays for the connection's
/// buffers growing to a full POST.
const BURST_FLOWS: usize = 8;

/// Full POSTs in one flow's burst.
const BURST_POSTS: usize = 2;

/// Upper bound for an open H1 flow with nothing to send, and for one whose
/// upload burst has been answered. In a debug build it measured 16 KiB before
/// the first uplink byte, 22 KiB after one answered POST and 16 KiB after a
/// burst, its connections and the server's side of them included. With the
/// pipe and the worker's body buffer kept, a flow held 1,978 KiB after a
/// burst.
const IDLE_H1_FLOW_HEAP_LIMIT: isize = 48 * 1024;

/// Upper bound for an open H2 flow with nothing to send, and for one whose
/// upload burst has been answered. It measured 16 KiB before the first uplink
/// byte, 18 KiB after one answered POST and 15 KiB after a burst, the
/// server's stream included. With the eager worker buffer an idle flow held
/// 1,002 KiB, and with the pipe kept at the size of a full POST a flow held
/// 1,001 KiB after a burst.
const IDLE_H2_FLOW_HEAP_LIMIT: isize = 48 * 1024;

/// Upper bound for an open H3 flow with nothing to send. It measured 24 KiB
/// before the first uplink byte and 25 KiB after one answered POST, on macOS
/// and on Linux, a QUIC stream on both ends included; with the eager worker
/// buffer it was 1,009 KiB.
const IDLE_H3_FLOW_HEAP_LIMIT: isize = 64 * 1024;

/// Upper bound for an H3 flow whose upload burst has been answered. With the
/// pipe kept at the size of a full POST it measured 1,012 KiB.
///
/// It measures 29.5 to 30.5 KiB on Linux in thirty runs and 26.3 to 27.3 KiB
/// on macOS in ten, of which the client holds 18.0 KiB, the same in every
/// run: measured with the server on a thread of its own. The rest is the
/// server's: 5.5 KiB for the flow's open GET, and the two heaps in which its
/// QUIC connection ordered the chunks of the flow's two POSTs, which quinn
/// keeps for later streams of the connection at the size they grew to. Those
/// are 3.5 KiB each on Linux and half of that on macOS, where fewer
/// datagrams arrive at once; [`SERVER_STREAM_WINDOW`] is what bounds them.
/// The limit is twice the Linux figure: it holds if both heaps grow fourfold.
const BURST_H3_FLOW_HEAP_LIMIT: isize = 64 * 1024;

/// Upper bound for what one uploaded and unanswered H2 POST holds. It
/// measured 5 KiB; with the body kept until the response it was 983 KiB.
const UNANSWERED_H2_POST_HEAP_LIMIT: isize = 16 * 1024;

/// Upper bound for what one uploaded and unanswered H3 POST holds. It
/// measured 17 KiB on macOS and 19 KiB on Linux; with the body kept until
/// the response it was 994 KiB.
const UNANSWERED_H3_POST_HEAP_LIMIT: isize = 48 * 1024;

#[test]
fn idle_h1_packet_up_flow_heap() {
    let idle = measure(XhttpHttpVersion::Http1, idle_flow_heap);
    idle.assert_within(IDLE_H1_FLOW_HEAP_LIMIT, "HTTP/1.1");
}

#[test]
fn idle_h2_packet_up_flow_heap() {
    let idle = measure(XhttpHttpVersion::Http2, idle_flow_heap);
    idle.assert_within(IDLE_H2_FLOW_HEAP_LIMIT, "HTTP/2");
}

#[test]
fn idle_h3_packet_up_flow_heap() {
    let idle = measure(XhttpHttpVersion::Http3, idle_flow_heap);
    idle.assert_within(IDLE_H3_FLOW_HEAP_LIMIT, "HTTP/3");
}

#[test]
fn unanswered_h2_packet_up_post_heap() {
    let per_post = measure(XhttpHttpVersion::Http2, unanswered_post_heap);
    assert!(
        per_post <= UNANSWERED_H2_POST_HEAP_LIMIT,
        "an uploaded HTTP/2 POST awaiting its response holds {per_post} bytes of heap"
    );
}

#[test]
fn unanswered_h3_packet_up_post_heap() {
    let per_post = measure(XhttpHttpVersion::Http3, unanswered_post_heap);
    assert!(
        per_post <= UNANSWERED_H3_POST_HEAP_LIMIT,
        "an uploaded HTTP/3 POST awaiting its response holds {per_post} bytes of heap"
    );
}

// After its burst an H1 or H2 flow is an idle flow again, so the idle limits
// apply. An H3 flow has also left state in the server's QUIC connection.

#[test]
fn h1_packet_up_flow_heap_after_a_burst() {
    let per_flow = measure(XhttpHttpVersion::Http1, burst_flow_heap);
    assert!(
        per_flow <= IDLE_H1_FLOW_HEAP_LIMIT,
        "an HTTP/1.1 packet-up flow holds {per_flow} bytes of heap after its upload burst"
    );
}

#[test]
fn h2_packet_up_flow_heap_after_a_burst() {
    let per_flow = measure(XhttpHttpVersion::Http2, burst_flow_heap);
    assert!(
        per_flow <= IDLE_H2_FLOW_HEAP_LIMIT,
        "an HTTP/2 packet-up flow holds {per_flow} bytes of heap after its upload burst"
    );
}

#[test]
fn h3_packet_up_flow_heap_after_a_burst() {
    let per_flow = measure(XhttpHttpVersion::Http3, burst_flow_heap);
    assert!(
        per_flow <= BURST_H3_FLOW_HEAP_LIMIT,
        "an HTTP/3 packet-up flow holds {per_flow} bytes of heap after its upload burst"
    );
}

/// Heap per flow at the two idle points.
struct IdleFlowHeap {
    before_first_byte: isize,
    after_first_post: isize,
}

impl IdleFlowHeap {
    fn assert_within(&self, limit: isize, version: &str) {
        assert!(
            self.before_first_byte <= limit,
            "an {version} packet-up flow that has sent nothing holds {} bytes of heap",
            self.before_first_byte
        );
        assert!(
            self.after_first_post <= limit,
            "an idle {version} packet-up flow holds {} bytes of heap after its first POST",
            self.after_first_post
        );
    }
}

/// Runs one measurement on its own runtime while no other test allocates.
fn measure<F, Fut, T>(version: XhttpHttpVersion, measurement: F) -> T
where
    F: FnOnce(Carrier) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let _measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move { measurement(Carrier::start(version).await).await })
}

async fn idle_flow_heap(mut carrier: Carrier) -> IdleFlowHeap {
    carrier.answer_posts();
    // One flow first, so the connection, the pool and lazily created runtime
    // state are in place before the baseline.
    let mut warm_up = carrier.open().await;
    warm_up.write_all(b"warm-up").await.unwrap();
    carrier.posted(b"warm-up".len()).await;
    settle().await;

    let before = live_bytes();
    let mut flows = Vec::with_capacity(IDLE_FLOWS);
    for _ in 0..IDLE_FLOWS {
        flows.push(carrier.open().await);
    }
    settle().await;
    let before_first_byte = (live_bytes() - before) / IDLE_FLOWS as isize;

    // About the size of a VLESS request header.
    let header = [0x5a_u8; 18];
    for flow in &mut flows {
        flow.write_all(&header).await.unwrap();
    }
    carrier.posted(IDLE_FLOWS * header.len()).await;
    settle().await;
    let after_first_post = (live_bytes() - before) / IDLE_FLOWS as isize;

    println!(
        "{}: {IDLE_FLOWS} idle packet-up flows, {:.1} KiB of heap per flow before the first \
         uplink byte, {:.1} KiB after one answered POST",
        carrier.name(),
        before_first_byte as f64 / 1024.0,
        after_first_post as f64 / 1024.0,
    );
    IdleFlowHeap {
        before_first_byte,
        after_first_post,
    }
}

async fn burst_flow_heap(mut carrier: Carrier) -> isize {
    carrier.answer_posts();
    let payload = vec![0x5a_u8; POST_CEILING];
    // One flow first: its burst grows the connection's buffers to a full
    // POST once, and they stay that large.
    let mut warm_up = carrier.open().await;
    for _ in 0..BURST_POSTS {
        warm_up.write_all(&payload).await.unwrap();
    }
    carrier.posted(BURST_POSTS * POST_CEILING).await;
    settle().await;

    let before = live_bytes();
    let mut flows = Vec::with_capacity(BURST_FLOWS);
    for _ in 0..BURST_FLOWS {
        let mut flow = carrier.open().await;
        for _ in 0..BURST_POSTS {
            flow.write_all(&payload).await.unwrap();
        }
        carrier.posted(BURST_POSTS * POST_CEILING).await;
        flows.push(flow);
    }
    settle().await;
    let per_flow = (live_bytes() - before) / BURST_FLOWS as isize;

    println!(
        "{}: {BURST_FLOWS} packet-up flows that each uploaded {BURST_POSTS} POSTs of \
         {POST_CEILING} bytes, {:.1} KiB of heap per flow once they were answered",
        carrier.name(),
        per_flow as f64 / 1024.0,
    );
    per_flow
}

async fn unanswered_post_heap(mut carrier: Carrier) -> isize {
    let payload = vec![0x5a_u8; POST_CEILING];
    let mut flow = carrier.open().await;
    // The first full POST grows the connection's buffers to its size once;
    // they stay that large.
    flow.write_all(&payload).await.unwrap();
    let warm_up_posts = carrier.posted(POST_CEILING).await;
    settle().await;

    let before = live_bytes();
    let mut posts = 0;
    for _ in 0..UNANSWERED_POSTS {
        flow.write_all(&payload).await.unwrap();
        posts += carrier.posted(POST_CEILING).await;
        settle().await;
    }
    let per_post = (live_bytes() - before) / posts as isize;

    println!(
        "{}: {posts} uploaded {POST_CEILING}-byte POSTs awaiting their responses, {:.1} KiB of \
         heap per POST",
        carrier.name(),
        per_post as f64 / 1024.0,
    );
    // Every write is a full POST and the worker takes it whole.
    assert_eq!(warm_up_posts, 1);
    assert_eq!(posts, UNANSWERED_POSTS);

    carrier.answer_posts();
    timeout(DEADLINE, flow.shutdown())
        .await
        .expect("flow shutdown after the responses were released")
        .unwrap();
    per_post
}

/// Lets acknowledgements, window updates and finished tasks run out.
async fn settle() {
    sleep(Duration::from_millis(200)).await;
}

/// A packet-up transport at the default limits and the in-process server its
/// flows reach. The server answers every GET and keeps it open. It reads a
/// POST to its end, reports the body's length and answers once
/// [`Carrier::answer_posts`] has been called.
struct Carrier {
    transport: XhttpTransport,
    dial: CarrierDial,
    posts: mpsc::UnboundedReceiver<usize>,
    release: watch::Sender<bool>,
    _server: Option<quinn::Endpoint>,
}

enum CarrierDial {
    H1(XhttpDial),
    H2(XhttpDial),
    H3(XhttpH3Dial),
}

impl Carrier {
    async fn start(version: XhttpHttpVersion) -> Self {
        let (posts_tx, posts) = mpsc::unbounded_channel();
        let (release, release_rx) = watch::channel(false);
        let (dial, server, scheme) = match version {
            XhttpHttpVersion::Http1 => (
                CarrierDial::H1(h1_dial(posts_tx, release_rx)),
                None,
                XhttpScheme::Http,
            ),
            XhttpHttpVersion::Http2 => (
                CarrierDial::H2(h2_dial(posts_tx, release_rx)),
                None,
                XhttpScheme::Http,
            ),
            XhttpHttpVersion::Http3 => {
                let (dial, endpoint) = h3_dial(posts_tx, release_rx).await;
                (CarrierDial::H3(dial), Some(endpoint), XhttpScheme::Https)
            }
        };

        let config = XhttpConfig::normalize(XhttpConfigInput {
            mode: XhttpModeSelection::PacketUp,
            path: "/api".to_owned(),
            x_padding_bytes: XhttpRange::exact(1),
            ..XhttpConfigInput::default()
        })
        .unwrap();
        assert_eq!(
            config.max_each_post_bytes,
            NormalizedRange::exact(POST_CEILING as u32),
            "the measurement is for the default scMaxEachPostBytes"
        );
        let endpoint = XhttpEndpoint::new(scheme, "localhost").unwrap();
        let xmux = XhttpXmuxPolicy {
            max_concurrency: XhttpRange::exact(0),
            max_connections: XhttpRange::exact(0),
            c_max_reuse_times: XhttpRange::exact(0),
            h_max_request_times: XhttpRange::exact(0),
            h_max_reusable_secs: XhttpRange::exact(0),
            h_keep_alive_period_secs: 0,
        };
        let transport = XhttpTransport::new(config, endpoint, version, xmux)
            .unwrap()
            .with_rng(Box::new(StepRng::new(0x0102_0304_0506_0708, 1)))
            .unwrap();
        Self {
            transport,
            dial,
            posts,
            release,
            _server: server,
        }
    }

    fn name(&self) -> &'static str {
        match self.dial {
            CarrierDial::H1(_) => "HTTP/1.1",
            CarrierDial::H2(_) => "HTTP/2",
            CarrierDial::H3(_) => "HTTP/3",
        }
    }

    async fn open(&self) -> BoxedTransportStream {
        let opening = async {
            match &self.dial {
                CarrierDial::H1(dial) | CarrierDial::H2(dial) => {
                    self.transport.open_stream_with_dial(Arc::clone(dial)).await
                }
                CarrierDial::H3(dial) => {
                    self.transport
                        .open_stream_with_h3_dial(Arc::clone(dial))
                        .await
                }
            }
        };
        timeout(DEADLINE, opening)
            .await
            .expect("packet-up flow open deadline")
            .expect("open packet-up flow")
    }

    /// Waits until the server has read `bytes` of POST bodies to their end
    /// and returns the number of POSTs they arrived in.
    async fn posted(&mut self, bytes: usize) -> usize {
        let mut received = 0;
        let mut posts = 0;
        while received < bytes {
            received += timeout(DEADLINE, self.posts.recv())
                .await
                .expect("POST upload deadline")
                .expect("server stopped");
            posts += 1;
        }
        assert_eq!(received, bytes);
        posts
    }

    /// Answers the POSTs held so far and every later one.
    fn answer_posts(&self) {
        self.release.send_replace(true);
    }
}

async fn released(mut release: watch::Receiver<bool>) -> bool {
    release.wait_for(|answer| *answer).await.is_ok()
}

fn ok_response() -> Response<()> {
    Response::builder().status(StatusCode::OK).body(()).unwrap()
}

/// Every dial is a fresh in-memory HTTP/1.1 connection to its own server
/// task. The pipe under it is small, because its buffers grow to their size
/// under a burst and stay, and every flow has its own connections.
fn h1_dial(posts: mpsc::UnboundedSender<usize>, release: watch::Receiver<bool>) -> XhttpDial {
    Arc::new(move || {
        let (client, server) = tokio::io::duplex(8 * 1024);
        tokio::spawn(serve_h1(server, posts.clone(), release.clone()));
        Box::pin(async move { Ok(Box::new(client) as BoxedTransportStream) })
    })
}

async fn serve_h1(
    connection: DuplexStream,
    posts: mpsc::UnboundedSender<usize>,
    release: watch::Receiver<bool>,
) {
    let mut connection = BufReader::with_capacity(4 * 1024, connection);
    let mut line = String::new();
    loop {
        let mut is_get = false;
        let mut length = 0;
        let mut first_line = true;
        loop {
            line.clear();
            match connection.read_line(&mut line).await {
                Ok(read) if read > 0 => {}
                _ => return,
            }
            if first_line {
                is_get = line.starts_with("GET ");
                first_line = false;
            }
            let Some((name, value)) = line.split_once(':') else {
                if line == "\r\n" {
                    break;
                }
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
        if is_get {
            // The downlink: answered, and kept open with no data.
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if connection.get_mut().write_all(head).await.is_err() {
                return;
            }
            std::future::pending::<()>().await;
        }
        let mut left = length;
        while left > 0 {
            let Ok(buffered) = connection.fill_buf().await else {
                return;
            };
            if buffered.is_empty() {
                return;
            }
            let taken = buffered.len().min(left);
            connection.consume(taken);
            left -= taken;
        }
        let _ = posts.send(length);
        if !released(release.clone()).await {
            return;
        }
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        if connection.get_mut().write_all(answer).await.is_err() {
            return;
        }
    }
}

/// Every dial is a fresh in-memory HTTP/2 connection to its own server task.
fn h2_dial(posts: mpsc::UnboundedSender<usize>, release: watch::Receiver<bool>) -> XhttpDial {
    Arc::new(move || {
        let posts = posts.clone();
        let release = release.clone();
        let (client, server) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                let posts = posts.clone();
                let release = release.clone();
                tokio::spawn(async move {
                    if request.method() == Method::GET {
                        let Ok(_downlink) = respond.send_response(ok_response(), false) else {
                            return;
                        };
                        std::future::pending::<()>().await;
                    }
                    let mut body = request.into_body();
                    let mut length = 0;
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        length += chunk.len();
                    }
                    let _ = posts.send(length);
                    if released(release).await {
                        let _ = respond.send_response(ok_response(), true);
                    }
                });
            }
        });
        Box::pin(async move { Ok(Box::new(client) as BoxedTransportStream) })
    })
}

type H3ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// The stream receive window of the HTTP/3 test server, where quinn's default
/// is 1.25 MB.
///
/// When a receive stream ends, quinn keeps its state for a later stream of
/// the connection, and with it the heap that ordered the stream's chunks, at
/// the capacity it grew to: 56 bytes for every chunk that was waiting at once
/// (`Assembler::reinit` and `StreamsState::free_recv` in quinn-proto). The
/// default window takes a whole 1,000,000-byte POST, so that capacity was
/// however far the server had fallen behind the client: 64 to 512 chunks,
/// 3.5 to 28 KiB for each POST of a burst. On Linux, where datagrams arrive
/// in large batches, the burst measurement came to anything from 38 to
/// 80 KiB per flow in ten runs, all of the difference on the server's side,
/// against 27 KiB on macOS. 64 KiB is at most some 55 datagrams of a body,
/// so a heap stops at 64 chunks whatever the timing.
const SERVER_STREAM_WINDOW: u32 = 64 * 1024;

/// One QUIC connection to a loopback HTTP/3 server, shared by every dial.
async fn h3_dial(
    posts: mpsc::UnboundedSender<usize>,
    release: watch::Receiver<bool>,
) -> (XhttpH3Dial, quinn::Endpoint) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    let mut server_transport = quinn::TransportConfig::default();
    server_transport.stream_receive_window(SERVER_STREAM_WINDOW.into());
    server_config.transport_config(Arc::new(server_transport));
    let endpoint = quinn::Endpoint::server(
        server_config,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let server_addr = endpoint.local_addr().unwrap();

    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            let posts = posts.clone();
            let release = release.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let Ok(mut connection) =
                    h3::server::Connection::new(h3_quinn::Connection::new(connection)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = connection.accept().await {
                    let Ok((request, stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    tokio::spawn(serve_h3(request, stream, posts.clone(), release.clone()));
                }
            });
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let client = connect_h3(H3ConnectConfig {
        remote_addr: server_addr,
        server_name: "localhost".to_owned(),
        tls_config: Arc::new(client_tls),
        socket_protector: None,
        quic: H3QuicConfig::default(),
        realm: None,
        network_changes: None,
    })
    .await
    .unwrap();
    let dial: XhttpH3Dial = Arc::new(move || {
        let client = client.clone();
        Box::pin(async move { Ok(client) })
    });
    (dial, endpoint)
}

async fn serve_h3(
    request: Request<()>,
    mut stream: H3ServerStream,
    posts: mpsc::UnboundedSender<usize>,
    release: watch::Receiver<bool>,
) {
    if request.method() == Method::GET {
        if stream.send_response(ok_response()).await.is_err() {
            return;
        }
        std::future::pending::<()>().await;
    }
    let mut length = 0;
    while let Ok(Some(mut data)) = stream.recv_data().await {
        length += data.remaining();
        data.advance(data.remaining());
    }
    let _ = posts.send(length);
    if released(release).await {
        let _ = stream.send_response(ok_response()).await;
        let _ = stream.finish().await;
    }
}
