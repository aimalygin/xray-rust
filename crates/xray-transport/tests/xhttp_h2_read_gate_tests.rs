//! The read gate of a constrained host's XHTTP HTTP/2 connections: they
//! pause their socket reads while the response DATA they hold unread
//! reaches the gate's limit. Their streams open at the protocol's window
//! and each stream's window follows its own reader, up to 4 MiB, so that the
//! gate is a backstop that does not close while readers keep a steady pace.
//! Every test makes its own gate. Long paths are modelled on tokio's paused
//! clock.
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use h2::{server, SendStream};
use http::{Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout, Duration, Instant};

use xray_transport::stream::xhttp_h2_test_only::{
    connect_h2_with_gate, H2Client, H2ReceiveWindow, ReadGate,
};

const MIB: u32 = 1024 * 1024;
const CHUNK: usize = 16 * 1024;

/// A constrained host's windows. With the gate, every stream opens at the
/// protocol's 65,535 bytes plus a share of the opening budget and grows to
/// 4 MiB, and the connection window is 16 MiB on top of what the streams
/// hold; without it, streams open at 1 MiB and the BDP estimator grows them.
const WINDOWS: H2ReceiveWindow = H2ReceiveWindow::Adaptive {
    initial: MIB,
    max: 4 * MIB,
    connection: 16 * MIB,
};

/// Stream windows that take no notice of the gate they count against, as no
/// connection of a host has them: with these, downloads whose readers stop
/// fill the gate, which the windows of [`WINDOWS`] keep them from.
const HEEDLESS: H2ReceiveWindow = H2ReceiveWindow::Fixed(4 * MIB);

/// What a gated connection may read past the limit before it sees the gate
/// closed: one read buffer per connection.
const SLACK: usize = 256 * 1024;

type Respond = h2::server::SendResponse<Bytes>;

async fn pair(
    client_io: DuplexStream,
    server_io: DuplexStream,
    window: H2ReceiveWindow,
    gate: Option<Arc<ReadGate>>,
) -> (H2Client, mpsc::UnboundedReceiver<Respond>) {
    let client = connect_h2_with_gate(Box::new(client_io), None, window, gate);
    let server = server::Builder::new().handshake::<_, Bytes>(server_io);
    let (client, server) = tokio::join!(client, server);
    let mut server = server.unwrap();
    let (requests, accepted) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(Ok((_, respond))) = server.accept().await {
            if requests.send(respond).is_err() {
                break;
            }
        }
    });
    (client.unwrap(), accepted)
}

async fn open(
    client: &H2Client,
    accepted: &mut mpsc::UnboundedReceiver<Respond>,
) -> (impl AsyncRead + Unpin + Send + 'static, SendStream<Bytes>) {
    let request = Request::builder()
        .method(Method::GET)
        .uri("http://example.test/window")
        .body(())
        .unwrap();
    let pending = client.start_fixed(request, Bytes::new()).await.unwrap();
    let mut respond = accepted.recv().await.unwrap();
    let send = respond
        .send_response(
            Response::builder().status(StatusCode::OK).body(()).unwrap(),
            false,
        )
        .unwrap();
    (pending.open().await.unwrap(), send)
}

/// Sends what flow control lets through until the peer grants nothing for
/// `quiet`; returns the bytes sent.
async fn send_until_blocked(send: &mut SendStream<Bytes>, quiet: Duration) -> usize {
    let chunk = Bytes::from(vec![0xa5; CHUNK]);
    let mut sent = 0;
    loop {
        send.reserve_capacity(CHUNK);
        match timeout(quiet, poll_fn(|cx| send.poll_capacity(cx))).await {
            Ok(Some(Ok(granted))) if granted > 0 => {
                let take = granted.min(CHUNK);
                send.send_data(chunk.slice(..take), false).unwrap();
                sent += take;
            }
            Ok(Some(Ok(_))) => {}
            _ => return sent,
        }
    }
}

async fn send_all(mut send: SendStream<Bytes>, size: usize) {
    let chunk = Bytes::from(vec![0x5a; CHUNK]);
    let mut left = size;
    while left > 0 {
        send.reserve_capacity(left.min(CHUNK));
        // A stream whose response was dropped ends its sender.
        let Some(Ok(granted)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
            return;
        };
        let take = granted.min(left).min(CHUNK);
        if send.send_data(chunk.slice(..take), false).is_err() {
            return;
        }
        left -= take;
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn read_all(mut body: impl AsyncRead + Unpin) -> usize {
    let mut buffer = vec![0; 64 * 1024];
    let mut got = 0;
    loop {
        let read = body.read(&mut buffer).await.unwrap();
        if read == 0 {
            return got;
        }
        got += read;
    }
}

fn delayed_link(one_way: Duration) -> (DuplexStream, DuplexStream) {
    let (client, client_side) = tokio::io::duplex(1 << 20);
    let (server_side, server) = tokio::io::duplex(1 << 20);
    let (client_read, client_write) = tokio::io::split(client_side);
    let (server_read, server_write) = tokio::io::split(server_side);
    tokio::spawn(delay(client_read, server_write, one_way));
    tokio::spawn(delay(server_read, client_write, one_way));
    (client, server)
}

async fn delay(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin + Send + 'static,
    one_way: Duration,
) {
    let (queue, mut queued) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let writer = tokio::spawn(async move {
        while let Some((due, bytes)) = queued.recv().await {
            sleep_until(due).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
    });
    let mut buffer = vec![0u8; 64 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buffer).await {
        let _ = queue.send((Instant::now() + one_way, buffer[..read].to_vec()));
    }
    drop(queue);
    let _ = writer.await;
}

async fn connections(
    window: H2ReceiveWindow,
    gate: Option<Arc<ReadGate>>,
    rtt: Duration,
    count: usize,
) -> Vec<(H2Client, mpsc::UnboundedReceiver<Respond>)> {
    let mut connections = Vec::new();
    for _ in 0..count {
        let (client_io, server_io) = if rtt.is_zero() {
            tokio::io::duplex(1 << 20)
        } else {
            delayed_link(rtt / 2)
        };
        connections.push(pair(client_io, server_io, window, gate.clone()).await);
    }
    connections
}

/// Downloads of `total / streams` bytes each over `connections`, as xmux
/// spreads streams over them; MiB/s of all of them together.
async fn downloads_over(
    connections: &mut [(H2Client, mpsc::UnboundedReceiver<Respond>)],
    streams: usize,
    total: usize,
) -> f64 {
    let size = total / streams;
    let count = connections.len();
    let mut opened = Vec::new();
    for index in 0..streams {
        let (client, accepted) = &mut connections[index % count];
        opened.push(open(client, accepted).await);
    }
    let started = Instant::now();
    let mut tasks = Vec::new();
    for (body, send) in opened {
        tasks.push(tokio::spawn(send_all(send, size)));
        tasks.push(tokio::spawn(async move {
            assert_eq!(read_all(body).await, size);
        }));
    }
    for task in tasks {
        timeout(Duration::from_secs(36_000), task)
            .await
            .unwrap()
            .unwrap();
    }
    total as f64 / f64::from(MIB) / started.elapsed().as_secs_f64()
}

/// Runs a test body on the paused clock with a deadline, so that an await
/// the gate never lets finish fails the test instead of spinning on the
/// timers of the others.
async fn within<F: std::future::Future<Output = ()>>(body: F) {
    timeout(Duration::from_secs(900), body)
        .await
        .expect("the test did not finish within 900 s of paused time");
}

/// Reads `body` at `rate` bytes a second, in `step`-byte reads, until EOF.
async fn read_slowly(mut body: impl AsyncRead + Unpin, rate: usize, step: usize) -> usize {
    let mut buffer = vec![0; step];
    let mut got = 0;
    let pause = Duration::from_secs_f64(step as f64 / rate as f64);
    loop {
        let read = body.read(&mut buffer).await.unwrap();
        if read == 0 {
            return got;
        }
        got += read;
        sleep(pause).await;
    }
}

/// Slow readers on three connections: the gate holds what they leave
/// unread to its limit, all the time, and every download completes.
#[tokio::test(start_paused = true)]
async fn slow_readers_stay_within_the_limit_and_complete() {
    within(async {
        const LIMIT: usize = 2 * MIB as usize;
        let gate = ReadGate::new(LIMIT);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 3).await;
        let mut tasks = Vec::new();
        for index in 0..30 {
            let (client, accepted) = &mut pool[index % 3];
            let (body, send) = open(client, accepted).await;
            tasks.push(tokio::spawn(send_all(send, 4 * MIB as usize)));
            tasks.push(tokio::spawn(async move {
                assert_eq!(
                    read_slowly(body, 1 << 20, 16 * 1024).await,
                    4 * MIB as usize
                );
            }));
        }
        let watch = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                let mut most = 0;
                loop {
                    most = most.max(gate.held());
                    sleep(Duration::from_millis(5)).await;
                    if gate.held() == 0 && most > 0 && gate.unread() == 0 {
                        return most;
                    }
                }
            })
        };
        for task in tasks {
            timeout(Duration::from_secs(3600), task)
                .await
                .unwrap()
                .unwrap();
        }
        let most = watch.await.unwrap();
        assert!(most <= LIMIT + 3 * SLACK, "held {most}");
        assert!(most >= LIMIT / 2, "the limit was reached: {most}");
    })
    .await;
}

/// Readers that stop leave the gate closed; once they read again, the
/// connections read again and every download completes.
#[tokio::test(start_paused = true)]
async fn connections_read_again_once_readers_drain() {
    within(async {
        const LIMIT: usize = MIB as usize;
        let gate = ReadGate::new(LIMIT);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 2).await;
        // Every response opens before any DATA flows: a closed gate holds back
        // response HEADERS too.
        let mut bodies = Vec::new();
        let mut sends = Vec::new();
        for index in 0..8 {
            let (client, accepted) = &mut pool[index % 2];
            let (body, send) = open(client, accepted).await;
            bodies.push(body);
            sends.push(send);
        }
        let senders: Vec<_> = sends
            .into_iter()
            .map(|send| tokio::spawn(send_all(send, 2 * MIB as usize)))
            .collect();
        sleep(Duration::from_millis(500)).await;
        assert!(gate.is_closed());
        assert!(gate.held() <= LIMIT + 2 * SLACK, "{}", gate.held());
        let mut readers = Vec::new();
        for body in bodies {
            readers.push(tokio::spawn(read_all(body)));
        }
        for reader in readers {
            assert_eq!(
                timeout(Duration::from_secs(60), reader)
                    .await
                    .unwrap()
                    .unwrap(),
                2 * MIB as usize
            );
        }
        for sender in senders {
            sender.await.unwrap();
        }
        assert_eq!((gate.unread(), gate.held()), (0, 0));
    })
    .await;
}

/// A connection whose server hands the test both halves of each exchange.
async fn full_pair(
    gate: Arc<ReadGate>,
    read_idle: Option<Duration>,
) -> (
    H2Client,
    mpsc::UnboundedReceiver<(Request<h2::RecvStream>, Respond)>,
) {
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let client = connect_h2_with_gate(Box::new(client_io), read_idle, WINDOWS, Some(gate));
    let server = server::Builder::new().handshake::<_, Bytes>(server_io);
    let (client, server) = tokio::join!(client, server);
    let (client, mut server) = (client.unwrap(), server.unwrap());
    let (requests, accepted) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(Ok(exchange)) = server.accept().await {
            if requests.send(exchange).is_err() {
                break;
            }
        }
    });
    (client, accepted)
}

fn ok() -> Response<()> {
    Response::builder().status(StatusCode::OK).body(()).unwrap()
}

/// Reads a request body to its end, returning credit as it goes.
async fn sink(request: Request<h2::RecvStream>) -> usize {
    let mut body = request.into_body();
    let mut got = 0;
    while let Some(Ok(data)) = body.data().await {
        got += data.len();
        let _ = body.flow_control().release_capacity(data.len());
    }
    got
}

/// Traffic that is not response DATA counts nothing: a large upload (the
/// server's WINDOW_UPDATEs), responses dropped while their DATA is still
/// arriving, and everything else leave the gate at zero.
#[tokio::test(start_paused = true)]
async fn non_data_traffic_and_reset_streams_leave_nothing_counted() {
    within(async {
        let gate = ReadGate::new(MIB as usize);
        let (client, mut accepted) = full_pair(Arc::clone(&gate), None).await;
        let request = Request::builder()
            .method(Method::POST)
            .uri("http://example.test/up")
            .body(())
            .unwrap();
        let (mut upload, pending) = client.start_streaming(request).await.unwrap();
        let (incoming, mut respond) = accepted.recv().await.unwrap();
        let received = tokio::spawn(sink(incoming));
        let chunk = vec![1u8; 64 * 1024];
        for _ in 0..256 {
            upload.write_all(&chunk).await.unwrap();
        }
        upload.shutdown().await.unwrap();
        assert_eq!(received.await.unwrap(), 16 * MIB as usize);
        respond.send_response(ok(), true).unwrap();
        drop(pending);
        // Responses dropped mid-download.
        for _ in 0..4 {
            let request = Request::builder()
                .method(Method::GET)
                .uri("http://example.test/d")
                .body(())
                .unwrap();
            let pending = client.start_fixed(request, Bytes::new()).await.unwrap();
            let (_, mut respond) = accepted.recv().await.unwrap();
            let mut send = respond.send_response(ok(), false).unwrap();
            let body = pending.open().await.unwrap();
            send_until_blocked(&mut send, Duration::from_millis(20)).await;
            drop(body);
            let _ = send_until_blocked(&mut send, Duration::from_millis(20)).await;
        }
        sleep(Duration::from_millis(100)).await;
        assert_eq!((gate.unread(), gate.held()), (0, 0));
        assert!(!gate.is_closed());
    })
    .await;
}

/// Reads `bytes` of `body`, then stops reading and hands the body back.
async fn read_then_stop<B: AsyncRead + Unpin>(mut body: B, bytes: usize) -> B {
    let mut buffer = vec![0; 64 * 1024];
    let mut taken = 0;
    while taken < bytes {
        let read = body
            .read(&mut buffer[..(bytes - taken).min(64 * 1024)])
            .await
            .unwrap();
        assert!(read > 0);
        taken += read;
    }
    body
}

/// Watches the gate every 10 ms: it never holds more than `limit` and a
/// read buffer.
fn watch_held(gate: &Arc<ReadGate>, limit: usize) -> tokio::task::JoinHandle<()> {
    let gate = Arc::clone(gate);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(10)).await;
            let held = gate.held();
            assert!(held <= limit + SLACK, "held {held}");
        }
    })
}

/// Waits for stalled downloads to fill the gate.
async fn wait_closed(gate: &ReadGate) {
    timeout(Duration::from_secs(30), async {
        while !gate.is_closed() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stalled downloads fill the gate");
}

/// Two downloads with fixed windows of 4 MiB that stopped reading fill a
/// 4 MiB gate. Nothing drains, so after the stall time both are reset, their
/// readers see an error, and a third download completes. The gate never
/// holds more than its limit.
#[tokio::test(start_paused = true)]
async fn stalled_downloads_that_freeze_the_gate_are_reset() {
    within(async {
        const LIMIT: usize = 4 * MIB as usize;
        let gate = ReadGate::new(LIMIT);
        let watch = watch_held(&gate, LIMIT);
        let mut pool = connections(
            HEEDLESS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            1,
        )
        .await;
        let (client, accepted) = &mut pool[0];
        let mut stalled = Vec::new();
        for _ in 0..2 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            stalled.push(read_then_stop(body, MIB as usize).await);
        }
        wait_closed(&gate).await;
        let (body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 16 * MIB as usize));
        assert_eq!(
            timeout(Duration::from_secs(120), read_all(body))
                .await
                .unwrap(),
            16 * MIB as usize
        );
        assert_eq!(gate.resets(), 2);
        for mut body in stalled {
            let mut buffer = vec![0; 64 * 1024];
            let error = loop {
                match body.read(&mut buffer).await {
                    Ok(0) => panic!("a reset download ended cleanly"),
                    Ok(_) => {}
                    Err(error) => break error,
                }
            };
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        watch.abort();
    })
    .await;
}

/// With the hold policy nothing is reset: the stalled downloads keep the
/// gate closed and the others wait, and the gate still holds no more than
/// its limit. At 6 MiB it opens again for the second download while the
/// first, stalled, holds its window; two stalled windows close it.
#[tokio::test(start_paused = true)]
async fn the_hold_policy_keeps_stalled_downloads_and_the_bound() {
    within(async {
        const LIMIT: usize = 6 * MIB as usize;
        let gate = ReadGate::holding_stalled_streams(LIMIT);
        let watch = watch_held(&gate, LIMIT);
        let mut pool = connections(
            HEEDLESS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            1,
        )
        .await;
        let (client, accepted) = &mut pool[0];
        let mut stalled = Vec::new();
        for _ in 0..2 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            stalled.push(read_then_stop(body, 64 * MIB as usize).await);
        }
        wait_closed(&gate).await;
        // A new download waits behind the closed gate, its response HEADERS
        // included, for as long as the stalled ones do not read.
        assert!(timeout(Duration::from_secs(60), open(client, accepted))
            .await
            .is_err());
        assert_eq!(gate.resets(), 0);
        assert!(gate.is_closed());
        watch.abort();
        drop(stalled);
    })
    .await;
}

/// A hundred and twenty-four downloads hold 60 KiB each that their readers
/// never take, which leaves the others less than an eighth of the gate. An
/// active download next to them finds them stalled: one check resets those
/// that stalled first, until the rest cannot come to hold more than half
/// the gate, and it completes. The last of them read on.
#[tokio::test(start_paused = true)]
async fn many_small_stalled_downloads_make_room_at_once() {
    within(async {
        const STALLED: usize = 124;
        let gate = ReadGate::new(8 * MIB as usize);
        let watch = watch_held(&gate, 8 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 3).await;
        let mut stalled = Vec::new();
        for index in 0..STALLED {
            let (client, accepted) = &mut pool[index % 3];
            let (body, mut send) = timeout(Duration::from_secs(10), open(client, accepted))
                .await
                .unwrap();
            send.reserve_capacity(60 * 1024);
            let granted = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
            assert!(granted >= 60 * 1024);
            send.send_data(Bytes::from(vec![3; 60 * 1024]), false)
                .unwrap();
            stalled.push((body, send));
            sleep(Duration::from_millis(5)).await;
        }
        sleep(Duration::from_secs(1)).await;
        assert!(!gate.is_closed());
        assert_eq!(gate.unread(), STALLED * 60 * 1024);
        // Stalled from here on.
        sleep(Duration::from_secs(6)).await;
        assert_eq!(gate.resets(), 0, "nobody was crowded out yet");
        let (client, accepted) = &mut pool[0];
        let (body, send) = timeout(Duration::from_secs(10), open(client, accepted))
            .await
            .unwrap();
        tokio::spawn(send_all(send, 32 * MIB as usize));
        let started = Instant::now();
        assert_eq!(
            timeout(Duration::from_secs(60), read_all(body))
                .await
                .unwrap(),
            32 * MIB as usize
        );
        let resets = gate.resets() as usize;
        eprintln!(
            "reset {resets} stalled downloads; the active one took {:?}",
            started.elapsed()
        );
        assert!((STALLED / 2..STALLED).contains(&resets), "{resets}");
        assert!(started.elapsed() < CHECK_TIME, "one check cleared them");
        for (index, (mut body, _send)) in stalled.into_iter().enumerate() {
            let mut held = vec![0; 60 * 1024];
            assert_eq!(
                body.read_exact(&mut held).await.is_ok(),
                index >= resets,
                "download {index} of {STALLED}, {resets} reset"
            );
        }
        watch.abort();
    })
    .await;
}

/// Within this, a check made on a closure has run: the active download in
/// `many_small_stalled_downloads_make_room_at_once` waits for one check.
const CHECK_TIME: Duration = Duration::from_secs(2);

/// Six downloads on one connection grow their windows, stall and are reset,
/// their bodies kept (a stalled reader does not poll). Each reset gives the
/// connection back the credit of what it dropped: a download on the same
/// connection afterwards is as fast as on a fresh one. A download with a
/// fixed window on another connection fills the gate each time.
#[tokio::test(start_paused = true)]
async fn resets_give_the_connection_its_credit_back() {
    within(async {
        let rtt = Duration::from_millis(50);
        let gate = ReadGate::new(4 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), rtt, 1).await;
        let (client, accepted) = &mut pool[0];
        let mut others = connections(HEEDLESS, Some(Arc::clone(&gate)), rtt, 1).await;
        let mut kept = Vec::new();
        for round in 0..6 {
            let (body, send) = timeout(Duration::from_secs(30), open(client, accepted))
                .await
                .unwrap();
            tokio::spawn(send_all(send, 1 << 30));
            let body = timeout(
                Duration::from_secs(60),
                read_then_stop(body, 64 * MIB as usize),
            )
            .await
            .unwrap();
            let (other, accepted) = &mut others[0];
            let (filling, send) = open(other, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            // The two fill the gate; they are reset once it has stayed
            // closed for the stall time.
            sleep(Duration::from_secs(12)).await;
            assert_eq!(gate.resets(), 2 * (round + 1));
            kept.push((body, filling));
        }
        let (body, send) = timeout(Duration::from_secs(30), open(client, accepted))
            .await
            .unwrap();
        tokio::spawn(send_all(send, 32 * MIB as usize));
        let started = Instant::now();
        assert_eq!(
            timeout(Duration::from_secs(120), read_all(body))
                .await
                .unwrap(),
            32 * MIB as usize
        );
        let after = 32.0 / started.elapsed().as_secs_f64();
        let mut fresh = connections(WINDOWS, Some(ReadGate::new(4 * MIB as usize)), rtt, 1).await;
        let alone = downloads_over(&mut fresh, 1, 32 * MIB as usize).await;
        eprintln!("after six resets {after:.1} MiB/s, on a fresh connection {alone:.1} MiB/s");
        assert!(after >= alone * 0.9, "{after} against {alone}");
        drop(kept);
    })
    .await;
}

/// Readers that take something every 6 s, with the gate never closed,
/// are never reset; neither is a stalled download alone.
#[tokio::test(start_paused = true)]
async fn readers_with_room_are_never_reset() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 1).await;
        let (client, accepted) = &mut pool[0];
        // A stalled download alone: 1 MiB held, the gate open.
        let (alone, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        let alone = read_then_stop(alone, 1024).await;
        // Trickling readers.
        let mut readers = Vec::new();
        for _ in 0..3 {
            let (mut body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            readers.push(tokio::spawn(async move {
                let mut buffer = vec![0; 16 * 1024];
                for _ in 0..10 {
                    body.read_exact(&mut buffer).await.unwrap();
                    sleep(Duration::from_secs(6)).await;
                }
            }));
        }
        for reader in readers {
            reader.await.unwrap();
        }
        sleep(Duration::from_secs(60)).await;
        assert!(!gate.is_closed());
        assert_eq!(gate.resets(), 0);
        drop(alone);
    })
    .await;
}

/// A stalled download that reads again before the stall time is up keeps
/// its stream, even with the gate closing around it.
#[tokio::test(start_paused = true)]
async fn reading_again_before_the_stall_time_keeps_the_stream() {
    within(async {
        let gate = ReadGate::new(2 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 1).await;
        let (client, accepted) = &mut pool[0];
        let (paused, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 8 * MIB as usize));
        let paused = read_then_stop(paused, 1024).await;
        let (active, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 8 * MIB as usize));
        let active = tokio::spawn(read_slowly(active, 1 << 20, 16 * 1024));
        sleep(Duration::from_secs(3)).await;
        let resumed = tokio::spawn(read_all(paused));
        assert_eq!(
            timeout(Duration::from_secs(120), resumed)
                .await
                .unwrap()
                .unwrap(),
            8 * MIB as usize - 1024
        );
        assert_eq!(
            timeout(Duration::from_secs(120), active)
                .await
                .unwrap()
                .unwrap(),
            8 * MIB as usize
        );
        assert_eq!(gate.resets(), 0);
    })
    .await;
}

/// Keepalive and uploads live through a gate that closes and opens all
/// the time under slow readers: an upload on the same connection completes
/// and the connection stays up past its read-idle time.
#[tokio::test(start_paused = true)]
async fn uploads_and_keepalive_survive_a_flapping_gate() {
    within(async {
        const LIMIT: usize = MIB as usize;
        let gate = ReadGate::new(LIMIT);
        let (client, mut accepted) =
            full_pair(Arc::clone(&gate), Some(Duration::from_secs(1))).await;
        let mut readers = Vec::new();
        for _ in 0..6 {
            let request = Request::builder()
                .method(Method::GET)
                .uri("http://example.test/d")
                .body(())
                .unwrap();
            let pending = client.start_fixed(request, Bytes::new()).await.unwrap();
            let (_, mut respond) = accepted.recv().await.unwrap();
            let send = respond
                .send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                )
                .unwrap();
            tokio::spawn(send_all(send, 4 * MIB as usize));
            let body = pending.open().await.unwrap();
            readers.push(tokio::spawn(read_slowly(body, 512 * 1024, 16 * 1024)));
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri("http://example.test/up")
            .body(())
            .unwrap();
        let (mut upload, pending) = client.start_streaming(request).await.unwrap();
        let (incoming, mut respond) = accepted.recv().await.unwrap();
        let sink = tokio::spawn(async move {
            let got = sink(incoming).await;
            let _ = respond.send_response(ok(), true);
            got
        });
        let chunk = vec![2u8; 64 * 1024];
        for _ in 0..128 {
            timeout(Duration::from_secs(60), upload.write_all(&chunk))
                .await
                .unwrap()
                .unwrap();
        }
        upload.shutdown().await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(60), sink)
                .await
                .unwrap()
                .unwrap(),
            8 * MIB as usize
        );
        drop(pending);
        for reader in readers {
            assert_eq!(
                timeout(Duration::from_secs(120), reader)
                    .await
                    .unwrap()
                    .unwrap(),
                4 * MIB as usize
            );
        }
        assert!(client.is_live(), "keepalive did not retire the connection");
    })
    .await;
}

/// The most window a stream opens with on a gated connection, as a lone
/// stream gets it: 1 MiB of the 4 MiB opening budget.
const OPENING: usize = MIB as usize;

/// A response of `size` bytes with END_STREAM, sent once the window allows.
async fn send_small(mut send: SendStream<Bytes>, size: usize) {
    send.reserve_capacity(size);
    let mut left = size;
    while left > 0 {
        let Some(Ok(granted)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
            return;
        };
        let take = granted.min(left);
        left -= take;
        if send
            .send_data(Bytes::from(vec![1; take]), left == 0)
            .is_err()
        {
            return;
        }
    }
}

/// One small exchange on `client`: how long from the request until the
/// whole 1 KiB response was read.
async fn probe(client: &H2Client, accepted: &mut mpsc::UnboundedReceiver<Respond>) -> Duration {
    let started = Instant::now();
    let (body, send) = open(client, accepted).await;
    tokio::spawn(send_small(send, 1024));
    assert_eq!(read_all(body).await, 1024);
    started.elapsed()
}

/// The field regression: a speed test's downloads, whose app reads less
/// than the server could send, share a connection with a small request.
/// Holding the gate shut stopped that request behind a full socket for
/// hundreds of milliseconds; with each stream's window following its reader
/// the gate does not close after the start-up, and the request takes a round
/// trip or a few.
#[tokio::test(start_paused = true)]
async fn lagging_readers_keep_the_gate_open_and_a_small_request_quick() {
    within(async {
        let rtt = Duration::from_millis(50);
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), rtt, 1).await;
        let (client, accepted) = &mut pool[0];
        let mut readers = Vec::new();
        for _ in 0..24 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            // 3 MiB/s in all, a fraction of what the path carries.
            readers.push(tokio::spawn(read_slowly(body, 128 * 1024, 16 * 1024)));
        }
        // The start-up: every stream opens with its whole window, and the
        // stream level trims them only as their readers read, 24 MiB at
        // 3 MiB/s. The gate bounds that, as on a standard host.
        sleep(Duration::from_secs(10)).await;
        let closures = gate.closures();
        let mut most = 0;
        for _ in 0..50 {
            sleep(Duration::from_millis(100)).await;
            most = most.max(gate.held());
        }
        let mut probes = Vec::new();
        for _ in 0..10 {
            probes.push(probe(client, accepted).await);
            sleep(Duration::from_millis(200)).await;
            most = most.max(gate.held());
        }
        probes.sort();
        let median = probes[probes.len() / 2];
        eprintln!(
            "closures {closures} in the start-up and {} after, most held {:.2} MiB, \
             probes {probes:?}",
            gate.closures() - closures,
            most as f64 / f64::from(MIB)
        );
        assert_eq!(
            gate.closures(),
            closures,
            "the gate closed after the start-up"
        );
        // The server hands connection credit to its streams in turn, so
        // the request waits for one turn, a fraction of a second here; held
        // behind the closed gate it waited seconds.
        assert!(
            median <= rtt * 8,
            "a small exchange took {median:?} (median)"
        );
        assert_eq!(gate.resets(), 0);
        for reader in readers {
            reader.abort();
        }
    })
    .await;
}

/// Reads `body` until `stop` is set, counting into `read`; hands the body
/// back.
async fn read_until<B: AsyncRead + Unpin>(
    mut body: B,
    read: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> B {
    let mut buffer = vec![0; 64 * 1024];
    while !stop.load(Ordering::SeqCst) {
        let got = body.read(&mut buffer).await.unwrap();
        assert!(got > 0);
        read.fetch_add(got, Ordering::SeqCst);
    }
    body
}

/// Sends until the stream is reset or `size` is out, counting into `sent`.
async fn send_counted(mut send: SendStream<Bytes>, size: usize, sent: Arc<AtomicUsize>) {
    let chunk = Bytes::from(vec![0x5a; CHUNK]);
    let mut left = size;
    while left > 0 {
        send.reserve_capacity(left.min(CHUNK));
        let Some(Ok(granted)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
            return;
        };
        let take = granted.min(left).min(CHUNK);
        if send.send_data(chunk.slice(..take), false).is_err() {
            return;
        }
        sent.fetch_add(take, Ordering::SeqCst);
        left -= take;
    }
}

/// Readers that keep up grow their streams' windows well past what the
/// streams opened with: their downloads run faster than the opening windows
/// carry over the round trip, and once they stop, the server finds it could
/// send far more than those windows.
#[tokio::test(start_paused = true)]
async fn readers_that_keep_up_grow_their_windows() {
    within(async {
        let rtt = Duration::from_millis(100);
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), rtt, 1).await;
        let (client, accepted) = &mut pool[0];
        let sent = Arc::new(AtomicUsize::new(0));
        let read = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_counted(send, 1 << 30, Arc::clone(&sent)));
            readers.push(tokio::spawn(read_until(
                body,
                Arc::clone(&read),
                Arc::clone(&stop),
            )));
        }
        sleep(Duration::from_secs(3)).await;
        let before = read.load(Ordering::SeqCst);
        sleep(Duration::from_secs(1)).await;
        let rate = (read.load(Ordering::SeqCst) - before) as f64 / f64::from(MIB);
        // What the most a stream opens with carries over this round trip.
        let opening_rate = OPENING as f64 / f64::from(MIB) / rtt.as_secs_f64();
        stop.store(true, Ordering::SeqCst);
        let mut bodies = Vec::new();
        for reader in readers {
            bodies.push(reader.await.unwrap());
        }
        sleep(Duration::from_secs(2)).await;
        let outstanding = sent.load(Ordering::SeqCst) - read.load(Ordering::SeqCst);
        eprintln!(
            "{rate:.1} MiB/s (an opening window carries {opening_rate:.1}), \
             {:.2} MiB sent past the last read",
            outstanding as f64 / f64::from(MIB)
        );
        assert!(rate > 3.0 * opening_rate, "{rate:.1} MiB/s");
        assert!(outstanding > 3 * OPENING, "{outstanding}");
        assert_eq!(gate.resets(), 0);
        drop(bodies);
    })
    .await;
}

/// Three downloads that stop reading, each holding its opening stream
/// window, then a fourth download of 32 MiB on the same connection: what
/// the stalled ones hold, if gated, and the fourth's MiB/s.
async fn fourth_next_to_three_stalled(gate: Option<Arc<ReadGate>>) -> (Option<usize>, f64) {
    let rtt = Duration::from_millis(50);
    let mut pool = connections(WINDOWS, gate.clone(), rtt, 1).await;
    let (client, accepted) = &mut pool[0];
    let mut stalled = Vec::new();
    for _ in 0..3 {
        let (body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        stalled.push(read_then_stop(body, 16 * 1024).await);
    }
    // Stalled from here on.
    sleep(Duration::from_secs(6)).await;
    let held = gate.map(|gate| gate.held());
    let (body, send) = open(client, accepted).await;
    tokio::spawn(send_all(send, 32 * MIB as usize));
    let started = Instant::now();
    assert_eq!(
        timeout(Duration::from_secs(60), read_all(body))
            .await
            .unwrap(),
        32 * MIB as usize
    );
    let rate = 32.0 / started.elapsed().as_secs_f64();
    drop(stalled);
    (held, rate)
}

/// Three downloads that stalled next to a fourth on the same connection:
/// what they hold does not use up what the fourth may be sent, so it runs
/// at least about as fast as on a connection with no gate and a fixed
/// 16 MiB window, and nothing is reset: the stalled ones hold less than
/// half the gate.
#[tokio::test(start_paused = true)]
async fn three_stalled_downloads_do_not_stop_a_fourth() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let (held, next_to) = fourth_next_to_three_stalled(Some(Arc::clone(&gate))).await;
        let held = held.unwrap();
        let (_, fixed) = fourth_next_to_three_stalled(None).await;
        eprintln!(
            "the stalled hold {:.2} MiB; next to them {next_to:.1} MiB/s, \
             with a fixed window {fixed:.1} MiB/s",
            held as f64 / f64::from(MIB)
        );
        assert!(next_to >= fixed * 0.8, "{next_to} against {fixed}");
        assert_eq!(gate.resets(), 0);
    })
    .await;
}

/// Reads `body` until aborted, counting into `read`.
async fn read_counted(mut body: impl AsyncRead + Unpin, read: Arc<AtomicUsize>) {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let got = body.read(&mut buffer).await.unwrap();
        assert!(got > 0);
        read.fetch_add(got, Ordering::SeqCst);
    }
}

/// Bytes `read` gains over `span`, as MiB/s.
async fn rate_over(read: &AtomicUsize, span: Duration) -> f64 {
    let before = read.load(Ordering::SeqCst);
    sleep(span).await;
    (read.load(Ordering::SeqCst) - before) as f64 / f64::from(MIB) / span.as_secs_f64()
}

/// Three downloads read as fast as they come on one connection, next to a
/// fourth read at 256 KiB/s if `slow`, on stream windows of `window`: the
/// three's MiB/s together, once past the ramp.
async fn fast_next_to_slow(window: u32, slow: bool) -> f64 {
    let windows = H2ReceiveWindow::Adaptive {
        initial: window,
        max: window,
        connection: 16 * MIB,
    };
    let gate = ReadGate::new(8 * MIB as usize);
    let mut pool = connections(windows, Some(gate), Duration::from_millis(50), 1).await;
    let (client, accepted) = &mut pool[0];
    let mut tasks = Vec::new();
    if slow {
        let (body, send) = open(client, accepted).await;
        tasks.push(tokio::spawn(send_all(send, 1 << 30)));
        tasks.push(tokio::spawn(async move {
            read_slowly(body, 256 * 1024, 16 * 1024).await;
        }));
    }
    let read = Arc::new(AtomicUsize::new(0));
    for _ in 0..3 {
        let (body, send) = open(client, accepted).await;
        tasks.push(tokio::spawn(send_all(send, 1 << 30)));
        tasks.push(tokio::spawn(read_counted(body, Arc::clone(&read))));
    }
    sleep(Duration::from_secs(3)).await;
    let rate = rate_over(&read, Duration::from_secs(5)).await;
    for task in tasks {
        task.abort();
    }
    rate
}

/// A download read slowly (a video at its bitrate) keeps its own stream
/// window full. That window is its own queue, not the connection's: the
/// downloads next to it, read as fast as they come, keep their speed.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_does_not_hold_back_its_co_tenants() {
    within(async {
        for window in [MIB, 4 * MIB] {
            let alone = fast_next_to_slow(window, false).await;
            let next_to = fast_next_to_slow(window, true).await;
            eprintln!(
                "stream window {} MiB: three fast {alone:.1} MiB/s alone, \
                 {next_to:.1} MiB/s next to a slow one",
                window / MIB
            );
            assert!(
                next_to >= alone * 0.8,
                "window {window}: {next_to:.1} against {alone:.1} MiB/s"
            );
        }
    })
    .await;
}

/// A download whose reader stops while its server keeps sending: the
/// download next to it on the same connection keeps its speed in the
/// seconds before the stopped one counts as stalled, and nothing is reset.
#[tokio::test(start_paused = true)]
async fn a_reader_that_stops_does_not_freeze_its_co_tenant() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(
            WINDOWS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            1,
        )
        .await;
        let (client, accepted) = &mut pool[0];
        let stop = Arc::new(AtomicBool::new(false));
        let (body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        let stopping = tokio::spawn(read_until(
            body,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&stop),
        ));
        let (body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        let read = Arc::new(AtomicUsize::new(0));
        let live = tokio::spawn(read_counted(body, Arc::clone(&read)));
        sleep(Duration::from_millis(500)).await;
        let before = rate_over(&read, Duration::from_millis(500)).await;
        stop.store(true, Ordering::SeqCst);
        let stopped = stopping.await.unwrap();
        sleep(Duration::from_millis(500)).await;
        let after = rate_over(&read, Duration::from_millis(2500)).await;
        eprintln!("co-tenant {before:.1} MiB/s before the stop, {after:.1} MiB/s after");
        assert!(
            after >= before * 0.8,
            "{after:.1} against {before:.1} MiB/s"
        );
        assert_eq!(gate.resets(), 0);
        live.abort();
        drop(stopped);
    })
    .await;
}

/// A download whose reader stops once its window filled, the last of it in
/// one burst, with nothing more to arrive and nothing more to take, leaves
/// its connection room: what it holds comes on top of the connection window,
/// and another download on the connection completes.
#[tokio::test(start_paused = true)]
async fn a_stopped_download_leaves_its_connection_room() {
    within(async {
        // Without a gate these would open every stream at 4 MiB.
        let windows = H2ReceiveWindow::Adaptive {
            initial: 4 * MIB,
            max: 4 * MIB,
            connection: 16 * MIB,
        };
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(windows, Some(Arc::clone(&gate)), Duration::ZERO, 1).await;
        let (client, accepted) = &mut pool[0];
        let (stalled, mut send) = open(client, accepted).await;
        // The stalled download sends what its window allows, then tries a
        // burst after a pause: nothing arrives once its window is full.
        tokio::spawn(async move {
            let chunk = Bytes::from(vec![7; CHUNK]);
            let mut sent = 0;
            for burst in [2 * MIB as usize - 256 * 1024, usize::MAX] {
                if burst == usize::MAX {
                    sleep(Duration::from_millis(20)).await;
                }
                while sent < burst {
                    send.reserve_capacity(CHUNK);
                    let Some(Ok(granted)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
                        return;
                    };
                    let take = granted.min(CHUNK).min(burst - sent);
                    if send.send_data(chunk.slice(..take), false).is_err() {
                        return;
                    }
                    sent += take;
                }
            }
        });
        let (body, send) = open(client, accepted).await;
        let reader = tokio::spawn(read_all(body));
        sleep(Duration::from_millis(50)).await;
        tokio::spawn(send_all(send, MIB as usize));
        assert_eq!(
            timeout(Duration::from_secs(30), reader)
                .await
                .expect("the second download completed")
                .unwrap(),
            MIB as usize
        );
        drop(stalled);
    })
    .await;
}

/// A few downloads on one connection whose readers together take less than
/// the path carries: each keeps a short queue of its own and the connection
/// a short queue in all, the gate does not close, and a small request on the
/// same connection stays quick.
#[tokio::test(start_paused = true)]
async fn a_few_lagging_readers_keep_short_queues() {
    within(async {
        let rtt = Duration::from_millis(50);
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), rtt, 1).await;
        let (client, accepted) = &mut pool[0];
        let mut readers = Vec::new();
        for _ in 0..4 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            readers.push(tokio::spawn(read_slowly(body, 256 * 1024, 16 * 1024)));
        }
        // The ramp: the streams' opening windows fill, and the stream level
        // shrinks them as their readers read.
        sleep(Duration::from_secs(8)).await;
        let mut most = 0;
        for _ in 0..40 {
            sleep(Duration::from_millis(100)).await;
            most = most.max(gate.held());
        }
        let mut probes = Vec::new();
        for _ in 0..5 {
            probes.push(probe(client, accepted).await);
            sleep(Duration::from_millis(200)).await;
        }
        probes.sort();
        eprintln!(
            "four lagging: most held {:.2} MiB after the ramp, closures {}, probes {probes:?}",
            most as f64 / f64::from(MIB),
            gate.closures()
        );
        assert!(most < MIB as usize, "held {most}");
        assert_eq!(gate.closures(), 0);
        assert!(probes[2] <= rtt * 4, "{probes:?}");
        for reader in readers {
            reader.abort();
        }
    })
    .await;
}

/// A reader that takes 2 MiB at once, once a second, from a server that
/// sends as fast as it may: its MiB/s over 20 s.
async fn bursty(windows: H2ReceiveWindow, gate: Option<Arc<ReadGate>>) -> f64 {
    let mut pool = connections(windows, gate, Duration::from_millis(50), 1).await;
    let (client, accepted) = &mut pool[0];
    let (mut body, send) = open(client, accepted).await;
    let sender = tokio::spawn(send_all(send, 1 << 30));
    let started = Instant::now();
    let mut got = 0;
    let mut buffer = vec![0; 64 * 1024];
    while started.elapsed() < Duration::from_secs(20) {
        let mut burst = 0;
        while burst < 2 * MIB as usize {
            let read = body
                .read(&mut buffer[..(2 * MIB as usize - burst).min(64 * 1024)])
                .await
                .unwrap();
            assert!(read > 0);
            burst += read;
        }
        got += burst;
        sleep(Duration::from_secs(1)).await;
    }
    sender.abort();
    got as f64 / f64::from(MIB) / started.elapsed().as_secs_f64()
}

/// A reader that reads in bursts leaves a queue standing between them. The
/// stream level shrinks its window for that, and gives it back as soon as a
/// burst runs it dry: it reads about as fast as on fixed windows.
#[tokio::test(start_paused = true)]
async fn a_bursty_reader_keeps_its_pace() {
    within(async {
        let fixed = bursty(H2ReceiveWindow::Fixed(4 * MIB), None).await;
        let regulated = bursty(WINDOWS, Some(ReadGate::new(8 * MIB as usize))).await;
        eprintln!("bursty reader: {regulated:.2} MiB/s, {fixed:.2} on fixed windows");
        assert!(regulated >= fixed * 0.9, "{regulated} against {fixed}");
    })
    .await;
}

/// Reads `body` at `pace` bytes a second (`usize::MAX`: as fast as it comes;
/// 0: not at all), in 16 KiB reads, counting into `read`, until aborted.
async fn read_paced(
    mut body: impl AsyncRead + Unpin,
    pace: Arc<AtomicUsize>,
    read: Arc<AtomicUsize>,
) {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let rate = pace.load(Ordering::SeqCst);
        if rate == 0 {
            sleep(Duration::from_millis(10)).await;
            continue;
        }
        let step = if rate == usize::MAX {
            64 * 1024
        } else {
            16 * 1024
        };
        let got = body.read(&mut buffer[..step]).await.unwrap();
        assert!(got > 0);
        read.fetch_add(got, Ordering::SeqCst);
        if rate != usize::MAX {
            sleep(Duration::from_secs_f64(got as f64 / rate as f64)).await;
        }
    }
}

/// Windows of 4 MiB from the start where no gate regulates the streams, as
/// after the BDP estimator grew them; a gated connection opens every stream
/// at the protocol's window whatever `initial` says.
const WIDE: H2ReceiveWindow = H2ReceiveWindow::Adaptive {
    initial: 4 * MIB,
    max: 4 * MIB,
    connection: 16 * MIB,
};

/// Eight downloads on one connection read at 1 MiB/s each; two of their
/// readers stop while their server keeps sending. A stream that reads keeps
/// a window of about its share of the standing budget, so the stopped ones
/// absorb little: the others keep their pace, with no stretch at zero,
/// and the gate does not close.
#[tokio::test(start_paused = true)]
async fn readers_that_stop_absorb_little_and_the_others_keep_their_pace() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool =
            connections(WIDE, Some(Arc::clone(&gate)), Duration::from_millis(50), 1).await;
        let (client, accepted) = &mut pool[0];
        let mut paces = Vec::new();
        let live = Arc::new(AtomicUsize::new(0));
        for index in 0..8 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            let pace = Arc::new(AtomicUsize::new(MIB as usize));
            let read = if index < 2 {
                Arc::new(AtomicUsize::new(0))
            } else {
                Arc::clone(&live)
            };
            tokio::spawn(read_paced(body, Arc::clone(&pace), read));
            paces.push(pace);
        }
        sleep(Duration::from_secs(4)).await;
        for pace in &paces[..2] {
            pace.store(0, Ordering::SeqCst);
        }
        let closures = gate.closures();
        let mut slowest = f64::MAX;
        for _ in 0..24 {
            slowest = slowest.min(rate_over(&live, Duration::from_millis(250)).await);
        }
        eprintln!(
            "stopped two of eight: the others' slowest 250 ms {slowest:.2} MiB/s, \
             held {:.2} MiB, closures {} before the stop and {} after",
            gate.held() as f64 / f64::from(MIB),
            closures,
            gate.closures() - closures
        );
        // The six read 6 MiB/s together: no stretch near zero.
        assert!(slowest >= 1.5, "{slowest:.2} MiB/s");
        assert_eq!(gate.closures(), closures, "the gate closed after the stop");
    })
    .await;
}

/// Eight downloads on one connection read at 1 MiB/s each; four of their
/// readers stop while their server keeps sending. A stream that reads keeps
/// a window of about its share of the standing budget, so the stopped ones
/// absorb little: the others keep their pace, with no stretch at zero,
/// and the gate does not close.
#[tokio::test(start_paused = true)]
async fn half_the_readers_stop_and_the_others_keep_their_pace() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool =
            connections(WIDE, Some(Arc::clone(&gate)), Duration::from_millis(50), 1).await;
        let (client, accepted) = &mut pool[0];
        let mut paces = Vec::new();
        let live = Arc::new(AtomicUsize::new(0));
        for index in 0..8 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            let pace = Arc::new(AtomicUsize::new(MIB as usize));
            let read = if index < 4 {
                Arc::new(AtomicUsize::new(0))
            } else {
                Arc::clone(&live)
            };
            tokio::spawn(read_paced(body, Arc::clone(&pace), read));
            paces.push(pace);
        }
        sleep(Duration::from_secs(4)).await;
        for pace in &paces[..4] {
            pace.store(0, Ordering::SeqCst);
        }
        let closures = gate.closures();
        let mut slowest = f64::MAX;
        for _ in 0..24 {
            slowest = slowest.min(rate_over(&live, Duration::from_millis(250)).await);
        }
        eprintln!(
            "stopped four of eight: the others' slowest 250 ms {slowest:.2} MiB/s, \
             held {:.2} MiB, closures {} before the stop and {} after",
            gate.held() as f64 / f64::from(MIB),
            closures,
            gate.closures() - closures
        );
        // The four read 4 MiB/s together: no stretch near zero.
        assert!(slowest >= 1.0, "{slowest:.2} MiB/s");
        assert_eq!(gate.closures(), closures, "the gate closed after the stop");
    })
    .await;
}

/// A download read slowly next to a fast one, then fast: it reaches the
/// fast one's pace within about a second, its window growing back with its
/// share of the connection's reading.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_that_speeds_up_regains_its_window() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(WIDE, Some(gate), Duration::from_millis(50), 1).await;
        let (client, accepted) = &mut pool[0];
        let (slow, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        let pace = Arc::new(AtomicUsize::new(256 * 1024));
        let slow_read = Arc::new(AtomicUsize::new(0));
        tokio::spawn(read_paced(slow, Arc::clone(&pace), Arc::clone(&slow_read)));
        let (fast, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 30));
        let fast_read = Arc::new(AtomicUsize::new(0));
        tokio::spawn(read_counted(fast, Arc::clone(&fast_read)));
        sleep(Duration::from_secs(6)).await;
        pace.store(usize::MAX, Ordering::SeqCst);
        sleep(Duration::from_secs(1)).await;
        let (before_slow, before_fast) = (
            slow_read.load(Ordering::SeqCst),
            fast_read.load(Ordering::SeqCst),
        );
        sleep(Duration::from_secs(1)).await;
        let was = (slow_read.load(Ordering::SeqCst) - before_slow) as f64 / f64::from(MIB);
        let fast = (fast_read.load(Ordering::SeqCst) - before_fast) as f64 / f64::from(MIB);
        eprintln!("1-2 s after speeding up: {was:.1} MiB/s, the fast one {fast:.1} MiB/s");
        assert!(was >= fast * 0.8, "{was:.1} against {fast:.1} MiB/s");
    })
    .await;
}

/// Two readers read fast and their windows grow by grants to 4 MiB; then
/// they slow down, and one stops. The stopped one is trimmed from its grown
/// window, so it absorbs about its share of the budget, not 4 MiB.
#[tokio::test(start_paused = true)]
async fn trimming_follows_a_grown_window() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(
            WINDOWS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            1,
        )
        .await;
        let (client, accepted) = &mut pool[0];
        let mut paces = Vec::new();
        for _ in 0..2 {
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            let pace = Arc::new(AtomicUsize::new(usize::MAX));
            tokio::spawn(read_paced(
                body,
                Arc::clone(&pace),
                Arc::new(AtomicUsize::new(0)),
            ));
            paces.push(pace);
        }
        // Fast: the windows grow to 4 MiB.
        sleep(Duration::from_secs(3)).await;
        for pace in &paces {
            pace.store(MIB as usize, Ordering::SeqCst);
        }
        sleep(Duration::from_secs(4)).await;
        paces[0].store(0, Ordering::SeqCst);
        sleep(Duration::from_secs(3)).await;
        let held = gate.held();
        eprintln!(
            "after the stop: held {:.2} MiB",
            held as f64 / f64::from(MIB)
        );
        assert!(held < 2 * MIB as usize, "held {held}");
    })
    .await;
}

/// Sixty-four downloads over three connections read at 6 MiB/s in all.
/// After the start-up, in which their opening windows drain, the gate does
/// not close again and what they hold stays near what the streams behind
/// may keep standing together.
#[tokio::test(start_paused = true)]
async fn many_throttled_readers_settle_near_the_budget() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(
            WINDOWS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            3,
        )
        .await;
        for index in 0..64 {
            let (client, accepted) = &mut pool[index % 3];
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            tokio::spawn(read_slowly(body, 96 * 1024, 16 * 1024));
        }
        sleep(Duration::from_secs(20)).await;
        let closures = gate.closures();
        let mut most = 0;
        for _ in 0..100 {
            sleep(Duration::from_millis(100)).await;
            most = most.max(gate.held());
        }
        eprintln!(
            "64 throttled: closures {closures} in the start-up and {} after, most held {:.2} MiB",
            gate.closures() - closures,
            most as f64 / f64::from(MIB)
        );
        assert_eq!(
            gate.closures(),
            closures,
            "the gate closed after the start-up"
        );
        assert!(most < 4 * MIB as usize, "held {most}");
    })
    .await;
}

/// Eight downloads read at 256 KiB/s next to three read as fast as they come,
/// on one connection: once the slow ones' opening windows have drained, the
/// fast ones run at the pace they have alone: each stream's window grows
/// with its own reader. (Without the gate, where SETTINGS and the BDP
/// estimator set every stream's window, they do not: the estimator stops
/// growing the windows while the slow ones' samples show nothing to grow
/// for.)
#[tokio::test(start_paused = true)]
async fn many_slow_readers_do_not_hold_back_fast_ones() {
    within(async {
        async fn fast_rate(slow: usize, gate: Option<Arc<ReadGate>>) -> f64 {
            let mut pool = connections(WINDOWS, gate, Duration::from_millis(50), 1).await;
            let (client, accepted) = &mut pool[0];
            let mut tasks = Vec::new();
            for _ in 0..slow {
                let (body, send) = open(client, accepted).await;
                tasks.push(tokio::spawn(send_all(send, 1 << 30)));
                tasks.push(tokio::spawn(async move {
                    read_slowly(body, 256 * 1024, 16 * 1024).await;
                }));
            }
            let read = Arc::new(AtomicUsize::new(0));
            for _ in 0..3 {
                let (body, send) = open(client, accepted).await;
                tasks.push(tokio::spawn(send_all(send, 1 << 30)));
                tasks.push(tokio::spawn(read_counted(body, Arc::clone(&read))));
            }
            // The slow ones' opening windows drain at their readers' pace.
            sleep(Duration::from_secs(8)).await;
            let rate = rate_over(&read, Duration::from_secs(5)).await;
            for task in tasks {
                task.abort();
            }
            rate
        }
        let alone = fast_rate(0, Some(ReadGate::new(8 * MIB as usize))).await;
        let free = fast_rate(8, None).await;
        let next_to = fast_rate(8, Some(ReadGate::new(8 * MIB as usize))).await;
        eprintln!(
            "three fast: {alone:.1} MiB/s alone, next to eight slow {next_to:.1}, \
             {free:.1} without a gate"
        );
        // What the slow ones may come to hold is not the fast ones' to use.
        assert!(next_to >= alone * 0.8, "{next_to:.1} against {alone:.1}");
        let _ = free;
    })
    .await;
}

/// A lone download on a regulated connection opens with a 1 MiB window and
/// doubles it every round trip while its reader keeps up: within a few round
/// trips it runs as fast as on the windows a standard host opens with.
#[tokio::test(start_paused = true)]
async fn a_lone_download_reaches_its_pace_within_a_few_round_trips() {
    within(async {
        async fn rate(gate: Option<Arc<ReadGate>>) -> f64 {
            let mut pool = connections(WINDOWS, gate, Duration::from_millis(100), 1).await;
            let (client, accepted) = &mut pool[0];
            let (body, send) = open(client, accepted).await;
            let sender = tokio::spawn(send_all(send, 1 << 30));
            let read = Arc::new(AtomicUsize::new(0));
            let reader = tokio::spawn(read_counted(body, Arc::clone(&read)));
            // Half a second is five round trips.
            sleep(Duration::from_millis(500)).await;
            let rate = rate_over(&read, Duration::from_secs(2)).await;
            reader.abort();
            sender.abort();
            rate
        }
        let standard = rate(None).await;
        let regulated = rate(Some(ReadGate::new(8 * MIB as usize))).await;
        eprintln!(
            "lone download from 0.5 s: {regulated:.1} MiB/s, {standard:.1} on standard windows"
        );
        assert!(
            regulated >= standard * 0.9,
            "{regulated:.1} against {standard:.1}"
        );
    })
    .await;
}

/// 110 downloads whose readers never read, opened one after another, hold
/// no more than the windows they opened with: shares of the 4 MiB opening
/// budget, then 64 KiB each. Together that reaches the gate, which closes
/// once or twice while they open, and holds them under its limit.
#[tokio::test(start_paused = true)]
async fn downloads_that_never_read_hold_their_opening_windows() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let mut pool = connections(
            WINDOWS,
            Some(Arc::clone(&gate)),
            Duration::from_millis(50),
            3,
        )
        .await;
        let mut bodies = Vec::new();
        for index in 0..110 {
            let (client, accepted) = &mut pool[index % 3];
            let (body, send) = open(client, accepted).await;
            tokio::spawn(send_all(send, 1 << 30));
            bodies.push(body);
        }
        sleep(Duration::from_secs(2)).await;
        let held = gate.held();
        eprintln!(
            "110 never read: held {:.2} MiB, closures {}",
            held as f64 / f64::from(MIB),
            gate.closures()
        );
        assert!(gate.closures() <= 2, "closures {}", gate.closures());
        assert!(held < 8 * MIB as usize + SLACK, "held {held}");
        assert!(held <= 4 * MIB as usize + 110 * 64 * 1024, "held {held}");
        drop(bodies);
    })
    .await;
}

/// Cost against main: aggregate MiB/s of 1, 2, 8 and 32 downloads of 64 MiB
/// together over three connections, at 50 and 200 ms, with readers that keep
/// up. Slow: run with `--ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "a cost table, about a minute"]
async fn long_path_cost_table() {
    within(async {
        for rtt in [50u64, 200] {
            let rtt = Duration::from_millis(rtt);
            for streams in [1usize, 2, 8, 32] {
                let mut line = format!("rtt {rtt:?} streams {streams}:");
                for (name, gate) in [
                    ("no gate", None),
                    ("gate 8 MiB", Some(ReadGate::new(8 * MIB as usize))),
                ] {
                    let mut pool = connections(WINDOWS, gate, rtt, streams.min(3)).await;
                    let rate = downloads_over(&mut pool, streams, 64 * MIB as usize).await;
                    line += &format!(" {name} {rate:.1}");
                }
                eprintln!("{line} MiB/s");
            }
        }
    })
    .await;
}

/// The windows twelve downloads requested together open with, as the
/// server can fill them before the client reads, smallest first; with an
/// upload open next to them whose response never comes.
async fn twelve_opening_windows(upload_as_download: bool) -> Vec<usize> {
    let gate = ReadGate::new(8 * MIB as usize);
    let mut pool = connections(WINDOWS, Some(gate), Duration::ZERO, 1).await;
    let (client, accepted) = &mut pool[0];
    let post = Request::builder()
        .method(Method::POST)
        .uri("http://example.test/upload")
        .body(())
        .unwrap();
    // Its response is a status only and does not come while the test runs.
    let _upload = if upload_as_download {
        client.start_streaming(post).await.unwrap()
    } else {
        client.start_streaming_upload(post).await.unwrap()
    };
    let _unanswered = accepted.recv().await.unwrap();
    let mut pendings = Vec::new();
    for _ in 0..12 {
        let request = Request::builder()
            .method(Method::GET)
            .uri("http://example.test/window")
            .body(())
            .unwrap();
        pendings.push(client.start_fixed(request, Bytes::new()).await.unwrap());
    }
    let mut sends = Vec::new();
    for _ in 0..12 {
        let mut respond = accepted.recv().await.unwrap();
        sends.push(
            respond
                .send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                )
                .unwrap(),
        );
    }
    let mut bodies = Vec::new();
    for pending in pendings {
        bodies.push(pending.open().await.unwrap());
    }
    let mut windows = Vec::new();
    for mut send in sends {
        windows.push(send_until_blocked(&mut send, Duration::from_millis(200)).await);
    }
    windows.sort_unstable();
    drop(bodies);
    windows
}

/// An upload whose response is a status only, and has not come, does not
/// take a share of the opening budget from downloads requested next to
/// it: twelve of them open as twelve alone do, with a twelfth of the
/// budget each. Counted as a download, it would shrink every share.
#[tokio::test(start_paused = true)]
async fn an_unanswered_upload_leaves_downloads_their_shares() {
    within(async {
        let windows = twelve_opening_windows(false).await;
        eprintln!("next to a status-only upload: {windows:?}");
        assert!(
            windows.iter().all(|w| (349_525..=349_530).contains(w)),
            "{windows:?}"
        );
        let counted = twelve_opening_windows(true).await;
        eprintln!("next to an upload counted as a download: {counted:?}");
        assert!(counted[11] < 349_525, "{counted:?}");
    })
    .await;
}

/// `count` downloads over `conns` connections of a phone's path, each read
/// as fast as it comes. After three seconds `stop` of them stop being read,
/// as videos put on pause, and the others go on. Returns the longest any of
/// the others waited for a byte in the ten seconds after that, the slowest
/// of the small requests made meanwhile, and how many of the stopped ones
/// were cut: could not read on from where they stopped.
async fn pause_some(
    gate: &Arc<ReadGate>,
    conns: usize,
    count: usize,
    stop: usize,
) -> (Duration, Duration, usize) {
    let mut pool = connections(
        WINDOWS,
        Some(Arc::clone(gate)),
        Duration::from_millis(60),
        conns,
    )
    .await;
    let paused = Arc::new(AtomicBool::new(false));
    let resumed = Arc::new(AtomicBool::new(false));
    let (gaps, mut longest) = mpsc::unbounded_channel();
    let mut stopped = Vec::new();
    let mut others = Vec::new();
    for index in 0..count {
        let (client, accepted) = &mut pool[index % conns];
        let (mut body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 1 << 32));
        let paused = Arc::clone(&paused);
        if index < stop {
            let resumed = Arc::clone(&resumed);
            stopped.push(tokio::spawn(async move {
                let mut buffer = vec![0; 64 * 1024];
                while !paused.load(Ordering::SeqCst) {
                    assert!(body.read(&mut buffer).await.unwrap() > 0);
                }
                while !resumed.load(Ordering::SeqCst) {
                    sleep(Duration::from_millis(50)).await;
                }
                // Everything the pause left unread, and more after it.
                let mut left = 16 * MIB as usize;
                while left > 0 {
                    match body.read(&mut buffer).await {
                        Ok(read @ 1..) => left = left.saturating_sub(read),
                        _ => return false,
                    }
                }
                true
            }));
        } else {
            let gaps = gaps.clone();
            others.push(tokio::spawn(async move {
                let mut buffer = vec![0; 64 * 1024];
                loop {
                    let asked = Instant::now();
                    assert!(body.read(&mut buffer).await.unwrap() > 0);
                    if paused.load(Ordering::SeqCst) {
                        let _ = gaps.send(asked.elapsed());
                    }
                }
            }));
        }
    }
    sleep(Duration::from_secs(3)).await;
    paused.store(true, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(10);
    let mut slowest = Duration::ZERO;
    while Instant::now() < until {
        let (client, accepted) = &mut pool[0];
        slowest = slowest.max(probe(client, accepted).await);
        sleep(Duration::from_millis(100)).await;
    }
    let mut gap = Duration::ZERO;
    while let Ok(waited) = longest.try_recv() {
        gap = gap.max(waited);
    }
    for other in &others {
        assert!(!other.is_finished(), "a download that kept reading ended");
        other.abort();
    }
    resumed.store(true, Ordering::SeqCst);
    let mut cut = 0;
    for stopped in stopped {
        cut += usize::from(!stopped.await.unwrap());
    }
    (gap, slowest, cut)
}

/// Fast downloads whose readers stop (videos put on pause) neither freeze
/// the ones that go on, nor a small request, nor are they cut themselves:
/// ten seconds later each reads on where it stopped. Before their windows
/// shared the room under the gate's limit, two of them filled it: every
/// connection stood still until they had stalled for five seconds, and then
/// they were reset.
#[tokio::test(start_paused = true)]
async fn downloads_put_on_pause_neither_freeze_the_others_nor_get_cut() {
    for (conns, count, stop) in [(1, 3, 2), (1, 4, 2), (2, 8, 4), (3, 12, 8), (3, 28, 24)] {
        within(async {
            let gate = ReadGate::new(8 * MIB as usize);
            let watch = watch_held(&gate, 8 * MIB as usize);
            let (gap, slowest, cut) = pause_some(&gate, conns, count, stop).await;
            eprintln!(
                "{stop} of {count} paused: the others waited {gap:?} at most, \
                 a small request took {slowest:?}, {cut} cut, {} closures",
                gate.closures()
            );
            assert!(gap < Duration::from_secs(1), "{gap:?}");
            assert!(slowest < Duration::from_secs(1), "{slowest:?}");
            assert_eq!((cut, gate.resets()), (0, 0));
            watch.abort();
        })
        .await;
    }
}
