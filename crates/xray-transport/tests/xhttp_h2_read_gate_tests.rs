//! The read gate of a constrained host's XHTTP HTTP/2 connections: they
//! pause their socket reads while the response DATA they hold unread
//! reaches the gate's limit, on the windows a standard host opens with.
//! Every test makes its own gate. Long paths are modelled on tokio's paused
//! clock.
use std::future::poll_fn;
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

/// A constrained host's windows with the gate: a standard host's, 1 MiB
/// growing to 4 MiB on 16 MiB per connection.
const WINDOWS: H2ReceiveWindow = H2ReceiveWindow::Adaptive {
    initial: MIB,
    max: 4 * MIB,
    connection: 16 * MIB,
};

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

/// Watches the gate every 10 ms: the most it ever held.
fn watch_held(gate: &Arc<ReadGate>) -> tokio::task::JoinHandle<()> {
    let gate = Arc::clone(gate);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(10)).await;
            let held = gate.held();
            assert!(held <= gate_limit(&gate) + SLACK, "held {held}");
        }
    })
}

fn gate_limit(gate: &ReadGate) -> usize {
    // The tests' gates.
    let _ = gate;
    8 * MIB as usize
}

/// Two downloads that grew their windows to 4 MiB and then stopped reading
/// fill an 8 MiB gate. Nothing drains, so after the stall time both are
/// reset, their readers see an error, and a third download completes. The
/// gate never holds more than its limit.
#[tokio::test(start_paused = true)]
async fn stalled_downloads_that_freeze_the_gate_are_reset() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let watch = watch_held(&gate);
        let mut pool = connections(
            WINDOWS,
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
            // Long enough at 50 ms for the window to grow to 4 MiB.
            stalled.push(read_then_stop(body, 64 * MIB as usize).await);
        }
        sleep(Duration::from_secs(1)).await;
        assert!(gate.is_closed(), "the stalled downloads fill the gate");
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
/// its limit.
#[tokio::test(start_paused = true)]
async fn the_hold_policy_keeps_stalled_downloads_and_the_bound() {
    within(async {
        let gate = ReadGate::holding_stalled_streams(8 * MIB as usize);
        let watch = watch_held(&gate);
        let mut pool = connections(
            WINDOWS,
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

/// A hundred downloads hold 80 KiB each that their readers never take,
/// with 1 MiB of credit apiece. An active download then fills the gate:
/// the first check resets all hundred at once, and it completes.
#[tokio::test(start_paused = true)]
async fn many_small_stalled_downloads_are_cleared_at_once() {
    within(async {
        let gate = ReadGate::new(8 * MIB as usize);
        let watch = watch_held(&gate);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), Duration::ZERO, 3).await;
        let mut stalled = Vec::new();
        for index in 0..100 {
            let (client, accepted) = &mut pool[index % 3];
            let (body, mut send) = timeout(Duration::from_secs(10), open(client, accepted))
                .await
                .unwrap();
            send.reserve_capacity(80 * 1024);
            let granted = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
            assert!(granted >= 80 * 1024);
            send.send_data(Bytes::from(vec![3; 80 * 1024]), false)
                .unwrap();
            stalled.push((body, send));
        }
        sleep(Duration::from_secs(1)).await;
        assert!(!gate.is_closed());
        assert_eq!(gate.unread(), 100 * 80 * 1024);
        // Stalled from here on.
        sleep(Duration::from_secs(6)).await;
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
        eprintln!(
            "reset {} stalled downloads; the active one took {:?}",
            gate.resets(),
            started.elapsed()
        );
        assert_eq!(gate.resets(), 100);
        assert!(started.elapsed() < CHECK_TIME, "one check cleared them");
        watch.abort();
    })
    .await;
}

/// Within this, a check made on a closure has run: the active download in
/// `many_small_stalled_downloads_are_cleared_at_once` waits for one check.
const CHECK_TIME: Duration = Duration::from_secs(2);

/// Six downloads on one connection grow their windows to 4 MiB, stall and
/// are reset, their bodies kept (a stalled reader does not poll). Each
/// reset gives the connection back the credit of what it dropped: a
/// download on the same connection afterwards is as fast as on a fresh one.
#[tokio::test(start_paused = true)]
async fn resets_give_the_connection_its_credit_back() {
    within(async {
        let rtt = Duration::from_millis(50);
        let gate = ReadGate::new(4 * MIB as usize);
        let mut pool = connections(WINDOWS, Some(Arc::clone(&gate)), rtt, 1).await;
        let (client, accepted) = &mut pool[0];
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
            // The stalled download fills the gate; it is reset once the gate
            // has stayed closed for the stall time.
            sleep(Duration::from_secs(12)).await;
            assert_eq!(gate.resets(), round + 1);
            kept.push(body);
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
