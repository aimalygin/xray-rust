//! The windows of XHTTP HTTP/2 connections on a constrained host: a fixed
//! connection window (8 MiB over xmux's three connections) and stream
//! windows that grow to 2 MiB. Every connection's windows are its own, so
//! idle streams and other connections change nothing for a download. Long
//! paths are modelled on tokio's paused clock.
use std::future::poll_fn;

use bytes::Bytes;
use h2::{server, SendStream};
use http::{Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::{sleep_until, timeout, Duration, Instant};

use xray_transport::stream::xhttp_h2_test_only::{
    connect_h2_with_window, H2Client, H2ReceiveWindow,
};

const MIB: u32 = 1024 * 1024;
/// 8 MiB over three connections, as on a constrained host with default xmux.
const CONNECTION: u32 = 8 * MIB / 3;
const CHUNK: usize = 16 * 1024;

fn constrained(max: u32) -> H2ReceiveWindow {
    H2ReceiveWindow::Adaptive {
        initial: MIB.min(max),
        max,
        connection: CONNECTION,
    }
}

/// What main opens on a constrained host: 1 MiB growing to 4 MiB on a
/// 16 MiB connection window.
const BEFORE: H2ReceiveWindow = H2ReceiveWindow::Adaptive {
    initial: MIB,
    max: 4 * MIB,
    connection: 16 * MIB,
};

type Respond = h2::server::SendResponse<Bytes>;

async fn pair(
    client_io: DuplexStream,
    server_io: DuplexStream,
    window: H2ReceiveWindow,
) -> (H2Client, mpsc::UnboundedReceiver<Respond>) {
    let client = connect_h2_with_window(Box::new(client_io), None, window);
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
    rtt: Duration,
    count: usize,
) -> Vec<(H2Client, mpsc::UnboundedReceiver<Respond>)> {
    let mut connections = Vec::new();
    for _ in 0..count {
        let (client_io, server_io) = delayed_link(rtt / 2);
        connections.push(pair(client_io, server_io, window).await);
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

async fn solo(window: H2ReceiveWindow, rtt: Duration) -> f64 {
    let mut fresh = connections(window, rtt, 1).await;
    downloads_over(&mut fresh, 1, 64 * MIB as usize).await
}

/// (a) and (c): a download beside 60 idle open responses on older
/// connections, and on a connection opened after them, keeps its speed.
#[tokio::test(start_paused = true)]
async fn idle_responses_and_older_connections_leave_a_download_its_speed() {
    let window = constrained(2 * MIB);
    for rtt in [50, 200] {
        let rtt = Duration::from_millis(rtt);
        let alone = solo(window, rtt).await;
        let mut older = connections(window, rtt, 3).await;
        let mut idle = Vec::new();
        for index in 0..60 {
            let (client, accepted) = &mut older[index % 3];
            idle.push(open(client, accepted).await);
        }
        // On a connection that carries 20 idle responses.
        let beside = downloads_over(&mut older[..1], 1, 64 * MIB as usize).await;
        // On a connection opened after the three.
        let newer = solo(window, rtt).await;
        assert!(
            beside >= alone * 0.95,
            "rtt {rtt:?}: {beside} against {alone}"
        );
        assert!(
            newer >= alone * 0.95,
            "rtt {rtt:?}: {newer} against {alone}"
        );
        drop(idle);
    }
}

/// (b): after one connection's download ends, a download on another gets
/// its whole window at once.
#[tokio::test(start_paused = true)]
async fn a_download_after_another_connections_gets_its_whole_window() {
    let window = constrained(2 * MIB);
    let rtt = Duration::from_millis(50);
    let mut pool = connections(window, rtt, 2).await;
    let first = downloads_over(&mut pool[..1], 1, 64 * MIB as usize).await;
    let second = downloads_over(&mut pool[1..], 1, 64 * MIB as usize).await;
    assert!(second >= first * 0.95, "{second} against {first}");
}

/// (d): streams that flood three connections while their reader has
/// stopped hold at most the three connection windows.
#[tokio::test(start_paused = true)]
async fn stalled_streams_hold_at_most_the_connection_windows() {
    let window = constrained(2 * MIB);
    let mut pool = connections(window, Duration::ZERO, 3).await;
    let mut held = Vec::new();
    let mut sent = 0;
    for index in 0..48 {
        let (client, accepted) = &mut pool[index % 3];
        let (body, mut send) = open(client, accepted).await;
        sent += send_until_blocked(&mut send, Duration::from_millis(20)).await;
        held.push((body, send));
    }
    for (_, send) in &mut held {
        sent += send_until_blocked(send, Duration::from_millis(20)).await;
    }
    assert!(sent <= 3 * CONNECTION as usize, "{sent}");
    assert!(sent >= 3 * CONNECTION as usize - 3 * CHUNK, "{sent}");
}

/// (e): one stream stops at its full window; the next on the same
/// connection gets the rest of the connection window. Bytes it moves in two
/// seconds at 50 ms, for each largest stream window.
#[tokio::test(start_paused = true)]
async fn a_stopped_stream_leaves_the_rest_of_its_connection() {
    for max in [CONNECTION, 2 * MIB, CONNECTION / 2] {
        let window = constrained(max);
        let mut pool = connections(window, Duration::from_millis(50), 1).await;
        let (client, accepted) = &mut pool[0];
        // The first stream reads long enough for its window to grow, then
        // stops while its sender keeps going.
        let (mut stopped, stopped_send) = open(client, accepted).await;
        tokio::spawn(send_all(stopped_send, 1 << 30));
        let mut buffer = vec![0; 64 * 1024];
        let mut taken = 0;
        while taken < 48 * MIB as usize {
            taken += stopped.read(&mut buffer).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (body, send) = open(client, accepted).await;
        tokio::spawn(send_all(send, 64 * MIB as usize));
        let moved = tokio::spawn(async move {
            let mut body = body;
            let mut buffer = vec![0; 64 * 1024];
            let mut got = 0;
            let deadline = Instant::now() + Duration::from_secs(2);
            while let Ok(Ok(read @ 1..)) =
                tokio::time::timeout_at(deadline, body.read(&mut buffer)).await
            {
                got += read;
            }
            got
        })
        .await
        .unwrap();
        eprintln!(
            "largest stream window {} KiB: the second stream moved {:.1} MiB/s",
            max / 1024,
            moved as f64 / f64::from(MIB) / 2.0
        );
        if max < CONNECTION {
            assert!(moved > 0);
        }
        drop(stopped);
    }
}

/// Cost against main: aggregate MiB/s of 1, 2, 8 and 32 downloads of 64 MiB
/// together over three connections, at 50 and 200 ms. Slow: run with
/// `--ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "a cost table, about a minute"]
async fn long_path_cost_table() {
    for rtt in [50u64, 200] {
        let rtt = Duration::from_millis(rtt);
        for streams in [1usize, 2, 8, 32] {
            let mut line = format!("rtt {rtt:?} streams {streams}:");
            for (name, window) in [
                ("main", BEFORE),
                ("max=C", constrained(CONNECTION)),
                ("max=2MiB", constrained(2 * MIB)),
                ("max=C/2", constrained(CONNECTION / 2)),
            ] {
                let mut pool = connections(window, rtt, streams.min(3)).await;
                let rate = downloads_over(&mut pool, streams, 64 * MIB as usize).await;
                line += &format!(" {name} {rate:.1}");
            }
            eprintln!("{line} MiB/s");
        }
    }
}
