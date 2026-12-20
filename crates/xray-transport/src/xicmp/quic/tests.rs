use super::*;
use crate::xicmp::{client::Packet, XicmpConfig};
use std::{future::poll_fn, time::Duration};
use tokio::time::timeout;

fn transmit(peer: SocketAddr, contents: &[u8], segment_size: Option<usize>) -> udp::Transmit<'_> {
    udp::Transmit {
        destination: peer,
        ecn: None,
        contents,
        segment_size,
        src_ip: None,
    }
}

#[tokio::test]
async fn quinn_sees_one_packet_at_a_time_from_its_peer() {
    let config = XicmpConfig {
        dgram: true,
        ips: vec![],
    };
    let Ok(client) = XicmpClient::connect(&config, "127.0.0.1".parse().unwrap(), None).await else {
        return;
    };
    let client = Arc::new(client);
    let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let socket = socket(client.clone(), peer);
    // Path MTU discovery stays off, as quic-go's is on a masked conn.
    assert!(socket.may_fragment());
    assert_eq!(socket.max_transmit_segments(), 1);
    assert_eq!(socket.max_receive_segments(), 1);
    assert_eq!(socket.local_addr().unwrap(), "0.0.0.0:0".parse().unwrap());
    assert!(socket
        .try_send(&transmit(peer, &[1; 2400], Some(1200)))
        .is_err());
    let mut poller = socket.clone().create_io_poller();
    timeout(
        Duration::from_secs(5),
        poll_fn(|cx| poller.as_mut().poll_writable(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    socket.try_send(&transmit(peer, b"initial", None)).unwrap();
    for data in [&b"one"[..], b"two"] {
        client
            .inject
            .send(Packet {
                data: data.to_vec(),
                from: "127.0.0.1:0".parse().unwrap(),
            })
            .await
            .unwrap();
    }
    let mut storage = vec![vec![0u8; 1500]; 4];
    let mut meta = vec![udp::RecvMeta::default(); 4];
    let count = timeout(
        Duration::from_secs(5),
        poll_fn(|cx| {
            let mut bufs: Vec<IoSliceMut<'_>> =
                storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
            socket.poll_recv(cx, &mut bufs, &mut meta)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let got: Vec<&[u8]> = (0..count).map(|i| &storage[i][..meta[i].len]).collect();
    assert_eq!(got, [&b"one"[..], b"two"]);
    // The packets report the carrier's peer, not the replying address.
    assert!(meta[..count].iter().all(|meta| meta.addr == peer));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn xicmp_poller_only_waits_after_its_socket_reports_would_block() {
    timeout(Duration::from_secs(5), async {
        let (client, _peers) = XicmpClient::with_full_test_sockets().await;
        let client = Arc::new(client);
        let peer = "192.0.2.1:443".parse().unwrap();
        let socket = socket(client.clone(), peer);
        let mut poller = socket.clone().create_io_poller();
        let packet = transmit(peer, &[7; 1024], None);

        // Clear Tokio's readiness without going through the QUIC adapter.
        // Until its own send blocks, the adapter must bypass readiness.
        assert_eq!(
            client.try_send(packet.contents).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for _ in 0..2 {
            assert!(matches!(
                poller.as_mut().poll_writable(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn xicmp_would_block_then_wakes_both_pollers_when_one_socket_can_send() {
    timeout(Duration::from_secs(5), async {
        let (client, peers) = XicmpClient::with_full_test_sockets().await;
        let client = Arc::new(client);
        let peer = "192.0.2.1:443".parse().unwrap();
        let socket = socket(client.clone(), peer);
        let packet = transmit(peer, &[7; 1024], None);

        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            client.send(packet.contents).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut waiters = Vec::new();
        for _ in 0..2 {
            let mut poller = socket.clone().create_io_poller();
            let (registered, waiting) = tokio::sync::oneshot::channel();
            waiters.push(tokio::spawn(async move {
                let mut registered = Some(registered);
                poll_fn(|cx| {
                    let ready = poller.as_mut().poll_writable(cx);
                    if let Some(registered) = registered.take() {
                        assert!(ready.is_pending());
                        registered.send(()).unwrap();
                    }
                    ready
                })
                .await
                .unwrap();
            }));
            waiting.await.unwrap();
        }

        // The first address stays full, so a send must use the second.
        let mut buffer = [0; 2048];
        loop {
            match peers[1].recv(&mut buffer) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("draining test socket failed: {error}"),
            }
        }
        for waiter in waiters {
            waiter.await.unwrap();
        }

        socket.try_send(&packet).unwrap();
        let len = peers[1].recv(&mut buffer).unwrap();
        let echo = crate::xicmp::message::parse_echo(&buffer[..len], false).unwrap();
        assert_eq!(&echo.data[..8], b"clientid");
        assert_eq!(&echo.data[8..], packet.contents);
    })
    .await
    .unwrap();
}
