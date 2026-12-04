//! Xray-core's WireGuard `reserved` on the wire. A relay stands between the
//! client and each peer, as a WARP server's front would: it records every
//! datagram the client sends, clears bytes 1..3 before the peer reads them
//! (Xray-core's server-side bind does the same), and writes non-zero bytes
//! there on every datagram the peer answers with.
#[path = "multi_peer/raw.rs"]
mod raw;
use raw::{key, reply, RawPeer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle, time::timeout};
use xray_wireguard::{Client, Config};

/// What the relay writes over bytes 1..3 of each datagram the peer sends.
const ECHOED: [u8; 3] = [0x5a, 0xa5, 0x77];

struct Relay {
    addr: SocketAddr,
    sent: mpsc::UnboundedReceiver<Vec<u8>>,
    task: JoinHandle<()>,
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn relay(peer: SocketAddr) -> Relay {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let (record, sent) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut client = None;
        let mut bytes = vec![0; 2048];
        loop {
            let (n, source) = socket.recv_from(&mut bytes).await.unwrap();
            let datagram = &mut bytes[..n];
            if source == peer {
                let Some(client) = client else { continue };
                datagram[1..4].copy_from_slice(&ECHOED);
                socket.send_to(datagram, client).await.unwrap();
            } else {
                client = Some(source);
                let _ = record.send(datagram.to_vec());
                datagram[1..4].fill(0);
                socket.send_to(datagram, peer).await.unwrap();
            }
        }
    });
    Relay { addr, sent, task }
}

/// Runs an exchange through each peer, waits for a persistent keepalive,
/// and returns every datagram the client sent to each relay.
async fn exchange(reserved: Option<[u8; 3]>) -> Vec<Vec<Vec<u8>>> {
    let mut peers = [
        RawPeer::start(0x53, false, &["198.51.100.0/24"]).await,
        RawPeer::start(0x63, false, &["203.0.113.0/24"]).await,
    ];
    let mut relays = Vec::new();
    let mut configs = Vec::new();
    for peer in &peers {
        let relay = relay(peer.config.endpoint).await;
        let mut config = peer.config.clone();
        config.endpoint = relay.addr;
        config.keepalive = 1;
        configs.push(config);
        relays.push(relay);
    }
    let client = Client::start(
        Config {
            secret_key: key(&[0x42; 32]),
            peers: configs,
            addresses: vec!["10.44.0.2".parse().unwrap()],
            mtu: 1420,
            reserved,
        },
        None,
    )
    .await
    .unwrap();
    for (peer, target) in peers
        .iter_mut()
        .zip(["198.51.100.7:443", "203.0.113.7:443"])
    {
        let session = client.open_udp(target.parse().unwrap()).await.unwrap();
        session.send(b"request!").await.unwrap();
        // The handshake response reached the client with non-zero bytes
        // 1..3, where its mac1 is computed over zeros.
        let request = peer.received.recv().await.unwrap().into_bytes();
        peer.inject
            .send(reply(&request, b"answer!!"))
            .await
            .unwrap();
        assert_eq!(&session.recv().await.unwrap()[..], b"answer!!");
    }
    // A persistent keepalive follows a second without anything sent.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    client.shutdown().await;
    for peer in &mut peers {
        peer.shutdown().await;
    }
    relays
        .iter_mut()
        .map(|relay| {
            let mut sent = Vec::new();
            while let Ok(datagram) = relay.sent.try_recv() {
                sent.push(datagram);
            }
            sent
        })
        .collect()
}

/// The WireGuard message kinds among `sent`: handshake initiations, data
/// carrying a packet, and keepalives (data of an empty packet).
fn kinds(sent: &[Vec<u8>]) -> (usize, usize, usize) {
    let initiations = sent.iter().filter(|d| d[0] == 1 && d.len() == 148).count();
    let data = sent.iter().filter(|d| d[0] == 4 && d.len() > 32).count();
    let keepalives = sent.iter().filter(|d| d[0] == 4 && d.len() == 32).count();
    (initiations, data, keepalives)
}

#[tokio::test]
async fn reserved_marks_every_datagram_to_every_peer_and_echoed_bytes_are_cleared() {
    timeout(Duration::from_secs(20), async {
        let reserved = [0x01, 0x80, 0xff];
        for sent in exchange(Some(reserved)).await {
            let (initiations, data, keepalives) = kinds(&sent);
            assert!(initiations >= 1 && data >= 1 && keepalives >= 1, "{sent:?}");
            for datagram in &sent {
                assert_eq!(datagram[1..4], reserved, "{datagram:?}");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn without_reserved_the_client_sends_zeros_and_still_clears_echoed_bytes() {
    timeout(Duration::from_secs(20), async {
        for sent in exchange(None).await {
            let (initiations, data, keepalives) = kinds(&sent);
            assert!(initiations >= 1 && data >= 1 && keepalives >= 1, "{sent:?}");
            for datagram in &sent {
                assert_eq!(datagram[1..4], [0; 3], "{datagram:?}");
            }
        }
    })
    .await
    .unwrap();
}
