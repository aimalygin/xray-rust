//! Bridge test packets to an unchanged official wireguard-go device.
#[path = "../support/mod.rs"]
mod reference;

use super::{key, observe, RawPeer, Tap};
use bytes::BytesMut;
use gotatun::packet::{Ip, Packet};
use tokio::{
    net::UnixDatagram,
    sync::{mpsc, oneshot},
};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_wireguard::PeerConfig;

pub(super) async fn start(seed: u8, ipv6: bool, prefixes: &[&str]) -> RawPeer {
    let secret = StaticSecret::from([seed; 32]);
    let psk = [seed + 1; 32];
    let reference = reference::Reference::start_raw(
        &secret,
        &PublicKey::from(&StaticSecret::from([0x42; 32])),
        &psk,
        if ipv6 { "::1" } else { "127.0.0.1" }.parse().unwrap(),
    )
    .await;
    let config = PeerConfig {
        public_key: key(PublicKey::from(&secret).as_bytes()),
        preshared_key: Some(key(&psk)),
        endpoint: reference.address,
        allowed_ips: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
        keepalive: 0,
    };
    let socket = UnixDatagram::bind(reference.directory.join("client.sock")).unwrap();
    socket
        .connect(reference.directory.join("server.sock"))
        .unwrap();
    // Room for a burst from the official peer: macOS keeps 4 KiB by default
    // and fails the peer's write, which then drops the packet, when it is full.
    socket2::SockRef::from(&socket)
        .set_recv_buffer_size(1 << 20)
        .unwrap();
    let (tx, received) = mpsc::channel(8);
    let (inject, mut rx) = mpsc::channel::<Packet<Ip>>(8);
    let tap = Tap::default();
    let seen = tap.clone();
    let (stop, mut stopped) = oneshot::channel();
    let done = tokio::spawn(async move {
        // The process guard outlives the packet loop, including cancellation.
        let _reference = reference;
        let mut bytes = [0; 1421];
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                packet = rx.recv() => {
                    let Some(packet) = packet else { break };
                    let packet = packet.into_bytes();
                    tokio::select! {
                        _ = &mut stopped => break,
                        () = send(&socket, &packet) => {}
                    }
                },
                count = socket.recv(&mut bytes) => {
                    let count = count.unwrap();
                    assert!(count <= 1420);
                    let packet = Packet::from_bytes(BytesMut::from(&bytes[..count]))
                        .try_into_ip().expect("official peer delivered a valid IP packet");
                    observe(&seen, &bytes[..count]);
                    // Match the bounded/lossy IP boundary of the in-process peer.
                    let _ = tx.try_send(packet);
                }
            }
        }
    });
    RawPeer {
        config,
        received,
        inject,
        tap,
        stop: Some(stop),
        done: Some(done),
    }
}

/// Hands one packet to the official peer. Linux waits for room in the peer's
/// queue; macOS reports a full one, and the packet is offered again.
async fn send(socket: &UnixDatagram, packet: &[u8]) {
    loop {
        match socket.send(packet).await {
            Ok(sent) => return assert_eq!(sent, packet.len()),
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            Err(error) => panic!("packet bridge: {error}"),
        }
    }
}
