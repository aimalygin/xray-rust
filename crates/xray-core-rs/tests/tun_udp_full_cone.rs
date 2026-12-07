//! Full-cone UDP through the TUN: the destinations one app port sends to
//! through one outbound share one leg, so they see one peer, and a reply
//! from an address the port never sent to reaches the app from that address.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Duration, Instant};
use xray_config::parse_xray_json;
use xray_core_rs::Core;
use xray_tun::TunEndpoint;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);

/// An echo server on loopback that records every peer it hears from.
struct Echo {
    addr: SocketAddrV4,
    peers: Arc<Mutex<HashSet<SocketAddr>>>,
    task: JoinHandle<()>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn echo() -> Echo {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let SocketAddr::V4(addr) = socket.local_addr().unwrap() else {
        unreachable!()
    };
    let peers = Arc::new(Mutex::new(HashSet::new()));
    let recorded = Arc::clone(&peers);
    let task = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((read, peer)) = socket.recv_from(&mut buffer).await {
            recorded.lock().unwrap().insert(peer);
            let _ = socket.send_to(&buffer[..read], peer).await;
        }
    });
    Echo { addr, peers, task }
}

/// An IPv4 UDP datagram from the app's port `source_port` to `target`.
pub fn udp_packet(source_port: u16, target: SocketAddrV4, payload: &[u8]) -> Bytes {
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: source_port,
        dst_port: target.port(),
    };
    let ip = Ipv4Repr {
        src_addr: CLIENT,
        dst_addr: *target.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
    ip.emit(&mut packet, &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &checksums,
    );
    Bytes::from(buffer)
}

/// A UDP datagram the TUN sent the app: its source, its port at the app,
/// and its payload.
pub fn parse_reply(packet: &[u8]) -> Option<(SocketAddrV4, u16, Vec<u8>)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp || ip.dst_addr() != CLIENT {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    Some((
        SocketAddrV4::new(ip.src_addr(), udp.src_port()),
        udp.dst_port(),
        udp.payload().to_vec(),
    ))
}

/// Waits for the next UDP datagram to the app for which `wanted` holds.
pub async fn next_reply(
    tun: &TunEndpoint,
    mut wanted: impl FnMut(&(SocketAddrV4, u16, Vec<u8>)) -> bool,
) -> (SocketAddrV4, u16, Vec<u8>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        while let Some(packet) = tun.try_poll_outbound().await.unwrap() {
            if let Some(reply) = parse_reply(&packet) {
                if wanted(&reply) {
                    return reply;
                }
            }
        }
        assert!(Instant::now() < deadline, "no wanted reply reached the app");
        sleep(Duration::from_millis(1)).await;
    }
}

async fn start(config: &str) -> Core {
    let config = parse_xray_json(config).unwrap();
    let mut core = Core::new(config.config).unwrap();
    core.start().await.unwrap();
    core
}

async fn exchange(tun: &TunEndpoint, port: u16, target: SocketAddrV4, payload: &[u8]) {
    tun.push_inbound(udp_packet(port, target, payload))
        .await
        .unwrap();
    let reply = next_reply(tun, |(_, to, data)| *to == port && data == payload).await;
    assert_eq!(
        reply.0, target,
        "a reply names the destination it came from"
    );
}

#[tokio::test]
async fn one_port_shares_one_freedom_socket_and_hears_a_third_address() {
    timeout(Duration::from_secs(20), async {
        let first = echo().await;
        let second = echo().await;
        let core =
            start(r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#)
                .await;
        let tun = core.tun();

        exchange(tun, 40001, first.addr, b"one").await;
        exchange(tun, 40001, second.addr, b"two").await;
        exchange(tun, 40001, first.addr, b"three").await;
        let peers = first.peers.lock().unwrap().clone();
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert_eq!(peers, *second.peers.lock().unwrap(), "one socket for both");
        // Another port gets a socket of its own.
        exchange(tun, 40002, first.addr, b"four").await;
        assert_eq!(first.peers.lock().unwrap().len(), 2);

        // A third address the port never sent to reaches it as itself.
        let peer = *peers.iter().next().unwrap();
        let third = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(third_addr) = third.local_addr().unwrap() else {
            unreachable!()
        };
        third.send_to(b"unsolicited", peer).await.unwrap();
        let reply = next_reply(tun, |(_, to, data)| *to == 40001 && data == b"unsolicited").await;
        assert_eq!(reply.0, third_addr);
        // Two legs, one per port: a joined destination runs no task.
        let stats = tun.stats().await;
        assert_eq!(stats.active_udp_flows, 2, "{stats:?}");
        assert_eq!(stats.udp_remote_open_events, 2, "{stats:?}");
        drop(core);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_destination_routed_elsewhere_keeps_its_own_route() {
    timeout(Duration::from_secs(20), async {
        let direct = echo().await;
        let blocked = echo().await;
        let config = format!(
            r#"{{"inbounds":[{{"protocol":"tun"}}],
            "outbounds":[{{"protocol":"freedom","tag":"direct"}},{{"protocol":"blackhole","tag":"block"}}],
            "routing":{{"rules":[{{"port":"{}","network":"udp","outboundTag":"block"}}]}}}}"#,
            blocked.addr.port()
        );
        let core = start(&config).await;
        let tun = core.tun();
        exchange(tun, 40003, direct.addr, b"direct").await;
        tun.push_inbound(udp_packet(40003, blocked.addr, b"blocked"))
            .await
            .unwrap();
        exchange(tun, 40003, direct.addr, b"still direct").await;
        sleep(Duration::from_millis(50)).await;
        assert!(blocked.peers.lock().unwrap().is_empty(), "the route holds");
        drop(core);
    })
    .await
    .unwrap();
}

/// A QUIC ClientHello for `blocked.example` in one Initial, from the
/// sniffing fixtures.
fn quic_initial() -> Vec<u8> {
    let line = include_str!("../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex")
        .lines()
        .next()
        .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn quic_blocked_by_routing_stays_blocked_beside_a_full_cone_leg() {
    timeout(Duration::from_secs(20), async {
        let direct = echo().await;
        let quic = echo().await;
        let core = start(
            r#"{"inbounds":[{"protocol":"tun","sniffing":{"enabled":true,"destOverride":["quic"],"routeOnly":true}}],
            "outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}],
            "routing":{"rules":[{"protocol":["quic"],"outboundTag":"block"}]}}"#,
        )
        .await;
        let tun = core.tun();
        exchange(tun, 40004, direct.addr, b"plain").await;
        let [first, second] = {
            let mut lines = include_str!(
                "../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex"
            )
            .lines()
            .map(|line| {
                (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect::<Vec<u8>>()
            });
            [lines.next().unwrap(), lines.next().unwrap()]
        };
        assert_eq!(first, quic_initial());
        tun.push_inbound(udp_packet(40004, quic.addr, &first)).await.unwrap();
        tun.push_inbound(udp_packet(40004, quic.addr, &second)).await.unwrap();
        exchange(tun, 40004, direct.addr, b"plain again").await;
        sleep(Duration::from_millis(300)).await;
        assert!(quic.peers.lock().unwrap().is_empty(), "QUIC was let through");
        drop(core);
    })
    .await
    .unwrap();
}

/// One port sends a QUIC Initial to an address that sniffing replaces with
/// the name it names, which freedom resolves to an echo server, and plain
/// datagrams to that echo server directly. Both are dialed at one address;
/// the sniffed one is a flow of its own, so each reply names the address the
/// app sent to.
#[tokio::test]
async fn two_destinations_dialed_at_one_address_keep_their_own_replies() {
    timeout(Duration::from_secs(20), async {
        let server = echo().await;
        let core = start(
            r#"{"dns":{"hosts":{"chrome-parrot.example":"127.0.0.1"}},
            "inbounds":[{"protocol":"tun","sniffing":{"enabled":true,"destOverride":["quic"],"routeOnly":false}}],
            "outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}]}"#,
        )
        .await;
        let tun = core.tun();
        let sniffed = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), server.addr.port());
        let mut initials =
            include_str!("../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex")
                .lines()
                .map(|line| {
                    (0..line.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                        .collect::<Vec<u8>>()
                });
        let (first, second) = (initials.next().unwrap(), initials.next().unwrap());
        exchange(tun, 40005, server.addr, b"direct").await;
        tun.push_inbound(udp_packet(40005, sniffed, &first))
            .await
            .unwrap();
        tun.push_inbound(udp_packet(40005, sniffed, &second))
            .await
            .unwrap();
        let reply = next_reply(tun, |(_, to, data)| *to == 40005 && *data == first).await;
        assert_eq!(reply.0, sniffed, "the sniffed destination's reply");
        exchange(tun, 40005, server.addr, b"direct again").await;
        assert_eq!(server.peers.lock().unwrap().len(), 2, "two sockets");
        drop(core);
    })
    .await
    .unwrap();
}

/// A send that fails for one destination of a leg with several, here to
/// port 0, which no socket sends to, drops that datagram: the leg, its
/// socket and its other destinations go on. A flow with one destination
/// ends on it, as before.
#[tokio::test]
async fn one_destinations_send_error_leaves_the_others_of_its_port() {
    timeout(Duration::from_secs(20), async {
        let first = echo().await;
        let second = echo().await;
        let core =
            start(r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#)
                .await;
        let tun = core.tun();
        let nowhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        exchange(tun, 40006, first.addr, b"one").await;
        exchange(tun, 40006, second.addr, b"two").await;
        for _ in 0..3 {
            tun.push_inbound(udp_packet(40006, nowhere, b"lost"))
                .await
                .unwrap();
        }
        exchange(tun, 40006, first.addr, b"three").await;
        exchange(tun, 40006, second.addr, b"four").await;
        let peers = first.peers.lock().unwrap().clone();
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert_eq!(peers, *second.peers.lock().unwrap());
        let stats = tun.stats().await;
        assert!(stats.udp_remote_write_errors >= 1, "{stats:?}");
        assert_eq!(stats.active_udp_flows, 1, "{stats:?}");

        // Eight failures in a row, with nothing sent or received in between,
        // end the leg: the path under its socket is gone.
        for _ in 0..8 {
            tun.push_inbound(udp_packet(40006, nowhere, b"lost"))
                .await
                .unwrap();
            sleep(Duration::from_millis(5)).await;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while tun.stats().await.active_udp_flows != 0 {
            assert!(Instant::now() < deadline, "{:?}", tun.stats().await);
            sleep(Duration::from_millis(5)).await;
        }

        // A port whose only destination fails ends its flow.
        let errors = tun.stats().await.udp_remote_write_errors;
        tun.push_inbound(udp_packet(40007, nowhere, b"lost"))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while tun.stats().await.udp_remote_write_errors == errors
            || tun.stats().await.active_udp_flows != 0
        {
            assert!(Instant::now() < deadline, "{:?}", tun.stats().await);
            sleep(Duration::from_millis(5)).await;
        }
        drop(core);
    })
    .await
    .unwrap();
}

/// A joined destination keeps its own connection: the host lists it, and
/// closing it forgets that destination alone, which its next datagram joins
/// again.
#[tokio::test]
async fn a_joined_destination_is_listed_and_closed_on_its_own() {
    timeout(Duration::from_secs(20), async {
        let first = echo().await;
        let second = echo().await;
        let core =
            start(r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#)
                .await;
        let tun = core.tun();
        exchange(tun, 40008, first.addr, b"one").await;
        exchange(tun, 40008, second.addr, b"two").await;
        let listed = |port: u16| {
            core.connection_snapshot()
                .connections
                .into_iter()
                .find(|connection| connection.target.port == port)
        };
        let joined = listed(second.addr.port()).expect("the joined destination is listed");
        assert!(listed(first.addr.port()).is_some());
        core.close_connection(joined.id).unwrap();
        // The next housekeeping turn, at most a second on, forgets it.
        let deadline = Instant::now() + Duration::from_secs(5);
        while listed(second.addr.port()).is_some_and(|connection| connection.id == joined.id) {
            exchange(tun, 40008, first.addr, b"keep").await;
            assert!(Instant::now() < deadline, "the closed destination stays");
            sleep(Duration::from_millis(100)).await;
        }
        // The leg and its socket go on; the destination joins again.
        exchange(tun, 40008, second.addr, b"again").await;
        assert!(listed(second.addr.port()).is_some_and(|connection| connection.id != joined.id));
        assert_eq!(*first.peers.lock().unwrap(), *second.peers.lock().unwrap());
        assert_eq!(first.peers.lock().unwrap().len(), 1);
        drop(core);
    })
    .await
    .unwrap();
}

/// A burst to a second destination of a port, sent before the flow it opens
/// has joined the port's leg, reaches that destination in the order the app
/// sent it.
#[tokio::test]
async fn a_burst_to_a_joining_destination_arrives_in_order() {
    timeout(Duration::from_secs(20), async {
        let first = echo().await;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(second) = socket.local_addr().unwrap() else {
            unreachable!()
        };
        let core =
            start(r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#)
                .await;
        let tun = core.tun();
        exchange(tun, 40009, first.addr, b"leg").await;
        for n in 1..=5u8 {
            tun.push_inbound(udp_packet(40009, second, &[n; 8]))
                .await
                .unwrap();
        }
        let mut order = Vec::new();
        let mut buffer = [0; 64];
        for _ in 0..5 {
            let (read, _) = socket.recv_from(&mut buffer).await.unwrap();
            order.push(buffer[..read][0]);
        }
        assert_eq!(order, [1, 2, 3, 4, 5]);
        drop(core);
    })
    .await
    .unwrap();
}
