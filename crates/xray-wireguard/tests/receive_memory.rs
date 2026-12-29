//! What downloads that run one after another leave charged to the process
//! while their connections stay open.
//!
//! The flows of a stack share 1 MiB of receive credit, which bounds what they
//! hold at one moment. A flow that is the only busy one may fill its whole
//! receive ring when its application stops reading for a moment, and then the
//! next flow may do the same. While a ring kept its pages until its flow
//! closed, each of them left up to 1 MiB behind. The test downloads through
//! [`FLOWS`] flows in turn, each with such a pause, keeps them all open and
//! waits for the process to hold no more than [`MAY_STAY`] beyond what it
//! held before.
//!
//! The figure is the one `flow_memory` measures. The far end's send buffers
//! are written to before the first measurement. The test is alone in its
//! binary and runs on one thread; `--nocapture` prints the figure.

#[path = "support/footprint.rs"]
mod footprint;

use footprint::{charged_memory, Wire};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{io::AsyncReadExt, time::sleep};
use xray_wireguard::{FlowLimits, Netstack, NetstackPackets};

/// Downloads, one after another.
const FLOWS: usize = 16;
/// What each carries: more than a receive ring.
const BYTES: usize = 1536 * 1024;
/// What the application reads before it pauses: enough for the flow to be
/// given the stack's whole credit.
const BEFORE_PAUSE: usize = 256 * 1024;
const PAUSE: Duration = Duration::from_millis(400);
/// What the process may hold once the flows are quiet beyond what it held
/// before them: what the allocator keeps of the packets that crossed.
const MAY_STAY: u64 = 3 * 1024 * 1024;
/// How long the memory has to go. It goes within ten seconds.
const WAIT_FOR_RETURN: Duration = Duration::from_secs(25);
const STEP: Duration = Duration::from_secs(60);

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(REMOTE_IP), 80);
const MTU: u16 = 1280;

/// The byte at `at` of every download.
fn byte(at: usize) -> u8 {
    (at % 251) as u8
}

/// The far end of the stack's packets: it sends [`BYTES`] to each flow that
/// reaches it, and leaves the flow open.
fn far_end(packets: NetstackPackets) -> tokio::task::JoinHandle<()> {
    let NetstackPackets {
        mut outgoing,
        incoming,
    } = packets;
    let mut wire = Wire::new(MTU);
    let mut interface = Interface::new(Config::new(HardwareAddress::Ip), &mut wire, Instant::ZERO);
    interface.update_ip_addrs(|ips| ips.push(IpCidr::new(REMOTE_IP.into(), 32)).unwrap());
    interface
        .routes_mut()
        .add_default_ipv4_route(REMOTE_IP)
        .unwrap();
    let mut sockets = SocketSet::new(vec![]);
    // Written to already: what a transfer puts there is not new to the
    // process.
    let mut flows: Vec<_> = (0..FLOWS)
        .map(|_| {
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0xff; 4 * 1024]),
                tcp::SocketBuffer::new(vec![0xff; 1024 * 1024]),
            );
            socket.listen(REMOTE.port()).unwrap();
            (sockets.add(socket), 0)
        })
        .collect();
    let start = std::time::Instant::now();
    tokio::spawn(async move {
        loop {
            let now = Instant::from_millis(start.elapsed().as_millis() as i64);
            interface.poll(now, &mut wire, &mut sockets);
            for (handle, sent) in &mut flows {
                let socket = sockets.get_mut::<tcp::Socket>(*handle);
                while *sent < BYTES && socket.can_send() {
                    *sent += socket
                        .send(|room| {
                            let count = room.len().min(BYTES - *sent);
                            for (index, slot) in room[..count].iter_mut().enumerate() {
                                *slot = byte(*sent + index);
                            }
                            (count, count)
                        })
                        .unwrap();
                }
            }
            interface.poll(now, &mut wire, &mut sockets);
            let delay = interface
                .poll_delay(now, &sockets)
                .map_or(Duration::from_millis(20), |delay| {
                    Duration::from_millis(delay.total_millis())
                })
                .min(Duration::from_millis(20));
            tokio::select! {
                packet = outgoing.recv() => match packet {
                    Some(packet) => wire.rx.push_back(packet),
                    None => return,
                },
                // Answers wait here rather than in a send: the stack reads
                // none while its own queue is full.
                permit = incoming.reserve(), if !wire.tx.is_empty() => match permit {
                    Ok(permit) => permit.send(wire.tx.pop_front().unwrap()),
                    Err(_) => return,
                },
                () = sleep(delay) => {}
            }
            while let Ok(packet) = outgoing.try_recv() {
                wire.rx.push_back(packet);
            }
            while !wire.tx.is_empty() {
                let Ok(permit) = incoming.try_reserve() else {
                    break;
                };
                permit.send(wire.tx.pop_front().unwrap());
            }
        }
    })
}

#[tokio::test]
async fn downloads_in_turn_do_not_stay_in_the_footprint() {
    let Some(_) = charged_memory() else {
        eprintln!("this target has no figure to measure");
        return;
    };
    let (stack, packets) =
        Netstack::start_with_limits(vec![IpAddr::V4(LOCAL)], MTU, FlowLimits::MOBILE).unwrap();
    let far_end = far_end(packets);
    let mut data = vec![0xff; BYTES];
    sleep(Duration::from_millis(200)).await;
    let before = charged_memory().expect("measured above");

    let mut flows = Vec::new();
    let mut most = 0;
    for _ in 0..FLOWS {
        let mut flow = stack.connect(REMOTE).await.expect("a flow");
        tokio::time::timeout(STEP, async {
            flow.read_exact(&mut data[..BEFORE_PAUSE]).await?;
            sleep(PAUSE).await;
            most = most.max(charged_memory().unwrap().saturating_sub(before));
            flow.read_exact(&mut data[BEFORE_PAUSE..]).await
        })
        .await
        .expect("a download in time")
        .expect("a download");
        assert!(data.iter().enumerate().all(|(at, got)| *got == byte(at)));
        flows.push(flow);
    }

    // The flows stay open and say nothing.
    let deadline = tokio::time::Instant::now() + WAIT_FOR_RETURN;
    let stays = loop {
        let stays = charged_memory().unwrap().saturating_sub(before);
        if stays <= MAY_STAY || tokio::time::Instant::now() >= deadline {
            break stays;
        }
        sleep(Duration::from_secs(1)).await;
    };
    eprintln!(
        "receive_memory before_kib={} most_kib={} open_kib={}",
        before / 1024,
        most / 1024,
        stays / 1024,
    );
    assert_eq!(
        stack.available_tcp_slots(),
        FlowLimits::MOBILE.tcp() - FLOWS
    );
    drop(flows);
    stack.shutdown().await;
    far_end.abort();
    assert!(
        most > 2 * MAY_STAY,
        "the downloads took {} KiB at most, which is not a few full receive rings",
        most / 1024,
    );
    assert!(
        stays <= MAY_STAY,
        "{} KiB of the downloads is still charged to the process {} s after they ended, \
         with their flows open; it may leave {} KiB",
        stays / 1024,
        WAIT_FOR_RETURN.as_secs(),
        MAY_STAY / 1024,
    );
}
