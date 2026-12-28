//! A burst of lookups through the TUN: a page load, or the apps of a phone
//! whose tunnel has just started.

use super::*;
use std::collections::HashMap;

/// Sixty names at once, each for A and AAAA, against an upstream that takes a
/// tunnel's round trip to answer. The queries past the exchanges that run at
/// once wait for a place; none is answered with SERVFAIL, which a system
/// resolver would keep for the name.
#[tokio::test]
async fn tun_answers_a_burst_of_lookups_without_servfail() {
    const NAMES: u16 = 60;
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let upstream = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut buffer = [0_u8; 1232];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut response = buffer[..len].to_vec();
            response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                socket.send_to(&response, peer).await.unwrap();
            });
        }
    });
    let mut core = Core::with_tun_runtime_options(
        runtime_tun_config_with_dns_proxy_servers(vec![upstream]),
        TunRuntimeOptions::with_profile(TunRuntimeProfile::Mobile),
    )
    .unwrap();
    core.start().await.unwrap();

    let anchor = Ipv4Addr::new(198, 18, 0, 1);
    for index in 0..NAMES * 2 {
        let kind = if index % 2 == 0 { 1 } else { 28 };
        let query = build_dns_query(index, &format!("burst-{}.example", index / 2), kind, 1);
        core.tun()
            .push_inbound(Bytes::from(ipv4_udp_packet(
                Ipv4Addr::new(10, 10, 0, 2),
                50_000 + index,
                anchor,
                53,
                &query,
            )))
            .await
            .unwrap();
    }

    let mut codes = HashMap::new();
    timeout(Duration::from_secs(5), async {
        while codes.len() < usize::from(NAMES * 2) {
            let Some(packet) = core.tun().try_poll_outbound().await.unwrap() else {
                sleep(Duration::from_millis(5)).await;
                continue;
            };
            if let Some(payload) = ipv4_udp_payload(&packet) {
                let id = u16::from_be_bytes([payload[0], payload[1]]);
                codes.insert(id, payload[3] & 0x0f);
            }
        }
    })
    .await
    .expect("every query is answered");
    let failed = codes.values().filter(|code| **code != 0).count();
    assert_eq!(failed, 0, "{failed} of {} queries failed", codes.len());
    assert_eq!(core.tun().stats().await.udp_budget_drops, 0);

    core.stop().await.unwrap();
    server.abort();
}
