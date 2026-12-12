//! A `fakedns` that fakes some names only, through the TUN DNS anchor over
//! UDP and over TCP: a name its plan reaches first is faked, a name it
//! leaves out goes to the real servers, and a name behind a real server is
//! faked once that server fails, as Xray-core's `serialQuery` walks the plan
//! (`app/dns/dns.go:405-425`).

use super::*;

const REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 77);

/// Answers every query NXDOMAIN and counts them.
async fn spawn_nxdomain_server() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let handle = tokio::spawn(async move {
        let mut buffer = [0_u8; 1232];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut response = buffer[..len].to_vec();
            response[2..4].copy_from_slice(&0x8183_u16.to_be_bytes());
            response[6..12].fill(0);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (addr, asked, handle)
}

/// `fail.test` reaches a server that answers NXDOMAIN, then `fakedns`;
/// `fake.test` reaches `fakedns` first; any other name the real server.
fn split_config(failing: SocketAddr, real: SocketAddr) -> CoreConfig {
    let raw = serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "dns": {"servers": [
            {"address": failing.ip().to_string(), "port": failing.port(),
                "domains": ["domain:fail.test"], "skipFallback": true},
            {"address": "fakedns", "domains": ["domain:fake.test", "domain:fail.test"],
                "skipFallback": true},
            {"address": real.ip().to_string(), "port": real.port()}
        ]}
    });
    let parsed = parse_xray_json(&raw.to_string()).unwrap();
    assert!(parsed.config.dns.fake_dns_split.is_some());
    parsed.config
}

async fn split_core(failing: SocketAddr, real: SocketAddr) -> Core {
    let mut core = Core::new(split_config(failing, real))
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    core
}

async fn udp_answer(core: &Core, client_port: u16, query: &[u8]) -> Vec<u8> {
    let id = [query[0], query[1]];
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            client_port,
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            query,
        )))
        .await
        .unwrap();
    let packet = poll_tun_outbound_until(core.tun(), |packet| {
        ipv4_udp_payload(packet).is_some_and(|payload| payload.get(0..2) == Some(&id))
    })
    .await;
    ipv4_udp_payload(&packet).unwrap().to_vec()
}

#[tokio::test]
async fn tun_plain_fakedns_honors_conditional_clients_without_real_servers() {
    let raw = serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "dns": {"servers": [
            "fakedns",
            {"address": "fakedns", "domains": ["domain:v6.test"],
                "queryStrategy": "UseIPv6", "finalQuery": true},
            {"address": "fakedns", "domains": ["domain:filtered.test"],
                "unexpectedIPs": ["198.18.0.0/15"], "finalQuery": true},
            {"address": "fakedns", "domains": ["domain:filtered.test"]},
            {"address": "fakedns", "domains": ["domain:fallback.test"],
                "expectIPs": ["192.0.2.0/24"]}
        ]}
    });
    let mut core = Core::new(parse_xray_json(&raw.to_string()).unwrap().config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    for (id, name, qtype, answers) in [
        (0x5241, "a.v6.test", 1, 0),
        (0x5242, "filtered.test", 1, 0),
        (0x5243, "fallback.test", 1, 1),
        (0x5244, "other.test", 1, 1),
        (0x5245, "a.v6.test", 28, 0),
    ] {
        let response = udp_answer(&core, 53_240, &build_dns_query(id, name, qtype, 1)).await;
        assert_eq!(response[3] & 0x0f, 0, "{name}");
        assert_eq!(response[6..8], [0, answers], "{name}");
        if answers > 0 {
            assert_in_fake_ip_pool(dns_response_answer_ipv4(&response).unwrap());
        }
    }

    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_split_fakedns_rejected_address_leaves_only_pool_slot_available() {
    let raw = serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 1},
        "dns": {"servers": [
            "fakedns",
            {"address": "fakedns", "domains": ["domain:filtered.test"],
                "unexpectedIPs": ["198.18.0.0/15"], "finalQuery": true},
            {"address": "127.0.0.1", "domains": ["full:real.test"], "skipFallback": true}
        ]}
    });
    let config = parse_xray_json(&raw.to_string()).unwrap().config;
    assert!(config.dns.fake_dns_split.is_some());
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();

    for id in [0x5251, 0x5252] {
        let denied = udp_answer(&core, 53_250, &build_dns_a_query(id, "filtered.test")).await;
        assert_eq!(denied[3] & 0x0f, 0);
        assert_eq!(denied[6..8], [0, 0]);
    }
    let allowed = udp_answer(&core, 53_250, &build_dns_a_query(0x5253, "allowed.test")).await;
    assert_in_fake_ip_pool(dns_response_answer_ipv4(&allowed).expect("pool slot is free"));
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_udp_answers_follow_the_split_plan() {
    timeout(Duration::from_secs(6), async {
        let (failing, failing_asked, failing_handle) = spawn_nxdomain_server().await;
        let real = spawn_observed_udp_dns_a_server(REAL).await;
        let probe = real.probe();
        let mut core = split_core(failing, real.addr()).await;

        let faked = udp_answer(&core, 53_201, &build_dns_a_query(0x5201, "a.fake.test")).await;
        assert_in_fake_ip_pool(dns_response_answer_ipv4(&faked).expect("a fake address"));
        assert_eq!(failing_asked.load(Ordering::SeqCst), 0);
        assert!(probe.snapshot().is_empty());

        let real_answer = udp_answer(&core, 53_202, &build_dns_a_query(0x5202, "real.test")).await;
        assert_eq!(dns_response_answer_ipv4(&real_answer), Some(REAL));
        assert_eq!(probe.snapshot().len(), 1);

        let after_failure =
            udp_answer(&core, 53_203, &build_dns_a_query(0x5203, "x.fail.test")).await;
        assert_in_fake_ip_pool(dns_response_answer_ipv4(&after_failure).expect("a fake address"));
        assert!(failing_asked.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            probe.snapshot().len(),
            1,
            "the server behind fakedns is not asked"
        );

        // AAAA for a name the plan fakes is answered empty, unasked.
        let aaaa = udp_answer(
            &core,
            53_204,
            &build_dns_query(0x5204, "a.fake.test", 28, 1),
        )
        .await;
        assert_eq!(aaaa[3] & 0x0f, 0);
        assert_eq!(aaaa[6..8], [0, 0]);
        assert_eq!(probe.snapshot().len(), 1);

        core.stop().await.unwrap();
        real.stop().await;
        failing_handle.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_answers_follow_the_split_plan() {
    timeout(Duration::from_secs(6), async {
        let (failing, failing_asked, failing_handle) = spawn_nxdomain_server().await;
        let real = spawn_observed_udp_dns_a_server(REAL).await;
        let probe = real.probe();
        let mut core = split_core(failing, real.addr()).await;

        let mut client = TunTcpClient::new();
        client.connect(SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53)));
        pump_tun_until(&mut client, core.tun(), TunTcpClient::may_send).await;
        let mut queries = Vec::new();
        for (id, name) in [
            (0x5301_u16, "a.fake.test"),
            (0x5302, "real.test"),
            (0x5303, "x.fail.test"),
        ] {
            let query = build_dns_a_query(id, name);
            queries.extend_from_slice(&(query.len() as u16).to_be_bytes());
            queries.extend_from_slice(&query);
        }
        client.send_payload(&queries);
        let mut received = Vec::new();
        pump_tun_until(&mut client, core.tun(), |client| {
            received.extend_from_slice(&client.recv_available());
            complete_dns_tcp_messages(&received).is_some_and(|messages| messages.len() == 3)
        })
        .await;
        let mut responses = complete_dns_tcp_messages(&received).unwrap();
        responses.sort_by_key(|response| u16::from_be_bytes([response[0], response[1]]));
        assert_in_fake_ip_pool(dns_response_answer_ipv4(&responses[0]).expect("a fake address"));
        assert_eq!(dns_response_answer_ipv4(&responses[1]), Some(REAL));
        assert_in_fake_ip_pool(dns_response_answer_ipv4(&responses[2]).expect("a fake address"));
        assert!(failing_asked.load(Ordering::SeqCst) >= 1);
        assert_eq!(probe.snapshot().len(), 1);

        core.stop().await.unwrap();
        real.stop().await;
        failing_handle.abort();
    })
    .await
    .unwrap();
}
