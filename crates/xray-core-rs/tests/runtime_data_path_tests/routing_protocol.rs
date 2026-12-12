//! Routing rules on the sniffed protocol: `protocol`, matched by prefix
//! against the names Xray-core's sniffers give.

use super::*;

const PROTOCOL_CONFIG: &str = r#"{
    "inbounds": [
        {"tag": "sniffed-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
         "settings": {"auth": "noauth", "udp": true},
         "sniffing": {"enabled": true, "destOverride": []}},
        {"tag": "plain-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
         "settings": {"auth": "noauth", "udp": true}},
        {"tag": "tun-in", "protocol": "tun",
         "sniffing": {"enabled": true, "destOverride": ["http"], "routeOnly": true}}
    ],
    "outbounds": [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}
    ],
    "routing": {"rules": [
        {"protocol": ["bittorrent"], "outboundTag": "block"},
        {"inboundTag": ["sniffed-in"], "protocol": "http", "outboundTag": "block"}
    ]}
}"#;

async fn start_protocol_core() -> Core {
    let config = parse_xray_json(PROTOCOL_CONFIG)
        .expect("synthetic protocol config parses")
        .config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    core
}

fn bittorrent_handshake() -> Vec<u8> {
    let mut handshake = vec![19];
    handshake.extend_from_slice(b"BitTorrent protocol");
    handshake.extend_from_slice(&[0; 8]);
    handshake.extend_from_slice(&[0x11; 40]);
    handshake
}

/// Sends `payload` through the SOCKS inbound at `socks_addr` to the echo
/// server and reports whether it came back.
async fn echoes_through(socks_addr: SocketAddr, echo_addr: SocketAddr, payload: &[u8]) -> bool {
    let mut client = TcpStream::connect(socks_addr).await.unwrap();
    socks5_connect(&mut client, echo_addr).await;
    if client.write_all(payload).await.is_err() {
        return false;
    }
    let mut received = Vec::new();
    let mut buffer = vec![0; payload.len()];
    while received.len() < payload.len() {
        match timeout(Duration::from_secs(2), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
        }
    }
    received == payload
}

#[tokio::test]
async fn socks_flows_route_by_their_sniffed_protocol() {
    timeout(Duration::from_secs(10), async {
        let core = start_protocol_core().await;
        let sniffed = core.inbound_addr(Some("sniffed-in")).unwrap();
        let (echo_addr, _echo_handle) = spawn_echo_server().await;

        // `destOverride` is empty, yet the flows are sniffed for routing.
        assert!(!echoes_through(sniffed, echo_addr, &bittorrent_handshake()).await);
        let http = b"GET / HTTP/1.1\r\nHost: sniffed.example\r\n\r\n";
        assert!(
            !echoes_through(sniffed, echo_addr, http).await,
            "http1 starts with http"
        );
        assert!(echoes_through(sniffed, echo_addr, b"plain bytes, no protocol").await);

        // Without sniffing a flow has no protocol, so no protocol rule applies.
        // Each echo server answers one connection.
        let plain = core.inbound_addr(Some("plain-in")).unwrap();
        let (echo_addr, _echo_handle) = spawn_echo_server().await;
        assert!(echoes_through(plain, echo_addr, &bittorrent_handshake()).await);
    })
    .await
    .unwrap();
}

/// The outbound that took the UDP flow to `destination`, once it is open.
async fn udp_outbound(core: &Core, destination: Ipv4Addr) -> Option<String> {
    let deadline = TokioInstant::now() + Duration::from_secs(2);
    loop {
        let snapshot = core.connection_snapshot();
        if let Some(connection) = snapshot.connections.iter().find(|connection| {
            connection.target.addr == xray_routing::TargetAddr::Ip(IpAddr::V4(destination))
                && connection.network == xray_routing::Network::Udp
        }) {
            return connection.outbound_tag.clone();
        }
        if TokioInstant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn tun_udp_flows_route_by_their_sniffed_protocol() {
    timeout(Duration::from_secs(5), async {
        let mut core = start_protocol_core().await;
        let app = Ipv4Addr::new(10, 10, 0, 2);
        // A uTP `ST_SYN`, which Xray-core's sniffer names `bittorrent`.
        let mut syn = vec![0x41, 0];
        syn.extend_from_slice(&[0; 18]);
        let utp = Ipv4Addr::new(192, 0, 2, 20);
        let request = ipv4_udp_packet(app, 49_300, utp, 6881, &syn);
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        assert_eq!(udp_outbound(&core, utp).await.as_deref(), Some("block"));

        let other = Ipv4Addr::new(192, 0, 2, 21);
        let request = ipv4_udp_packet(app, 49_301, other, 6881, b"not utp at all, twenty+");
        core.tun().push_inbound(Bytes::from(request)).await.unwrap();
        assert_eq!(udp_outbound(&core, other).await.as_deref(), Some("direct"));
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_tcp_flows_route_by_their_sniffed_protocol() {
    timeout(Duration::from_secs(5), async {
        let mut core = start_protocol_core().await;
        let mut client = TunTcpClient::new();
        client.connect("192.0.2.30:6881".parse().unwrap());
        let mut sent = false;
        let mut received = Vec::new();
        pump_tun_until(&mut client, core.tun(), |client| {
            if !sent && client.may_send() {
                client.send_payload(&bittorrent_handshake());
                sent = true;
            }
            received.extend_from_slice(&client.recv_available());
            received.starts_with(b"HTTP/1.1 403")
        })
        .await;
        assert!(received.starts_with(b"HTTP/1.1 403 Forbidden"));
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_sniffed_rules_precede_the_dns_port_rule_on_tcp_and_udp() {
    let config = r#"{
        "inbounds": [{"tag":"tun-in","protocol":"tun","sniffing":{"enabled":true,"destOverride":["http"],"routeOnly":true}}],
        "outbounds": [
            {"tag":"dns","protocol":"dns"},
            {"tag":"block","protocol":"blackhole","settings":{"response":{"type":"http"}}}
        ],
        "routing":{"rules":[
            {"domain":["full:sniffed.example"],"outboundTag":"block"},
            {"protocol":["bittorrent"],"outboundTag":"block"},
            {"port":53,"outboundTag":"dns"}
        ]}
    }"#;
    let mut core = Core::new(parse_xray_json(config).unwrap().config).unwrap();
    core.start().await.unwrap();
    let dest = Ipv4Addr::new(192, 0, 2, 53);

    let mut utp = vec![0x41, 0];
    utp.resize(20, 0);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            49_300,
            dest,
            53,
            &utp,
        )))
        .await
        .unwrap();
    assert_eq!(udp_outbound(&core, dest).await.as_deref(), Some("block"));

    let mut client = TunTcpClient::new();
    client.connect((dest, 53).into());
    let mut sent = false;
    let mut response = Vec::new();
    timeout(
        Duration::from_secs(3),
        pump_tun_until(&mut client, core.tun(), |client| {
            if !sent && client.may_send() {
                client.send_payload(b"GET / HTTP/1.1\r\nHost: sniffed.example\r\n\r\n");
                sent = true;
            }
            response.extend_from_slice(&client.recv_available());
            response.starts_with(b"HTTP/1.1 403 Forbidden")
        }),
    )
    .await
    .unwrap();
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_dns_round_robin_is_pinned_to_the_udp_flow() {
    let config = r#"{
        "inbounds":[{"tag":"tun-in","protocol":"tun"}],
        "outbounds":[
            {"tag":"choice-a","protocol":"dns","settings":{"rules":[{"action":"return","rCode":3}]}},
            {"tag":"choice-b","protocol":"dns","settings":{"rules":[{"action":"return","rCode":5}]}}
        ],
        "routing":{
            "balancers":[{"tag":"rr","selector":["choice-"],"strategy":{"type":"roundRobin"}}],
            "rules":[{"port":53,"balancerTag":"rr"}]
        }
    }"#;
    let mut core = Core::new(parse_xray_json(config).unwrap().config).unwrap();
    core.start().await.unwrap();
    let mut totals = (0, 0);
    for (id, source_port, rcode) in [
        (1, 49_200, 3),
        (2, 49_200, 3),
        (3, 49_201, 5),
        (4, 49_200, 3),
    ] {
        let query = build_dns_a_query(id, "pinned.example");
        let expected = xray_core_rs::build_return_response(&query, rcode).unwrap();
        send_tun_dns_udp_query(&core, source_port, &query, &expected).await;
        if source_port == 49_200 {
            totals.0 += query.len() as u64;
            totals.1 += expected.len() as u64;
        }
    }
    let choice = core
        .outbound_accounting_snapshot()
        .outbounds
        .into_iter()
        .find(|stats| stats.outbound_tag.as_deref() == Some("choice-a"))
        .unwrap();
    assert_eq!((choice.uplink_bytes, choice.downlink_bytes), totals);
    assert_eq!(choice.completed_connections, 3);
    assert!(core.connection_snapshot().connections.is_empty());
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_mixed_fake_dns_packets_keep_the_local_adapter_after_routing() {
    let config = r#"{
        "inbounds":[{"tag":"tun-in","protocol":"tun"}],
        "dns":{"fakeIp":{"enabled":true,"ipv4Pool":"198.18.0.0/15"}},
        "outbounds":[{"tag":"block","protocol":"blackhole"},{"tag":"dns","protocol":"dns"}],
        "routing":{"rules":[
            {"ip":["192.0.2.53"],"outboundTag":"block"},
            {"port":53,"outboundTag":"dns"}
        ]}
    }"#;
    let mut core = Core::new(parse_xray_json(config).unwrap().config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let dest = Ipv4Addr::new(192, 0, 2, 53);
    let send = |id, qtype| {
        core.tun().push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            49_210,
            dest,
            53,
            &build_dns_query(id, "local.test", qtype, 1),
        )))
    };
    // TXT starts a routed flow. A queries queued alongside it and on the
    // established flow must still be answered from the pool.
    send(1, 16).await.unwrap();
    for id in [2, 3] {
        send(id, 1).await.unwrap();
        let reply = poll_tun_outbound_until(core.tun(), |p| {
            ipv4_udp_payload(p).is_some_and(|dns| dns.starts_with(&id.to_be_bytes()))
        })
        .await;
        assert_in_fake_ip_pool(
            dns_response_answer_ipv4(ipv4_udp_payload(&reply).unwrap()).unwrap(),
        );
    }
    assert_eq!(udp_outbound(&core, dest).await.as_deref(), Some("block"));
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_tcp_round_robin_opens_the_first_selected_handler() {
    let config = r#"{
        "inbounds":[{"tag":"tun-in","protocol":"tun"}],
        "outbounds":[
            {"tag":"choice-block","protocol":"blackhole","settings":{"response":{"type":"http"}}},
            {"tag":"choice-dns","protocol":"dns"}
        ],
        "routing":{
            "balancers":[{"tag":"rr","selector":["choice-"],"strategy":{"type":"roundRobin"}}],
            "rules":[{"port":53,"balancerTag":"rr"}]
        }
    }"#;
    let mut core = Core::new(parse_xray_json(config).unwrap().config).unwrap();
    core.start().await.unwrap();
    let mut client = TunTcpClient::new();
    client.connect("192.0.2.53:53".parse().unwrap());
    let mut response = Vec::new();
    timeout(
        Duration::from_secs(3),
        pump_tun_until(&mut client, core.tun(), |client| {
            response.extend_from_slice(&client.recv_available());
            response.starts_with(b"HTTP/1.1 403 Forbidden")
        }),
    )
    .await
    .unwrap();
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tun_dns_burst_preserves_low_memory_udp_flow() {
    // An ordinary socket must keep the same leg even after more distinct DNS
    // tuples than the low-memory profile allows ordinary UDP destinations.
    for rule in [r#""outboundTag":"choice-a""#, r#""balancerTag":"rr""#] {
        let config = r#"{
            "inbounds":[{"protocol":"tun","tag":"tun-in"}],
            "outbounds":[{"protocol":"freedom","tag":"game"},
                {"tag":"choice-a","protocol":"dns","settings":{"rules":[{"action":"return","rCode":3}]}},
                {"tag":"choice-b","protocol":"dns","settings":{"rules":[{"action":"return","rCode":5}]}}],
            "routing":{"balancers":[{"tag":"rr","selector":["choice-"],"strategy":{"type":"roundRobin"}}],
                "rules":[{"port":53,ROUTE}]}
        }"#.replace("ROUTE",rule);
        let mut core = Core::with_tun_runtime_options(
            parse_xray_json(&config).unwrap().config,
            TunRuntimeOptions::with_profile(TunRuntimeProfile::LowMemory),
        )
        .unwrap();
        core.start().await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe = Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            48_989,
            Ipv4Addr::LOCALHOST,
            socket.local_addr().unwrap().port(),
            b"probe",
        ));
        let mut seen = Vec::new();
        for lap in 0..2 {
            core.tun().push_inbound(probe.clone()).await.unwrap();
            let mut buf = [0; 16];
            let (n, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"probe");
            seen.push(from);
            if lap == 0 {
                let limit = core.tun().stats().await.udp_flow_limit;
                assert_eq!(limit, 128);
                for id in 0..(limit as u16 + 10) {
                    let query = build_dns_a_query(id, "burst.example");
                    let code = if rule.contains("balancerTag") && id % 2 == 1 {
                        5
                    } else {
                        3
                    };
                    let expected = xray_core_rs::build_return_response(&query, code).unwrap();
                    send_tun_dns_udp_query(&core, 50_000 + id, &query, &expected).await;
                }
            }
        }
        let stats = core.tun().stats().await;
        assert_eq!(stats.udp_evicted_flows, 0);
        assert_eq!(stats.active_udp_flows, 1);
        assert_eq!(seen[0], seen[1]);
        assert_eq!(core.connection_snapshot().connections.len(), 1);
        core.stop().await.unwrap();
    }
}
