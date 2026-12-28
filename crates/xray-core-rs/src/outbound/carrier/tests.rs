//! The `header-custom` TCP handshake, from parsed config to the wire, against
//! what Xray-core's own client and server sent for the same configs
//! (`tools/header-custom-oracle`).
use super::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/header-custom/tcp-vectors.json"
    ))
    .unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The `header-custom` settings as our parser reads them.
fn parse(settings: &Value) -> Result<xray_config::HeaderCustomTcp, Vec<String>> {
    let config = json!({"outbounds": [{"protocol": "vless",
        "settings": {"vnext": [{"address": "server.example", "port": 443,
            "users": [{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}]}]},
        "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "server.example"},
            "finalmask": {"tcp": [{"type": "header-custom", "settings": settings}]}}}]});
    xray_config::parse_xray_json(&config.to_string())
        .map(|parsed| {
            parsed.config.outbounds[0]
                .stream
                .tcp_header_custom
                .clone()
                .unwrap()
        })
        .map_err(|error| {
            error
                .diagnostics
                .into_iter()
                .map(|diagnostic| diagnostic.message)
                .collect()
        })
}

#[tokio::test]
async fn every_handshake_matches_xrays_bytes_and_outcome() {
    let local = SocketAddr::from(([192, 0, 2, 10], 40000));
    let remote = SocketAddr::from(([198, 51, 100, 20], 443));
    for case in vectors().as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let parsed = parse(&case["client"]);
        if let Some(error) = case["buildError"].as_str() {
            assert!(parsed.is_err(), "{name}: Xray refused it with {error}");
            continue;
        }
        let config = header_custom_config(Some(&parsed.unwrap())).unwrap();
        // The client reads exactly what each server sequence measures, so the
        // server's bytes can all be waiting from the start.
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        server
            .write_all(&hex(case["serverToClient"].as_str().unwrap()))
            .await
            .unwrap();
        // Then nothing more, as when Xray's server gives up.
        server.shutdown().await.unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            xray_transport::header_custom::client_handshake(
                &mut client,
                &config,
                Some(local),
                Some(remote),
            ),
        )
        .await;
        let ok = matches!(outcome, Ok(Ok(())));
        drop(client);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert_eq!(
            ok,
            case["clientOk"].as_bool().unwrap(),
            "{name}: {outcome:?}"
        );
        assert_eq!(
            sent,
            hex(case["clientToServer"].as_str().unwrap()),
            "{name}"
        );
    }
}

#[test]
fn every_config_xray_refuses_is_refused() {
    for case in vectors().as_array().unwrap() {
        if case["buildError"].is_string() {
            assert!(parse(&case["client"]).is_err(), "{}", case["name"]);
        }
    }
}

fn vless(stream: Value) -> xray_config::OutboundConfig {
    xray_config::parse_xray_json(
        &json!({"outbounds": [{"protocol": "vless",
            "settings": {"vnext": [{"address": "server.example", "port": 443,
                "users": [{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}]}]},
            "streamSettings": stream}]})
        .to_string(),
    )
    .unwrap()
    .config
    .outbounds
    .remove(0)
}

fn with_header(mut stream: Value) -> Value {
    stream["finalmask"]["tcp"] = json!([{"type": "header-custom",
        "settings": {"clients": [[{"packet": [1]}]]}}]);
    stream
}

#[test]
fn tcp_carriers_take_the_handshake_and_udp_ones_do_not() {
    let tls = json!({"serverName": "server.example"});
    for stream in [
        json!({"security": "tls", "tlsSettings": tls}),
        json!({"network": "ws", "security": "tls", "tlsSettings": tls}),
        json!({"network": "grpc", "security": "tls", "tlsSettings": tls}),
        json!({"network": "xhttp", "security": "tls", "tlsSettings": tls}),
    ] {
        let built =
            super::super::build_vless_tcp_outbound(&vless(with_header(stream.clone()))).unwrap();
        assert!(built.payload.carrier.header_custom.is_some(), "{stream}");
    }
    for stream in [
        json!({"network": "kcp", "security": "tls", "tlsSettings": tls}),
        json!({"network": "xhttp", "security": "tls",
            "tlsSettings": {"serverName": "server.example", "alpn": ["h3"]}}),
        json!({"network": "xhttp", "security": "tls", "tlsSettings": tls,
            "xhttpSettings": {"downloadSettings": {"address": "down.example", "port": 443,
                "network": "xhttp", "security": "tls", "tlsSettings": tls}}}),
    ] {
        assert!(
            matches!(
                super::super::build_vless_tcp_outbound(&vless(with_header(stream.clone()))),
                Err(CoreError::UnsupportedOutboundNetwork)
            ),
            "{stream}"
        );
    }
}

#[test]
fn direct_and_dns_dials_take_no_handshake() {
    for outbound in [
        json!({"protocol": "freedom", "streamSettings": with_header(json!({}))}),
        json!({"protocol": "dns", "streamSettings": with_header(json!({}))}),
    ] {
        let config =
            xray_config::parse_xray_json(&json!({"outbounds": [outbound.clone()]}).to_string())
                .unwrap()
                .config;
        assert!(
            matches!(
                crate::Core::new(config),
                Err(CoreError::UnsupportedOutboundNetwork)
            ),
            "{outbound}"
        );
    }
}

#[test]
fn udp_header_custom_reaches_the_kcp_carrier_in_order() {
    use xray_transport::{header_custom::CustomArg, kcp::KcpMask};
    for mode in ["prefix", "standalone"] {
        let outbound = vless(json!({"network":"kcp","finalmask":{"udp":[
            {"type":"noise","settings":{"noise":[{"type":"str","packet":"noise"}]}},
            {"type":"header-custom","settings":{"mode":mode,
                "client":[{"type":"str","packet":"hi","capture":"x"}],
                "server":[{"transform":{"op":"concat","args":[{"reuse":"x"}]}}]}}
        ]}}));
        let StreamTransport::Kcp(settings) = &outbound.stream.transport else {
            panic!("not kcp")
        };
        let mapped = kcp_config(settings, &outbound.stream).unwrap();
        assert!(matches!(mapped.masks[0], KcpMask::Noise));
        let KcpMask::HeaderCustom(header) = &mapped.masks[1] else {
            panic!("not header-custom")
        };
        assert_eq!(header.standalone, mode == "standalone");
        assert_eq!(header.client[0].packet, b"hi");
        assert_eq!(header.client[0].capture, "x");
        assert_eq!(
            header.server[0].transform.as_ref().unwrap().args,
            [CustomArg::Reuse("x".into())]
        );
        let mut missing = outbound.stream.clone();
        missing.udp_header_custom = None;
        assert!(kcp_config(settings, &missing).is_err());
    }
}

#[test]
fn an_empty_server_name_is_the_address_the_stream_dials() {
    let servers = [
        (TargetAddr::Ip("192.0.2.1".parse().unwrap()), "192.0.2.1"),
        (
            TargetAddr::Ip("2001:db8::1".parse().unwrap()),
            "2001:db8::1",
        ),
        (
            TargetAddr::Domain("server.example".into()),
            "server.example",
        ),
    ];
    for security in ["tls", "reality"] {
        let name = |configured: &str, server: &TargetAddr| {
            let mut settings = json!({"serverName": configured, "fingerprint": "chrome"});
            if security == "reality" {
                settings["publicKey"] = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into();
            }
            let mut stream = json!({"network": "raw", "security": security});
            stream[format!("{security}Settings")] = settings;
            match build_connector(&vless(stream).stream.security, server) {
                ConnectorConfig::Tls(tls) => tls.server_name,
                ConnectorConfig::Reality(reality) => reality.server_name.clone(),
                ConnectorConfig::Tcp => panic!("{security} was dropped"),
            }
        };
        for (server, address) in &servers {
            assert_eq!(name("", server), *address, "{security}");
            assert_eq!(name("front.example", server), "front.example", "{security}");
        }
    }
}

#[test]
fn udp_header_custom_reaches_xhttp_h3_and_not_xhttp_h2() {
    let mut outbound = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[
            {"type":"noise","settings":{"noise":[{"type":"str","packet":"noise"}]}},
            {"type":"header-custom","settings":{
                "client":[{"type":"str","packet":"hi"}],"server":[{"type":"str","packet":"ok"}]}}
        ],"quicParams":{"disableChromeParrot":true}}}));
    let server = TargetAddr::Domain("server.example".into());
    let transport = build_connector(&outbound.stream.security, &server);
    let layer =
        build_transport_layer(&outbound.stream, &server, 443, &transport, VLESS_PATHS).unwrap();
    let TransportLayer::Xhttp(xhttp) = layer else {
        panic!("not xhttp")
    };
    let header = xhttp.h3_quic_config().udp_header_custom.as_ref().unwrap();
    assert!(!header.config.standalone);
    assert!(!header.before_noise);
    // The same mask on XHTTP over TCP is refused.
    let StreamSecurity::Tls(tls) = &mut outbound.stream.security else {
        panic!("not tls")
    };
    tls.alpn = vec!["h2".into()];
    assert!(
        build_transport_layer(&outbound.stream, &server, 443, &transport, VLESS_PATHS,).is_err()
    );
}

#[test]
fn the_core_takes_udp_sudoku_on_every_udp_carrier() {
    let sudoku = json!({"type":"sudoku","settings":{"password":"synthetic-sudoku"}});
    let core = |outbound: Value| {
        let config = xray_config::parse_xray_json(&json!({"outbounds":[outbound]}).to_string())
            .unwrap()
            .config;
        crate::Core::new(config).map(|_| ())
    };
    let hysteria = json!({"protocol":"hysteria",
        "settings":{"version":2,"address":"192.0.2.1","port":443},
        "streamSettings":{"network":"hysteria","security":"tls",
            "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
            "hysteriaSettings":{"version":2,"auth":"synthetic"},
            "finalmask":{"udp":[sudoku],"quicParams":{"disableChromeParrot":true}}}});
    let vless = |stream: Value| {
        json!({"protocol":"vless","settings":{"vnext":[{"address":"server.example","port":443,
            "users":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"}]}]},
            "streamSettings":stream})
    };
    let h3 = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[sudoku],"quicParams":{"disableChromeParrot":true}}}));
    let kcp = vless(json!({"network":"kcp","finalmask":{"udp":[sudoku]}}));
    for outbound in [hysteria, h3, kcp] {
        assert!(core(outbound.clone()).is_ok(), "{outbound}");
    }
}

#[test]
fn udp_sudoku_reaches_xhttp_h3_and_not_xhttp_h2() {
    let mut outbound = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[
            {"type":"sudoku","settings":{"password":"synthetic-sudoku"}},
            {"type":"noise","settings":{"noise":[{"type":"str","packet":"noise"}]}}
        ],"quicParams":{"disableChromeParrot":true}}}));
    let server = TargetAddr::Domain("server.example".into());
    let transport = build_connector(&outbound.stream.security, &server);
    let layer =
        build_transport_layer(&outbound.stream, &server, 443, &transport, VLESS_PATHS).unwrap();
    let TransportLayer::Xhttp(xhttp) = layer else {
        panic!("not xhttp")
    };
    let sudoku = xhttp.h3_quic_config().udp_sudoku.as_ref().unwrap();
    assert_eq!(sudoku.config.password, "synthetic-sudoku");
    assert!(sudoku.before_noise);
    // The same mask on XHTTP over TCP is refused.
    let StreamSecurity::Tls(tls) = &mut outbound.stream.security else {
        panic!("not tls")
    };
    tls.alpn = vec!["h2".into()];
    assert!(
        build_transport_layer(&outbound.stream, &server, 443, &transport, VLESS_PATHS).is_err()
    );
}

#[test]
fn sudoku_reaches_tcp_carriers_and_mkcp_and_no_direct_dial() {
    let sudoku = json!({"type": "sudoku", "settings": {"password": "secret", "paddingMax": 9}});
    let tls = json!({"serverName": "server.example"});
    for stream in [
        json!({"security": "tls", "tlsSettings": tls, "finalmask": {"tcp": [sudoku]}}),
        json!({"network": "ws", "finalmask": {"tcp": [sudoku]}}),
    ] {
        let built = super::super::build_vless_tcp_outbound(&vless(stream.clone())).unwrap();
        let mask = built.payload.carrier.sudoku.as_ref().unwrap();
        assert_eq!((mask.password.as_str(), mask.padding_max), ("secret", 9));
    }
    // The TCP mask on mKCP, which carries no TCP, is refused.
    assert!(matches!(
        super::super::build_vless_tcp_outbound(&vless(
            json!({"network": "kcp", "finalmask": {"tcp": [sudoku]}})
        )),
        Err(CoreError::UnsupportedOutboundNetwork)
    ));
    // The UDP mask reaches mKCP at its place.
    let outbound = vless(json!({"network": "kcp", "finalmask": {"udp": [
        {"type": "mkcp-legacy", "settings": {"header": "srtp"}}, sudoku]}}));
    let StreamTransport::Kcp(settings) = &outbound.stream.transport else {
        panic!("not kcp")
    };
    let mapped = kcp_config(settings, &outbound.stream).unwrap();
    assert!(matches!(
        &mapped.masks[1],
        xray_transport::kcp::KcpMask::Sudoku(config) if config.password == "secret"
    ));
    // Not on freedom's direct dials.
    let config = xray_config::parse_xray_json(
        &json!({"outbounds": [{"protocol": "freedom",
            "streamSettings": {"finalmask": {"tcp": [sudoku]}}}]})
        .to_string(),
    )
    .unwrap()
    .config;
    assert!(matches!(
        crate::Core::new(config),
        Err(CoreError::UnsupportedOutboundNetwork)
    ));
}

#[test]
fn xmc_reaches_tcp_carriers_and_no_udp_carrier_or_direct_dial() {
    let xmc = json!({"type": "xmc", "settings": {"hostname": "mc.example.com",
        "password": "secret", "profiles": [{"username": "Steve",
            "uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f",
            "texturesValue": "dGV4dHVyZXM=", "texturesSignature": "c2lnbmF0dXJl"}]}});
    let tls = json!({"serverName": "server.example"});
    for stream in [
        json!({"security": "tls", "tlsSettings": tls, "finalmask": {"tcp": [xmc]}}),
        json!({"network": "ws", "finalmask": {"tcp": [xmc]}}),
    ] {
        let built = super::super::build_vless_tcp_outbound(&vless(stream.clone())).unwrap();
        let mask = built.payload.carrier.xmc.as_ref().unwrap();
        let shown = format!("{mask:?}");
        assert!(
            shown.contains("mc.example.com") && !shown.contains("secret"),
            "{shown}"
        );
    }
    // Carriers without TCP are refused.
    for stream in [
        json!({"network": "kcp", "finalmask": {"tcp": [xmc]}}),
        json!({"network": "xhttp", "security": "tls",
            "tlsSettings": {"serverName": "server.example", "alpn": ["h3"]},
            "finalmask": {"tcp": [xmc], "quicParams": {"disableChromeParrot": true}}}),
    ] {
        assert!(
            matches!(
                super::super::build_vless_tcp_outbound(&vless(stream.clone())),
                Err(CoreError::UnsupportedOutboundNetwork)
            ),
            "{stream}"
        );
    }
    // Not on freedom's direct dials.
    let config = xray_config::parse_xray_json(
        &json!({"outbounds": [{"protocol": "freedom",
            "streamSettings": {"finalmask": {"tcp": [xmc]}}}]})
        .to_string(),
    )
    .unwrap()
    .config;
    assert!(matches!(
        crate::Core::new(config),
        Err(CoreError::UnsupportedOutboundNetwork)
    ));
}

#[test]
fn xdns_reaches_mkcp_and_xhttp_h3_and_not_xhttp_h2() {
    let xdns = json!({"type":"xdns","settings":{
        "domains":[{"names":["t.example.com"],"types":[16,1],"edns0":1232}],
        "resolvers":[{"addrs":["1.1.1.1","tcp://9.9.9.9:5353"]}],"extraPoll":2}});
    let server = TargetAddr::Domain("server.example".into());
    let expected = xray_transport::xdns::XdnsConfig {
        domains: vec![xray_transport::xdns::XdnsDomain {
            name: "t.example.com".into(),
            len_limit: 255,
            label_limit: 63,
            types: vec![16, 1],
            edns0: 1232,
            alphabet: None,
        }],
        resolvers: vec![
            xray_transport::xdns::XdnsResolver::Udp(vec!["1.1.1.1:53".parse().unwrap()]),
            xray_transport::xdns::XdnsResolver::Tcp(vec!["9.9.9.9:5353".parse().unwrap()]),
        ],
        extra_poll: 2,
    };
    let kcp = vless(json!({"network":"kcp","finalmask":{"udp":[xdns]}}));
    let transport = build_connector(&kcp.stream.security, &server);
    let TransportLayer::Kcp(layer) =
        build_transport_layer(&kcp.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not mKCP")
    };
    assert_eq!(layer.xdns.as_deref(), Some(&expected));
    let mut h3 = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[xdns],"quicParams":{"disableChromeParrot":true}}}));
    let transport = build_connector(&h3.stream.security, &server);
    let TransportLayer::Xhttp(xhttp) =
        build_transport_layer(&h3.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not xhttp")
    };
    assert_eq!(xhttp.h3_quic_config().udp_xdns.as_deref(), Some(&expected));
    let StreamSecurity::Tls(tls) = &mut h3.stream.security else {
        panic!("not tls")
    };
    tls.alpn = vec!["h2".into()];
    assert!(build_transport_layer(&h3.stream, &server, 443, &transport, VLESS_PATHS).is_err());
}

#[test]
fn realm_reaches_mkcp_and_xhttp_h3_with_its_tls_and_family() {
    let realm = json!({"type":"realm","settings":{
        "url":"realm://synthetic-token@rendezvous.example:8443/synthetic-realm",
        "stunServers":["stun.example.net:3478","192.0.2.10:+3479"],
        "ipMode":"V6",
        "tlsConfig":{"pinnedPeerCertSha256":"11".repeat(32)}}});
    let server = TargetAddr::Domain("server.example".into());
    let kcp = vless(json!({"network":"kcp","finalmask":{"udp":[realm]}}));
    let transport = build_connector(&kcp.stream.security, &server);
    let TransportLayer::Kcp(layer) =
        build_transport_layer(&kcp.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not mKCP")
    };
    let config = layer.realm.as_deref().unwrap();
    assert_eq!(config.scheme, xray_transport::realm::RealmScheme::Https);
    assert_eq!(
        (config.host.as_str(), config.port, config.port_text.as_str()),
        ("rendezvous.example", 8443, "8443")
    );
    assert_eq!(config.token.as_str(), "synthetic-token");
    assert_eq!(config.id, "synthetic-realm");
    assert_eq!(config.family, xray_transport::realm::RealmFamily::V6);
    assert_eq!(
        config
            .stun_servers
            .iter()
            .map(|s| (s.host.as_str(), s.port_text.as_str(), s.port))
            .collect::<Vec<_>>(),
        vec![
            ("stun.example.net", "3478", 3478),
            ("192.0.2.10", "+3479", 3479)
        ]
    );
    // The rendezvous host names the TLS server unless tlsConfig does, and
    // the hello is never shaped.
    let tls = config.tls.as_ref().unwrap();
    assert_eq!(tls.server_name, "rendezvous.example");
    assert_eq!(tls.pinned_peer_cert_sha256, vec![[0x11; 32]]);
    assert!(tls.fingerprint.is_none() && tls.alpn.is_empty());
    let named = vless(
        json!({"network":"kcp","finalmask":{"udp":[{"type":"realm","settings":{
        "url":"realm+http://t@192.0.2.1/x","stunServers":["192.0.2.2:3478"],
        "tlsConfig":{"serverName":"front.example"}}}]}}),
    );
    let TransportLayer::Kcp(layer) =
        build_transport_layer(&named.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not mKCP")
    };
    let config = layer.realm.as_deref().unwrap();
    assert_eq!(config.scheme, xray_transport::realm::RealmScheme::Http);
    assert!(config.tls.is_none(), "HTTP needs no TLS");
    assert_eq!(config.port, 80);
    let mut h3 = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[realm],"quicParams":{"disableChromeParrot":true}}}));
    let transport = build_connector(&h3.stream.security, &server);
    let TransportLayer::Xhttp(xhttp) =
        build_transport_layer(&h3.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not xhttp")
    };
    assert_eq!(
        xhttp
            .h3_quic_config()
            .udp_realm
            .as_deref()
            .map(|r| r.id.as_str()),
        Some("synthetic-realm")
    );
    let StreamSecurity::Tls(tls) = &mut h3.stream.security else {
        panic!("not tls")
    };
    tls.alpn = vec!["h2".into()];
    assert!(build_transport_layer(&h3.stream, &server, 443, &transport, VLESS_PATHS).is_err());
}

#[test]
fn xicmp_reaches_mkcp_and_xhttp_h3_and_needs_an_address_to_send_to() {
    let xicmp =
        json!({"type":"xicmp","settings":{"dgram":true,"ips":["192.0.2.7","::ffff:c000:208"]}});
    let server = TargetAddr::Domain("server.example".into());
    let kcp = vless(json!({"network":"kcp","finalmask":{"udp":[xicmp]}}));
    let transport = build_connector(&kcp.stream.security, &server);
    let TransportLayer::Kcp(layer) =
        build_transport_layer(&kcp.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not mKCP")
    };
    let expected = xray_transport::xicmp::XicmpConfig {
        dgram: true,
        ips: vec!["192.0.2.7".parse().unwrap(), "192.0.2.8".parse().unwrap()],
    };
    assert_eq!(layer.xicmp.as_deref(), Some(&expected));
    let h3 = vless(json!({"network":"xhttp","security":"tls",
        "tlsSettings":{"serverName":"server.example","alpn":["h3"]},
        "finalmask":{"udp":[xicmp],"quicParams":{"disableChromeParrot":true}}}));
    let transport = build_connector(&h3.stream.security, &server);
    let TransportLayer::Xhttp(xhttp) =
        build_transport_layer(&h3.stream, &server, 443, &transport, VLESS_PATHS).unwrap()
    else {
        panic!("not xhttp")
    };
    assert_eq!(xhttp.h3_quic_config().udp_xicmp.as_deref(), Some(&expected));
    // Without addresses Xray-core sends to the outbound's, which it never
    // resolves: a name there fails every dial, an IP address does not.
    let bare = vless(json!({"network":"kcp","finalmask":{"udp":[{"type":"xicmp"}]}}));
    let transport = build_connector(&bare.stream.security, &server);
    assert!(build_transport_layer(&bare.stream, &server, 443, &transport, VLESS_PATHS).is_err());
    let literal = TargetAddr::Ip("192.0.2.9".parse().unwrap());
    assert!(build_transport_layer(&bare.stream, &literal, 443, &transport, VLESS_PATHS).is_ok());
}

/// A server name with an IPv6 and an IPv4 address, or only the IPv6 one.
struct ServerNames {
    ipv4: bool,
}

const SERVER_V4: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 41)),
    443,
);
const SERVER_V6: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 41)),
    443,
);

#[async_trait::async_trait]
impl DnsResolver for ServerNames {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        Err(TransportError::NoResolvedAddress(domain.to_owned(), port))
    }

    async fn resolve_all(
        &self,
        _domain: &str,
        _port: u16,
    ) -> Result<xray_transport::DnsLookup, TransportError> {
        let addresses = if self.ipv4 {
            vec![SERVER_V6, SERVER_V4]
        } else {
            vec![SERVER_V6]
        };
        Ok(xray_transport::DnsLookup::new(addresses, None))
    }
}

#[tokio::test]
async fn a_proxy_server_resolves_with_its_domain_strategy() {
    let dialer = TransportDialer::system().unwrap();
    let dual = ServerNames { ipv4: true };
    let v6_only = ServerNames { ipv4: false };
    let tls = json!({"serverName": "server.example"});
    for (strategy, resolver, expected) in [
        ("AsIs", &dual, Some(vec![SERVER_V6, SERVER_V4])),
        ("UseIPv4", &dual, Some(vec![SERVER_V4])),
        ("UseIPv6", &dual, Some(vec![SERVER_V6])),
        ("UseIPv4v6", &dual, Some(vec![SERVER_V4])),
        ("UseIPv6v4", &v6_only, Some(vec![SERVER_V6])),
        // `Use` falls back to every address, `Force` fails the dial.
        ("UseIPv4", &v6_only, Some(vec![SERVER_V6])),
        ("ForceIPv4", &v6_only, None),
    ] {
        let outbound = vless(json!({"security": "tls", "tlsSettings": tls,
            "sockopt": {"domainStrategy": strategy}}));
        let built = super::super::build_vless_tcp_outbound(&outbound).unwrap();
        let candidates = built
            .payload
            .carrier
            .resolve_server(resolver, &dialer)
            .await;
        match expected {
            Some(expected) => assert_eq!(candidates.unwrap(), expected, "{strategy}"),
            None => assert!(candidates.is_err(), "{strategy}"),
        }
    }

    // An XHTTP download leg resolves with the strategy of its own sockopt.
    let outbound = vless(
        json!({"network": "xhttp", "security": "tls", "tlsSettings": tls,
        "xhttpSettings": {"downloadSettings": {"address": "down.example", "port": 443,
            "network": "xhttp", "security": "tls", "tlsSettings": tls,
            "sockopt": {"domainStrategy": "ForceIPv6"}}}}),
    );
    let built = super::super::build_vless_tcp_outbound(&outbound).unwrap();
    let carrier = &built.payload.carrier;
    assert_eq!(
        carrier.resolve_server(&dual, &dialer).await.unwrap(),
        [SERVER_V6, SERVER_V4]
    );
    assert_eq!(
        carrier
            .resolve_download(&dual, &dialer)
            .await
            .unwrap()
            .candidates,
        [SERVER_V6]
    );
}

#[tokio::test]
async fn xdrive_storage_resolves_its_fronting_address_with_domain_strategy() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;
    use xray_transport::{DnsLookup, DnsQueryStrategy};

    struct StorageNames {
        address: SocketAddr,
        queries: Mutex<Vec<DnsQueryStrategy>>,
    }

    #[async_trait]
    impl DnsResolver for StorageNames {
        async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            panic!("unexpected unrestricted lookup of {domain}:{port}");
        }

        async fn resolve_all_with_strategy(
            &self,
            domain: &str,
            port: u16,
            strategy: DnsQueryStrategy,
        ) -> Result<DnsLookup, TransportError> {
            assert_eq!(domain, "front.example");
            assert_eq!(port, self.address.port());
            self.queries.lock().unwrap().push(strategy);
            match strategy {
                DnsQueryStrategy::UseIpv6 => Ok(DnsLookup::new([], None)),
                DnsQueryStrategy::UseIpv4 => Ok(DnsLookup::single(self.address, None)),
                DnsQueryStrategy::UseIp => panic!("unexpected dual-stack lookup"),
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = Arc::new(StorageNames {
        address: listener.local_addr().unwrap(),
        queries: Mutex::default(),
    });
    let config = json!({"outbounds": [{"protocol": "vless",
        "settings": {"address": "outer.example", "port": 443,
            "id": "27848739-7e62-4138-9fd3-098a63964b6b",
            "encryption": "mlkem768x25519plus.native.0rtt.XKbaq1BuzJKKKPxZbwgRpn-gYQbnhrYketgezASCL1I"},
        "mux": {"enabled": true},
        "streamSettings": {
            "network": "xdrive",
            "address": "front.example",
            "port": resolver.address.port(),
            "sockopt": {"domainStrategy": "ForceIPv6v4"},
            "xdriveSettings": {"service": "s3", "remoteFolder": "folder",
                "secrets": ["AKID", "secret"], "s3": {
                    "endpoint": "http://storage.example", "bucket": "bucket", "pathStyle": true}}
        }
    }]});
    let config = xray_config::parse_xray_json(&config.to_string())
        .unwrap()
        .config;
    let outbound = super::super::build_vless_tcp_outbound(&config.outbounds[0]).unwrap();
    let dialer = TransportDialer::system()
        .unwrap()
        .with_realm_resolver(resolver.clone());
    let carrier = &outbound.payload.carrier;
    let candidates = carrier
        .resolve_server(resolver.as_ref(), &dialer)
        .await
        .unwrap();
    assert!(candidates.is_empty());

    let serve = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("PUT /bucket/folder/"), "{line}");
        let mut host = None;
        loop {
            line.clear();
            assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("host") {
                    host = Some(value.trim().to_owned());
                }
            }
        }
        assert_eq!(host.as_deref(), Some("storage.example"));
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let download = ResolvedDownload::default();
    let (stream, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(carrier.open(&candidates, &download, &dialer), serve)
    })
    .await
    .unwrap();
    drop(stream.unwrap());
    assert_eq!(
        *resolver.queries.lock().unwrap(),
        [DnsQueryStrategy::UseIpv6, DnsQueryStrategy::UseIpv4],
    );
}

#[test]
fn an_http_header_wraps_the_raw_carrier_and_keeps_vision_off_it() {
    let header = json!({"header": {"type": "http", "request": {"path": ["/v"]}}});
    let stream = json!({"security": "tls", "tlsSettings": {"serverName": "server.example"},
        "tcpSettings": header});
    let built = super::super::build_vless_tcp_outbound(&vless(stream.clone())).unwrap();
    let TransportLayer::RawHttpHeader(config) = &built.payload.carrier.transport_layer else {
        panic!("expected the HTTP header layer");
    };
    assert_eq!(config.paths, ["/v"]);
    assert_eq!(config.method, "GET");
    // Without configured headers, Xray-core's browser headers go out.
    assert_eq!(
        config.headers,
        xray_transport::stream::RawHttpHeaderConfig::default_headers()
    );

    // Vision needs the TLS connection itself, which the header now hides,
    // as Xray-core's header connection hides it: the dial refuses it.
    let mut outbound = vless(stream);
    let xray_config::OutboundSettings::Vless(settings) = &mut outbound.settings else {
        unreachable!()
    };
    settings.users[0].flow = Some("xtls-rprx-vision".to_owned());
    let built = super::super::build_vless_tcp_outbound(&outbound).unwrap();
    assert!(matches!(
        super::super::validate_outbound_flow(&built),
        Err(CoreError::UnsupportedOutboundFlow)
    ));
}
