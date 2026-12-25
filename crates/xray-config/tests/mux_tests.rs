use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity, MuxSettings, MuxUdp443};
fn profile(mux: Value) -> Value {
    let mut config: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/configs/vmess.json")).unwrap();
    config["outbounds"][0]["mux"] = mux;
    config
}
#[test]
fn mux_pinned_defaults_separate_udp_policy_and_explicit_disabling() {
    let config = parse_xray_json(&profile(json!({"enabled":true})).to_string())
        .unwrap()
        .config;
    let mux = config.outbounds[0].mux.as_ref().unwrap();
    assert_eq!(mux.concurrency, 128);
    assert_eq!(mux.xudp_concurrency, 0);
    assert_eq!(mux.udp443, MuxUdp443::Reject);
    // Xray-core v26.11.9's handler runs every TCP concurrency from zero up to
    // 128 as 128 and keeps a larger one; XUDP takes its number as it is.
    for (concurrency, xudp, want) in [
        (0, 1, 128),
        (1, 5, 128),
        (8, 64, 128),
        (128, 65, 128),
        (129, 200, 129),
        (32767, 32767, 32767),
        (-32768, -32768, -32768),
    ] {
        let raw = profile(json!({"enabled":true,"concurrency":concurrency,"xudpConcurrency":xudp}));
        let config = parse_xray_json(&raw.to_string()).unwrap().config;
        let mux = config.outbounds[0].mux.as_ref().unwrap();
        assert_eq!(
            (mux.concurrency, mux.xudp_concurrency),
            (want, xudp),
            "{raw}"
        );
    }
    for policy in ["skip", "allow", "reject"] {
        let config=parse_xray_json(&profile(json!({"enabled":true,"concurrency":-1,"xudpConcurrency":64,"xudpProxyUDP443":policy})).to_string()).unwrap().config;
        let mux = config.outbounds[0].mux.as_ref().unwrap();
        assert_eq!(mux.concurrency, -1);
        assert_eq!(mux.xudp_concurrency, 64);
    }
    for enabled in [
        json!({}),
        json!({"enabled":false,"concurrency":8,"xudpConcurrency":-1}),
    ] {
        assert!(parse_xray_json(&profile(enabled).to_string())
            .unwrap()
            .config
            .outbounds[0]
            .mux
            .is_none());
    }
}
#[test]
fn mux_type_limits_fail_with_paths() {
    for (key, value) in [
        ("enabled", json!(1)),
        ("concurrency", json!(32768)),
        ("concurrency", json!(-32769)),
        ("concurrency", json!("8")),
        ("concurrency", json!(8.0)),
        ("xudpConcurrency", json!(32768)),
        ("xudpConcurrency", json!(false)),
        ("xudpProxyUDP443", json!(true)),
        ("xudpProxyUDP443", json!("unknown")),
    ] {
        let mut mux = json!({"enabled":true});
        mux[key] = value;
        let error = parse_xray_json(&profile(mux).to_string()).unwrap_err();
        assert!(error
            .diagnostics
            .iter()
            .any(|d| d.path.as_deref() == Some(format!("$.outbounds[0].mux.{key}").as_str())));
    }
}

/// Xray-core v26.12.22 multiplexes VLESS and VMess only, and its servers no
/// longer take Mux.Cool over Trojan or Shadowsocks.
#[test]
fn other_protocols_ignore_an_enabled_mux_with_a_warning() {
    let server = json!({"address": "192.0.2.1", "port": 443, "password": "synthetic",
        "method": "aes-128-gcm"});
    let mut trojan = server.clone();
    trojan.as_object_mut().unwrap().remove("method");
    for (protocol, settings) in [
        ("trojan", trojan),
        ("shadowsocks", server.clone()),
        ("shadowsocks", json!({"servers": [server]})),
        ("freedom", json!({})),
    ] {
        let mut outbound = json!({"protocol": protocol, "settings": settings,
            "mux": {"enabled": true, "concurrency": 8}});
        if protocol != "freedom" {
            outbound["streamSettings"] = json!({"network": "raw", "security": "tls",
                "tlsSettings": {"serverName": "example.com"}});
        }
        let mut warnings = Vec::new();
        for enabled in [true, false] {
            outbound["mux"]["enabled"] = json!(enabled);
            let parsed = parse_xray_json(&json!({"outbounds": [outbound]}).to_string()).unwrap();
            assert!(parsed.config.outbounds[0].mux.is_none(), "{protocol}");
            warnings.push(parsed.diagnostics.iter().any(|d| {
                d.severity == DiagnosticSeverity::Warning
                    && d.path.as_deref() == Some("$.outbounds[0].mux")
            }));
        }
        assert_eq!(warnings, [true, false], "{protocol}");
    }
}

/// `settings.multiplex` of VLESS and VMess, which v26.12.22 has instead of
/// `mux`.
#[test]
fn multiplex_takes_the_place_of_mux() {
    let parse = |multiplex: Value, mux: Value| {
        let mut config = profile(mux);
        config["outbounds"][0]["settings"]["multiplex"] = multiplex;
        parse_xray_json(&config.to_string()).unwrap()
    };
    let mux = |multiplex: Value| {
        parse(multiplex, Value::Null).config.outbounds[0]
            .mux
            .clone()
    };

    let pools = mux(
        json!({"maxInnerConns": 4, "xudpMaxInnerConns": 8, "maxReuseTimes": 32,
        "xudpProxyUDP443": "allow"}),
    )
    .unwrap();
    assert_eq!((pools.concurrency, pools.xudp_concurrency), (4, 8));
    assert_eq!(pools.max_reuse_times.get(), 32);
    assert_eq!(pools.xudp_max_reuse_times, MuxSettings::DEFAULT_REUSE_TIMES);
    assert_eq!(pools.udp443, MuxUdp443::Allow);
    // A pool stays off at zero, unlike `mux.concurrency`.
    let xudp = mux(json!({"xudpMaxInnerConns": 8})).unwrap();
    assert_eq!((xudp.concurrency, xudp.xudp_concurrency), (0, 8));
    assert_eq!(mux(json!({"maxReuseTimes": 5})), None);
    // Mux.Cool numbers a connection's children in 16 bits.
    let reuse = mux(json!({"maxInnerConns": 1, "maxReuseTimes": 1_000_000})).unwrap();
    assert_eq!(reuse.max_reuse_times.get(), u16::MAX);

    let legacy = json!({"enabled": true, "concurrency": 200});
    for (multiplex, want, warns) in [
        (json!({"maxInnerConns": 4}), Some(4), true),
        (json!({}), None, true),
        (Value::Null, Some(200), false),
    ] {
        let parsed = parse(multiplex.clone(), legacy.clone());
        let got = parsed.config.outbounds[0].mux.as_ref();
        assert_eq!(got.map(|mux| mux.concurrency), want, "{multiplex}");
        let warned = parsed
            .diagnostics
            .iter()
            .any(|d| d.path.as_deref() == Some("$.outbounds[0].mux"));
        assert_eq!(warned, warns, "{multiplex}");
    }
}

#[test]
fn xhttp_only_allows_udp_mux_as_required_by_pinned_server() {
    for concurrency in [None, Some(0), Some(8), Some(-1)] {
        let mut config = profile(json!({"enabled":true,"xudpConcurrency":8}));
        if let Some(n) = concurrency {
            config["outbounds"][0]["mux"]["concurrency"] = json!(n);
        }
        config["outbounds"][0]["streamSettings"] =
            json!({"network":"xhttp","xhttpSettings":{"path":"/test","mode":"stream-one"}});
        let result = parse_xray_json(&config.to_string());
        if concurrency == Some(-1) {
            assert!(result.is_ok());
        } else {
            assert!(result
                .unwrap_err()
                .diagnostics
                .iter()
                .any(|d| d.path.as_deref() == Some("$.outbounds[0].mux.concurrency")));
        }
    }
}

fn vless_profile(flow: &str, mux: Value) -> Value {
    let mut config: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/vless_reality_vision.json"
    ))
    .unwrap();
    config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"] = json!(flow);
    config["outbounds"][0]["mux"] = mux;
    config
}

fn concurrency_rejected(config: &Value) -> bool {
    parse_xray_json(&config.to_string())
        .unwrap_err()
        .diagnostics
        .iter()
        .any(|d| d.path.as_deref() == Some("$.outbounds[0].mux.concurrency"))
}

#[test]
fn vless_mux_follows_the_shared_pool_settings() {
    let config = parse_xray_json(&vless_profile("", json!({"enabled":true})).to_string())
        .unwrap()
        .config;
    let mux = config.outbounds[0].mux.as_ref().unwrap();
    assert_eq!(mux.concurrency, 128);
    assert_eq!(mux.xudp_concurrency, 0);
    assert_eq!(mux.udp443, MuxUdp443::Reject);
    let mux = json!({"enabled":true,"concurrency":4,"xudpConcurrency":-1,"xudpProxyUDP443":"skip"});
    let config = parse_xray_json(&vless_profile("", mux).to_string())
        .unwrap()
        .config;
    let mux = config.outbounds[0].mux.as_ref().unwrap();
    assert_eq!((mux.concurrency, mux.xudp_concurrency), (128, -1));
    assert_eq!(mux.udp443, MuxUdp443::Skip);
}

#[test]
fn vless_vision_only_allows_udp_mux_as_required_by_pinned_server() {
    for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
        for concurrency in [None, Some(0), Some(8), Some(-1)] {
            let mut mux = json!({"enabled":true,"xudpConcurrency":8,"xudpProxyUDP443":"allow"});
            if let Some(n) = concurrency {
                mux["concurrency"] = json!(n);
            }
            let config = vless_profile(flow, mux);
            if concurrency == Some(-1) {
                let parsed = parse_xray_json(&config.to_string()).unwrap().config;
                let mux = parsed.outbounds[0].mux.as_ref().unwrap();
                assert_eq!((mux.concurrency, mux.xudp_concurrency), (-1, 8));
            } else {
                assert!(concurrency_rejected(&config), "{flow} {concurrency:?}");
            }
        }
        // A disabled Mux object is ignored, as in Xray.
        let disabled = vless_profile(flow, json!({"enabled":false,"concurrency":8}));
        assert!(parse_xray_json(&disabled.to_string()).is_ok());
    }
}

#[test]
fn vless_mux_keeps_the_xhttp_udp_only_rule() {
    for concurrency in [8, -1] {
        let mut config = vless_profile("", json!({"enabled":true,"concurrency":concurrency}));
        config["outbounds"][0]["streamSettings"] = json!({"network":"xhttp","security":"tls","tlsSettings":{"serverName":"server.example"},"xhttpSettings":{"path":"/test","mode":"stream-one"}});
        if concurrency < 0 {
            assert!(parse_xray_json(&config.to_string()).is_ok());
        } else {
            assert!(concurrency_rejected(&config));
        }
    }
}

/// Every case of the corpus gets Xray-core's verdict, except the
/// deliberate differences, which get theirs. scripts/check-xray-verdicts.sh
/// rechecks the recorded verdicts against the pinned Xray-core.
#[test]
fn config_verdicts_match_xray_core() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/mux/config-verdicts.json"
    ))
    .unwrap();
    let mut mismatches = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let raw = json!({"outbounds": [case["outbound"].clone()]}).to_string();
        let parsed = parse_xray_json(&raw);
        let expected_ok = match case.get("ours").and_then(Value::as_str) {
            Some(ours) => ours == "ok",
            None => case["xray"] == "ok",
        };
        if parsed.is_ok() != expected_ok {
            let detail = parsed
                .err()
                .map(|e| format!("{:?}", e.diagnostics))
                .unwrap_or_default();
            mismatches.push(format!(
                "{}: expected {}: {detail}",
                case["name"], case["xray"]
            ));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
