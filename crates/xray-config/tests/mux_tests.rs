use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity, MuxUdp443};

fn profile(mux: Value) -> Value {
    let mut config: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/configs/vmess.json")).unwrap();
    config["outbounds"][0]["settings"]["multiplex"] = mux;
    config
}

fn warnings(config: &Value) -> Vec<String> {
    let parsed = parse_xray_json(&config.to_string()).expect("config parses");
    parsed
        .diagnostics
        .into_iter()
        .filter(|d| d.severity == DiagnosticSeverity::Warning)
        .filter_map(|d| d.path)
        .collect()
}

#[test]
fn embedded_multiplex_uses_exact_v261222_values() {
    let config = parse_xray_json(&profile(json!({"maxInnerConns": 4})).to_string())
        .unwrap()
        .config;
    let mux = config.outbounds[0].mux.as_ref().unwrap();
    assert_eq!(mux.concurrency, 4);
    assert_eq!(mux.xudp_concurrency, 0);
    assert_eq!(mux.max_reuse_times, 1024);
    assert_eq!(mux.xudp_max_reuse_times, 1024);
    for (mux, expected) in [
        (
            json!({"maxInnerConns": 8, "xudpMaxInnerConns": 2}),
            (8, 2, MuxUdp443::Reject),
        ),
        (
            json!({"maxInnerConns": 129, "xudpMaxInnerConns": 5, "xudpProxyUDP443": "allow"}),
            (129, 5, MuxUdp443::Allow),
        ),
        (
            json!({"xudpMaxInnerConns": 3, "xudpProxyUDP443": "skip"}),
            (0, 3, MuxUdp443::Skip),
        ),
    ] {
        let parsed = parse_xray_json(&profile(mux).to_string()).unwrap().config;
        let got = parsed.outbounds[0].mux.as_ref().unwrap();
        assert_eq!(
            (got.concurrency, got.xudp_concurrency, got.udp443),
            expected
        );
    }
    for disabled in [
        json!({}),
        json!({"maxInnerConns": 0, "xudpMaxInnerConns": 0}),
        Value::Null,
    ] {
        let parsed = parse_xray_json(&profile(disabled).to_string())
            .unwrap()
            .config;
        assert!(parsed.outbounds[0].mux.is_none());
    }
}

#[test]
fn root_mux_is_ignored_with_warning_and_matches_absence() {
    let mut base: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/configs/vmess.json")).unwrap();
    let without = parse_xray_json(&base.to_string()).unwrap();
    for value in [
        json!(42),
        json!(null),
        json!({"enabled": true, "concurrency": 8}),
        json!([]),
    ] {
        base["outbounds"][0]["mux"] = value.clone();
        let with = parse_xray_json(&base.to_string()).unwrap();
        assert_eq!(with.config, without.config, "{value}");
        assert!(with.config.outbounds[0].mux.is_none(), "{value}");
        assert_eq!(warnings(&base), ["$.outbounds[0].mux"], "{value}");
    }
    // A real settings.multiplex is unaffected by an ignored root mux.
    base["outbounds"][0]["mux"] = json!(42);
    base["outbounds"][0]["settings"]["multiplex"] = json!({"maxInnerConns": 4});
    let parsed = parse_xray_json(&base.to_string()).unwrap();
    let mux = parsed.config.outbounds[0].mux.as_ref().unwrap();
    assert_eq!(mux.concurrency, 4);
    assert_eq!(warnings(&base), ["$.outbounds[0].mux"]);
}

#[test]
fn multiplex_type_limits_fail_with_settings_paths() {
    for (key, value) in [
        ("maxInnerConns", json!(-1)),
        ("maxInnerConns", json!(32768)),
        ("maxInnerConns", json!("8")),
        ("xudpMaxInnerConns", json!(-1)),
        ("maxReuseTimes", json!(-1)),
        ("xudpMaxReuseTimes", json!(-1)),
        ("xudpProxyUDP443", json!(true)),
        ("xudpProxyUDP443", json!("unknown")),
    ] {
        let mut mux = json!({"maxInnerConns": 4});
        mux[key] = value;
        let error = parse_xray_json(&profile(mux).to_string()).unwrap_err();
        assert!(
            error.diagnostics.iter().any(|d| d.path.as_deref()
                == Some(format!("$.outbounds[0].settings.multiplex.{key}").as_str())),
            "{key}"
        );
    }
    let mut config: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/configs/vmess.json")).unwrap();
    config["outbounds"][0]["settings"]["multiplex"] = json!([]);
    assert!(parse_xray_json(&config.to_string()).is_err());
}

#[test]
fn xhttp_accepts_tcp_and_udp_multiplex() {
    for multiplex in [
        json!({"maxInnerConns": 4}),
        json!({"xudpMaxInnerConns": 8}),
        json!({"maxInnerConns": 4, "xudpMaxInnerConns": 8}),
    ] {
        let mut config = profile(multiplex);
        config["outbounds"][0]["streamSettings"] =
            json!({"network":"xhttp","xhttpSettings":{"path":"/test","mode":"stream-one"}});
        assert!(parse_xray_json(&config.to_string()).is_ok());
    }
}

fn vless_profile(flow: &str, multiplex: Value) -> Value {
    let mut config: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/vless_reality_vision.json"
    ))
    .unwrap();
    config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"] = json!(flow);
    config["outbounds"][0]["settings"]["multiplex"] = multiplex;
    config
}

#[test]
fn vless_embedded_multiplex_and_vision_xhttp_acceptance() {
    for flow in ["", "xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
        for multiplex in [
            json!({"maxInnerConns": 4}),
            json!({"xudpMaxInnerConns": 8, "xudpProxyUDP443": "allow"}),
        ] {
            let mut config = vless_profile(flow, multiplex);
            assert!(parse_xray_json(&config.to_string()).is_ok());
            config["outbounds"][0]["streamSettings"] = json!({
                "network":"xhttp","security":"tls",
                "tlsSettings":{"serverName":"server.example"},
                "xhttpSettings":{"path":"/test","mode":"stream-one"}
            });
            assert!(parse_xray_json(&config.to_string()).is_ok());
        }
    }
}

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
            mismatches.push(format!(
                "{}: expected {}, got {:?}",
                case["name"],
                expected_ok,
                parsed.err().map(|e| e.diagnostics)
            ));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
