use serde_json::{json, Value};
use xray_config::{parse_xray_json, OutboundSettings};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
fn profile(settings: Value) -> Value {
    json!({"outbounds":[{"protocol":"vmess","settings":settings}]})
}
fn user() -> Value {
    json!({"id":ID,"security":"auto","alterId":0,"level":65536,"experiments":"AuthenticatedLength|NoTerminationSignal"})
}
fn server() -> Value {
    let mut settings = user();
    settings["address"] = json!("example.test");
    settings["port"] = json!(443);
    settings
}

#[test]
fn flattened_and_legacy_vmess_preserve_options_level_and_redact_uuid() {
    let flat = parse_xray_json(&profile(server()).to_string()).unwrap();
    let legacy = parse_xray_json(
        &profile(json!({"vnext":[{"address":"example.test","port":443,"users":[user()]}]}))
            .to_string(),
    )
    .unwrap();
    assert_eq!(flat.config, legacy.config);
    let OutboundSettings::Vmess(settings) = &flat.config.outbounds[0].settings else {
        panic!("VMess")
    };
    assert_eq!(settings.level, 65536);
    assert!(settings.options.authenticated_length && settings.options.no_termination_signal);
    assert_eq!(
        settings.user_id.as_slice(),
        uuid::Uuid::parse_str(ID).unwrap().as_bytes()
    );
    assert!(!format!("{:?}", flat.config).contains(ID));
}

/// Xray-core v26.11.9's `VMessAccount.Build` lowercases security, keeps
/// aes-128-gcm and chacha20-poly1305 and reads anything else as auto; its
/// account has no alterId, so any value there is ignored.
#[test]
fn vmess_security_and_alter_id_follow_xray_core() {
    for (security, expected) in [
        (json!("AES-128-GCM"), "aes-128-gcm"),
        (json!("ChaCha20-Poly1305"), "chacha20-poly1305"),
        (json!("Auto"), "auto"),
        (json!("none"), "auto"),
        (json!("zero"), "auto"),
        (json!("aes-128-cfb"), "auto"),
        (json!(""), "auto"),
        (json!(null), "auto"),
    ] {
        for alter_id in [json!(0), json!(64), json!("0"), json!(-1)] {
            let mut settings = server();
            settings["security"] = security.clone();
            settings["alterId"] = alter_id.clone();
            let parsed = parse_xray_json(&profile(settings).to_string())
                .unwrap_or_else(|error| panic!("{security} {alter_id}: {error:?}"));
            let OutboundSettings::Vmess(vmess) = &parsed.config.outbounds[0].settings else {
                panic!("VMess")
            };
            assert_eq!(vmess.security, expected, "{security}");
            assert!(xray_proxy::vmess::Cipher::parse(&vmess.security).is_ok());
            assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        }
    }
}

#[test]
fn malformed_vmess_credentials_and_legacy_authentication_fail_closed() {
    let mut cases = vec![
        json!(null),
        json!({"vnext":[]}),
        json!({"vnext":[null]}),
        json!({"vnext":[{"address":"example.test","port":443,"users":[]}]}),
        json!({"vnext":[{"address":"example.test","port":443,"users":[user(),user()]}]}),
    ];
    // A vnext that is not an array fails even beside a flattened server,
    // whose address Xray-core reads instead of vnext.
    let mut mixed = server();
    mixed["vnext"] = json!("synthetic-secret");
    cases.push(mixed);
    for (key, value) in [
        // 31 bytes: too long for a text id, too short for a UUID.
        ("id", json!("synthetic-secret-id-of-31-bytes")),
        ("id", json!(format!("{{{ID}}}"))),
        ("id", json!(1)),
        ("security", json!(false)),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("level", json!(-1)),
        (
            "experiments",
            json!("AuthenticatedLength|AuthenticatedLength"),
        ),
        ("experiments", json!("unknown")),
        ("experiments", json!(true)),
        ("email", json!(7)),
        ("flow", json!("xtls-rprx-vision")),
        ("address", json!("bad\u{0}host")),
        ("extra", json!(true)),
    ] {
        let mut settings = server();
        settings[key] = value;
        cases.push(settings);
    }
    for settings in cases {
        let error = parse_xray_json(&profile(settings).to_string()).unwrap_err();
        let diagnostic = format!("{error:?}");
        assert!(!diagnostic.contains(ID) && !diagnostic.contains("synthetic-secret"));
    }
}
