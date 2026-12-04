use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use xray_config::profile_import::{import_profile, ImportError, ProfileFormat};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
fn link() -> Value {
    json!({"v":"2","ps":"Test ✓","add":"vmess.example","port":"443","id":ID,"aid":"0","scy":"chacha20-poly1305","net":"ws","type":"none","host":"front.example","path":"/a+b","tls":"tls","sni":"tls.example","alpn":"http/1.1"})
}
#[test]
fn vmess_json_and_uri_dialects_preserve_credentials_and_transport() {
    let source = link().to_string();
    for text in [format!("vmess://{}", STANDARD.encode(&source)), format!("vmess://{}", URL_SAFE_NO_PAD.encode(&source)),
        format!("vmess://{ID}@vmess.example:443?encryption=chacha20-poly1305&type=ws&host=front.example&path=%2Fa+b&security=tls&sni=tls.example&alpn=http%2F1.1#Test%20%E2%9C%93")] {
        let profile = import_profile(ProfileFormat::Vmess, &text, None, &[]).unwrap();
        assert_eq!(profile.name, "Test ✓");
        assert_eq!(profile.server_address, "vmess.example");
        let root: Value = serde_json::from_str(&profile.config_json).unwrap();
        let outbound = &root["outbounds"][0];
        assert_eq!(outbound["settings"]["id"], ID);
        assert_eq!(outbound["settings"]["security"], "chacha20-poly1305");
        assert_eq!(outbound["streamSettings"]["wsSettings"]["path"], "/a+b");
        assert_eq!(outbound["streamSettings"]["tlsSettings"]["serverName"], "tls.example");
        assert!(!format!("{profile:?}").contains(ID));
    }
}
/// Old panels still write `aid=64` and `scy=none`; Xray-core v26.11.9 ignores
/// alterId and reads every security but its two AEAD ciphers as auto, so the
/// link imports and the JSON and link forms agree.
#[test]
fn vmess_links_take_legacy_alter_id_and_security_as_xray_core_reads_them() {
    for (aid, scy) in [
        (json!("64"), "none"),
        (json!(1), "zero"),
        (json!("0"), "AES-128-GCM"),
    ] {
        let mut source = link();
        source["aid"] = aid.clone();
        source["scy"] = json!(scy);
        let json_link = format!("vmess://{}", STANDARD.encode(source.to_string()));
        let uri = format!(
            "vmess://{ID}@vmess.example:443?scy={scy}&aid={}",
            aid.as_str().map_or_else(|| aid.to_string(), str::to_owned)
        );
        for text in [json_link, uri] {
            let profile = import_profile(ProfileFormat::Vmess, &text, None, &[])
                .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            let parsed = xray_config::parse_xray_json(&profile.config_json).unwrap();
            let xray_config::OutboundSettings::Vmess(vmess) = &parsed.config.outbounds[0].settings
            else {
                panic!("VMess")
            };
            let expected = if scy == "AES-128-GCM" {
                "aes-128-gcm"
            } else {
                "auto"
            };
            assert_eq!(vmess.security, expected, "{text}");
        }
    }
}
#[test]
fn vmess_links_take_a_text_id_as_xray_core_reads_it() {
    let mut source = link();
    source["id"] = json!("my-short-id");
    let text = format!("vmess://{}", STANDARD.encode(source.to_string()));
    let profile = import_profile(ProfileFormat::Vmess, &text, None, &[]).unwrap();
    let root: Value = serde_json::from_str(&profile.config_json).unwrap();
    assert_eq!(root["outbounds"][0]["settings"]["id"], "my-short-id");
    // 31 bytes names no id, in Xray-core or here.
    source["id"] = json!("1234567890123456789012345678901");
    let text = format!("vmess://{}", STANDARD.encode(source.to_string()));
    assert!(import_profile(ProfileFormat::Vmess, &text, None, &[]).is_err());
}
#[test]
fn vmess_ipv6_numeric_fields_grpc_and_fragment_override() {
    let mut source = link();
    for (k, v) in [
        ("add", json!("2001:db8::8")),
        ("port", json!(8443)),
        ("aid", json!(0)),
        ("net", json!("grpc")),
        ("type", json!("gun")),
        ("path", json!("service")),
        ("alpn", json!("h2")),
    ] {
        source[k] = v;
    }
    let profile = import_profile(
        ProfileFormat::Vmess,
        &format!("vmess://{}#Override", STANDARD.encode(source.to_string())),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(profile.name, "Override");
    let root: Value = serde_json::from_str(&profile.config_json).unwrap();
    assert_eq!(
        root["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
        "service"
    );
    let uri = format!("vmess://{ID}@[2001:db8::8]:8443?scy=aes-128-gcm&aid=0");
    assert_eq!(
        import_profile(ProfileFormat::Vmess, &uri, None, &[])
            .unwrap()
            .server_address,
        "2001:db8::8"
    );
}
#[test]
fn vmess_rejects_duplicate_aliases_legacy_auth_unsafe_tls_and_malformed_json() {
    let mut cases = vec![
        format!("vmess://{ID}@example.test?aid=0&alterId=0"),
        format!("vmess://{ID}@example.test?encryption=auto&scy=auto"),
        format!("vmess://{ID}@example.test?security=tls&allowInsecure=true"),
        format!("vmess://{ID}@example.test?type=tcp&host=ignored.example"),
        "vmess://%%%".into(),
        format!(
            "vmess://{}",
            STANDARD.encode(format!(r#"{{"id":"{ID}","id":"{ID}"}}"#))
        ),
    ];
    for (k, v) in [
        ("aid", json!("1.5")),
        ("aid", json!(-1)),
        ("v", json!("1")),
        ("type", json!("http")),
        ("unknown", json!("synthetic-secret")),
        ("id", json!({"nested":true})),
        ("port", json!(65536)),
    ] {
        let mut source = link();
        source[k] = v;
        cases.push(format!("vmess://{}", STANDARD.encode(source.to_string())));
    }
    for text in cases {
        let error = import_profile(ProfileFormat::Vmess, &text, None, &[]).unwrap_err();
        assert!(!format!("{error:?}").contains(ID));
        assert!(!format!("{error:?}").contains("synthetic-secret"));
    }
}
/// v2rayN keeps the gRPC mode in the JSON `type` field.
#[test]
fn vmess_json_grpc_mode_and_header_type_name_the_rejected_field() {
    let encode = |pairs: &[(&str, &str)]| {
        let mut source = link();
        for (k, v) in pairs {
            source[*k] = json!(v);
        }
        format!("vmess://{}", STANDARD.encode(source.to_string()))
    };
    let grpc = [("net", "grpc"), ("path", "service"), ("alpn", "h2")];
    let profile = import_profile(
        ProfileFormat::Vmess,
        &encode(&[grpc.as_slice(), &[("type", "multi")]].concat()),
        None,
        &[],
    )
    .unwrap();
    let root: Value = serde_json::from_str(&profile.config_json).unwrap();
    assert_eq!(
        root["outbounds"][0]["streamSettings"]["grpcSettings"]["multiMode"],
        true
    );
    assert_eq!(
        import_profile(
            ProfileFormat::Vmess,
            &encode(&[grpc.as_slice(), &[("type", "guna")]].concat()),
            None,
            &[]
        )
        .unwrap_err(),
        ImportError::UnsupportedParameter("mode")
    );
    assert_eq!(
        import_profile(
            ProfileFormat::Vmess,
            &encode(&[("net", "tcp"), ("type", "http")]),
            None,
            &[]
        )
        .unwrap_err(),
        ImportError::UnsupportedParameter("type")
    );
    let uri = format!("vmess://{ID}@example.test?type=grpc&serviceName=s&mode=multi&security=tls");
    let root: Value = serde_json::from_str(
        &import_profile(ProfileFormat::Vmess, &uri, None, &[])
            .unwrap()
            .config_json,
    )
    .unwrap();
    assert_eq!(
        root["outbounds"][0]["streamSettings"]["grpcSettings"]["multiMode"],
        true
    );
}
/// Panels such as V2Board write `fp` on every base64 JSON link, also with
/// `tls` empty. v2rayN builds TLS settings only for `tls` or `reality`, so
/// the TLS fields of a plain link are ignored rather than refused.
#[test]
fn vmess_json_ignores_tls_fields_without_tls() {
    for security in ["", "none"] {
        let mut source = link();
        for (k, v) in [
            ("port", "80"),
            ("scy", "auto"),
            ("tls", security),
            ("sni", "tls.example"),
            ("alpn", "h2,http/1.1"),
            ("fp", "chrome"),
        ] {
            source[k] = json!(v);
        }
        let text = format!("vmess://{}", STANDARD.encode(source.to_string()));
        let profile = import_profile(ProfileFormat::Vmess, &text, None, &[]).unwrap();
        let root: Value = serde_json::from_str(&profile.config_json).unwrap();
        let stream = &root["outbounds"][0]["streamSettings"];
        assert_eq!(stream["security"], "none");
        assert!(stream.get("tlsSettings").is_none());
        assert_eq!(stream["wsSettings"]["host"], "front.example");
    }
    let mut source = link();
    source["fp"] = json!("chrome");
    let text = format!("vmess://{}", STANDARD.encode(source.to_string()));
    let profile = import_profile(ProfileFormat::Vmess, &text, None, &[]).unwrap();
    let root: Value = serde_json::from_str(&profile.config_json).unwrap();
    let tls = &root["outbounds"][0]["streamSettings"]["tlsSettings"];
    assert_eq!(tls["serverName"], "tls.example");
    assert_eq!(tls["fingerprint"], "chrome");
    assert_eq!(tls["alpn"], json!(["http/1.1"]));
}
