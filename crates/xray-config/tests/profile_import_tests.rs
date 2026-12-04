use serde_json::{json, Value};
use xray_config::profile_import::{
    import_profile, import_request, ImportError, ProfileFormat, MAX_REQUEST_BYTES, MAX_TEXT_BYTES,
};

const WG: &str = include_str!("../../../tests/fixtures/profile-import/wireguard.conf");
const HY: &str = include_str!("../../../tests/fixtures/profile-import/hysteria2.txt");

#[test]
fn hysteria_imports_salamander_and_bounded_port_lists_without_dropping_options() {
    for authority in ["server.example:443", "[2001:db8::1]:443"] {
        let text = format!("hy2://auth@{authority}?obfs=Salamander&obfs-password=test%2Bpass&mport=443%2C8443-8445");
        let imported = import_profile(ProfileFormat::Hysteria2, &text, None, &[]).unwrap();
        let config: serde_json::Value = serde_json::from_str(&imported.config_json).unwrap();
        let mask = &config["outbounds"][0]["streamSettings"]["finalmask"];
        // Salamander first: Xray-core dials only an outermost, last udphop.
        assert_eq!(mask["udp"][0]["settings"]["password"], "test+pass");
        assert_eq!(mask["udp"][1]["type"], "udphop");
        assert_eq!(
            mask["udp"][1]["settings"]["mode"],
            "intervalLocal,intervalRemote"
        );
        assert_eq!(mask["udp"][1]["settings"]["remotePorts"], "443,8443-8445");
        assert!(!format!("{imported:?}").contains("test+pass"));
    }
    for authority in ["server.example:443-445", "[2001:db8::1]:443-445"] {
        let imported = import_profile(
            ProfileFormat::Hysteria2,
            &format!("hy2://auth@{authority}"),
            None,
            &[],
        )
        .unwrap();
        let config: serde_json::Value = serde_json::from_str(&imported.config_json).unwrap();
        assert_eq!(config["outbounds"][0]["settings"]["port"], 443);
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]
                ["remotePorts"],
            "443-445"
        );
    }
    for suffix in [
        "?obfs=salamander",
        "?obfs-password=secret",
        "?obfs=gecko&obfs-password=abc",
        "?obfs=plain&obfs-password=secret",
        "?obfs=salamander&obfs-password=abc",
        "?mport=0",
        "?mport=1-65535,1",
        "?mport=443&mport=8443",
        "?obfs=salamander&obfs=salamander&obfs-password=secret",
    ] {
        let err = import_profile(
            ProfileFormat::Hysteria2,
            &format!("hy2://auth@server.example{suffix}"),
            None,
            &[],
        )
        .unwrap_err();
        assert!(!format!("{err:?}").contains("secret"));
    }
    assert!(import_profile(
        ProfileFormat::Hysteria2,
        "hy2://auth@server.example:443-444?mport=8443",
        None,
        &[]
    )
    .is_err());
}
#[test]
fn hysteria_gecko_links_pad_to_hysterias_default_sizes() {
    let imported = import_profile(
        ProfileFormat::Hysteria2,
        "hy2://auth@server.example?obfs=Gecko&obfs-password=test%2Bpass",
        None,
        &[],
    )
    .unwrap();
    let config: Value = serde_json::from_str(&imported.config_json).unwrap();
    assert_eq!(
        config["outbounds"][0]["streamSettings"]["finalmask"]["udp"],
        json!([{"type":"salamander","settings":{"password":"test+pass","packetSize":"512-1200"}}])
    );
    assert!(!format!("{imported:?}").contains("test+pass"));
}
/// Percent-encodes a finalmask as Remnawave's `encodeURIComponent` does.
fn fm(mask: &Value) -> String {
    mask.to_string()
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
/// Remnawave writes the host's finalmask as `fm` and, for Hysteria's own
/// client, its Salamander entry again as `obfs`. The mask lands once; `obfs`
/// must describe the same entry.
#[test]
fn hysteria_fm_carries_the_finalmask_and_must_agree_with_obfs() {
    let salamander = json!({"type":"salamander","settings":{"password":"test+pass"}});
    let noise = json!({"type":"noise","settings":{"noise":[{"rand":"10-20"}]}});
    let mask = json!({"udp":[salamander, noise]});
    let finalmask = |query: &str| {
        config(
            ProfileFormat::Hysteria2,
            &format!("hysteria2://secret@server.example:443/?{query}"),
        )["outbounds"][0]["streamSettings"]["finalmask"]
            .clone()
    };
    // No quicParams of its own: the profile dials with ChromeParrot, as an
    // Xray-core client does.
    let expected = json!({"udp":[salamander, noise]});
    assert_eq!(finalmask(&format!("fm={}", fm(&mask))), expected);
    assert_eq!(
        finalmask(&format!(
            "obfs=salamander&obfs-password=test%2Bpass&sni=tls.example&fm={}",
            fm(&mask)
        )),
        expected
    );
    // Port hopping from the link joins the mask; its quicParams are kept.
    let quic = json!({"quicParams":{"brutalUp":"50 mbps"},"udp":[salamander]});
    assert_eq!(
        finalmask(&format!("mport=443%2C8443&fm={}", fm(&quic))),
        json!({"quicParams":{"brutalUp":"50 mbps"},"udp":[
            salamander,
            {"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"443,8443"}}]})
    );
    assert_eq!(finalmask("fm="), json!({"udp":[]}));
    // A link that turns ChromeParrot off keeps it off.
    let off = json!({"quicParams":{"disableChromeParrot":true},"udp":[]});
    assert_eq!(finalmask(&format!("fm={}", fm(&off))), off);
    let gecko = json!({"udp":[{"type":"salamander","settings":{"password":"test+pass","packetSize":"100-900"}}]});
    assert_eq!(
        finalmask(&format!(
            "obfs=gecko&obfs-password=test%2Bpass&fm={}",
            fm(&gecko)
        ))["udp"],
        gecko["udp"]
    );

    let error = |query: String| {
        import_profile(
            ProfileFormat::Hysteria2,
            &format!("hy2://secret@server.example?{query}"),
            None,
            &[],
        )
        .unwrap_err()
    };
    // `obfs` naming another mask, or none in `fm`, would connect Hysteria's
    // client and Xray's differently.
    for (obfs, mask) in [
        ("obfs=salamander&obfs-password=other-pass", &mask),
        (
            "obfs=salamander&obfs-password=test%2Bpass",
            &json!({"udp":[noise]}),
        ),
        ("obfs=salamander&obfs-password=test%2Bpass", &json!({})),
        ("obfs=gecko&obfs-password=test%2Bpass", &mask),
        ("obfs=salamander&obfs-password=test%2Bpass", &gecko),
    ] {
        assert_eq!(
            error(format!("{obfs}&fm={}", fm(mask))),
            ImportError::UnsupportedParameter("obfs"),
            "{obfs} {mask}"
        );
    }
    for text in ["%5B%5D", "%7B", "true"] {
        assert_eq!(error(format!("fm={text}")), ImportError::Syntax, "{text}");
    }
    assert_eq!(error("fm=%7B%7D&fm=%7B%7D".into()), ImportError::Duplicate);
    for mask in [
        json!({"udp":{}}),
        json!({"udp":[{"type":"salamander","settings":{"password":"abc"}}]}),
        json!({"udp":[{"type":"wireguard","settings":{}}]}),
        json!({"quicParams":{"disableChromeParrot":"false"}}),
        json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"1-2"}}]}),
        json!({"udp":[{"type":"udphop","settings":{"remotePorts":"443-445"}}]}),
    ] {
        let fm = fm(&mask);
        assert_eq!(
            error(format!("fm={fm}")),
            ImportError::UnsupportedParameter("fm"),
            "{mask}"
        );
        if mask["udp"][0]["type"] == "udphop" {
            // Two hopping masks are refused rather than one dropped.
            assert_eq!(
                error(format!("mport=443-445&fm={fm}")),
                ImportError::UnsupportedParameter("fm")
            );
        }
    }
}
fn config(format: ProfileFormat, text: &str) -> Value {
    serde_json::from_str(&import_profile(format, text, None, &[]).unwrap().config_json).unwrap()
}
#[test]
fn hysteria_credentials_utf8_and_tls_are_preserved() {
    let profile = import_profile(ProfileFormat::Hysteria2, HY, None, &[]).unwrap();
    assert_eq!(profile.name, "Test ✓");
    assert_eq!(profile.server_address, "Server.Example.");
    let root: Value = serde_json::from_str(&profile.config_json).unwrap();
    assert_eq!(
        root["outbounds"][0]["settings"],
        json!({"version":2,"address":"Server.Example.","port":8443})
    );
    let stream = &root["outbounds"][0]["streamSettings"];
    assert_eq!(stream["hysteriaSettings"]["auth"], "user:p@ss:+✓");
    assert_eq!(
        stream["tlsSettings"],
        json!({"serverName":"tls.example","alpn":["h3"]})
    );
    assert_eq!(root["dns"]["fakeIp"]["enabled"], true);
    assert_eq!(root["inbounds"][0]["protocol"], "tun");
    assert!(root["inbounds"][0].get("sniffing").is_none());
    let serialized: Value = serde_json::from_str(&profile.to_json().unwrap()).unwrap();
    assert_eq!(serialized["schemaVersion"], 1);
    assert_eq!(serialized["configJSON"], profile.config_json.as_str());
    assert!(!format!("{profile:?}").contains("user"));
}
#[test]
fn hysteria_alias_default_port_ipv6_literal_plus_and_dns_override() {
    for scheme in ["hy2", "hysteria2", "HYSTERIA2"] {
        let p = import_profile(
            ProfileFormat::Hysteria2,
            &format!("{scheme}://auth+plus@[2001:db8::7]"),
            Some("Named"),
            &["192.0.2.53".into()],
        )
        .unwrap();
        let root: Value = serde_json::from_str(&p.config_json).unwrap();
        assert_eq!(p.name, "Named");
        assert_eq!(p.server_address, "2001:db8::7");
        assert_eq!(root["outbounds"][0]["settings"]["port"], 443);
        assert_eq!(
            root["outbounds"][0]["streamSettings"]["hysteriaSettings"]["auth"],
            "auth+plus"
        );
        assert_eq!(root["dns"], json!({"servers":["192.0.2.53"]}));
    }
}
#[test]
fn hysteria_rejects_unsupported_or_ambiguous_links_with_redacted_errors() {
    for text in [
        "hy2://secret@server.example?insecure=1",
        "hy2://secret@server.example?obfs=salamander",
        "hy2://secret@server.example?pinSHA256=secret",
        "hy2://secret@server.example?pinSHA256=00ff&insecure=1",
        "hy2://secret@server.example?pinSHA256=&insecure=1",
        "hy2://secret@server.example?pinSHA256=%2C&insecure=1",
        "hy2://secret@server.example?insecure=true",
        "hy2://secret@server.example?insecure=yes",
        "hy2://secret@server.example?insecure=1&insecure=0",
        "hy2://secret@server.example?ech=secret",
        "hy2://secret@server.example?upmbps=10",
        "hy2://secret@server.example?sni=x&s%6ei=y",
        "hy2://secret@server.example?insecure=0&insecure=0",
        "hy2://secret@server.example:443,0",
        "hy2://secret@server.example/path",
        "hy2://secret@server.example?auth=other",
        "hy2://secret%@server.example",
        "hy2://secret%FF@server.example",
        "hy2://secret%00@server.example",
        "hy2://secret%0A@server.example",
        "hy2://secret@server.example:0",
        "hy2://secret@server.example:65536",
        "hy2://secret@2001:db8::7",
        "hy2://secret@[fe80::1%1]:443",
        "hy2://secret@@server.example",
        "hy2://server.example",
        "hysteria://secret@server.example",
        "hy2://secret@server.example#one#two",
    ] {
        let error = import_profile(ProfileFormat::Hysteria2, text, None, &[]).unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains(text));
    }
}
/// Self-signed Hysteria servers are shared with a certificate pin. It maps to
/// Xray's pinnedPeerCertSha256 in both clients' spellings; `insecure=1` is
/// accepted only when a pin still checks the certificate.
#[test]
fn hysteria_pin_sha256_maps_to_pinned_peer_cert() {
    const COLONS: &str = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
    const COMPACT: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    let dashes = COLONS.replace(':', "-");
    for (query, pinned) in [
        (format!("pinSHA256={COLONS}"), COLONS.to_owned()),
        (
            format!("pinSHA256={COMPACT}&insecure=1"),
            COMPACT.to_owned(),
        ),
        (
            format!("insecure=0&pinSHA256={dashes}"),
            COLONS.replace(':', ""),
        ),
        (
            format!("insecure=True&pinSHA256={COMPACT}"),
            COMPACT.to_owned(),
        ),
        (
            format!("pinSHA256={COLONS}%2C{COMPACT}"),
            format!("{COLONS},{COMPACT}"),
        ),
    ] {
        let root = config(
            ProfileFormat::Hysteria2,
            &format!("hy2://secret@server.example?sni=tls.example&{query}"),
        );
        assert_eq!(
            root["outbounds"][0]["streamSettings"]["tlsSettings"],
            json!({"serverName":"tls.example","alpn":["h3"],"pinnedPeerCertSha256":pinned}),
            "{query}"
        );
    }
    // An empty pin is no pin, as in Hysteria's client, and `insecure` takes
    // Go's ParseBool spellings.
    for link in [
        "hy2://secret@server.example?pinSHA256=",
        "hy2://secret@server.example?insecure=false",
    ] {
        let root = config(ProfileFormat::Hysteria2, link);
        assert!(
            root["outbounds"][0]["streamSettings"]["tlsSettings"]
                .get("pinnedPeerCertSha256")
                .is_none(),
            "{link}"
        );
    }
    assert_eq!(
        import_profile(
            ProfileFormat::Hysteria2,
            "hy2://secret@server.example?insecure=1",
            None,
            &[]
        )
        .unwrap_err(),
        ImportError::Unsupported
    );
}
#[test]
fn wireguard_keeps_multi_peer_psk_and_split_routes() {
    let root = config(ProfileFormat::Wireguard, WG);
    assert_eq!(root["outbounds"][0]["protocol"], "freedom");
    let settings = &root["outbounds"][1]["settings"];
    assert_eq!(settings["address"], json!(["10.44.0.2/32", "fd44::2/128"]));
    assert_eq!(settings["peers"][0]["endpoint"], "First.Example.:51820");
    assert_eq!(settings["peers"][1]["endpoint"], "[2001:db8::7]:51821");
    assert_eq!(settings["peers"][0]["keepAlive"], 25);
    assert_eq!(
        settings["peers"][0]["preSharedKey"],
        "ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQ="
    );
    assert_eq!(
        root["dns"],
        json!({"servers":["192.0.2.53","2001:db8::53"]})
    );
    assert_eq!(root["routing"]["domainStrategy"], "IPOnDemand");
    assert_eq!(
        root["routing"]["rules"][0]["ip"],
        json!([
            "198.51.100.0/24",
            "2001:db8:a::/64",
            "198.51.100.7/32",
            "2001:db8:a::7/128"
        ])
    );
    assert_eq!(root["routing"]["rules"][0]["outboundTag"], "proxy");
    // DNS outside AllowedIPs resolves outside the tunnel, as wg-quick sends it.
    // The parser warns about that, and import still accepts the profile.
    let parsed = xray_config::parse_xray_json(&root.to_string()).unwrap();
    assert_eq!(parsed.diagnostics.len(), 1, "{:?}", parsed.diagnostics);
    assert_eq!(
        parsed.diagnostics[0].path.as_deref(),
        Some("$.outbounds[1].settings.remoteDNS")
    );
}
#[test]
fn wireguard_repeated_lists_comments_crlf_and_case_are_supported() {
    let text = WG
        .replace(
            "Address = 10.44.0.2/32, fd44::2/128",
            "address = 10.44.0.2/32\nAddress=fd44::2/128 # comment",
        )
        .replace("PersistentKeepalive = 25", "PersistentKeepalive=off")
        .replace('\n', "\r\n");
    let root = config(ProfileFormat::Wireguard, &text);
    assert_eq!(
        root["outbounds"][1]["settings"]["address"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(root["outbounds"][1]["settings"]["peers"][0]["keepAlive"], 0);
}
#[test]
fn wireguard_requires_explicit_dns_and_never_inserts_a_public_resolver() {
    let text = WG.replace("DNS = 192.0.2.53, 2001:db8::53\n", "");
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, &text, None, &[]).unwrap_err(),
        ImportError::Dns
    );
    let p = import_profile(
        ProfileFormat::Wireguard,
        &text,
        None,
        &["192.0.2.54".into()],
    )
    .unwrap();
    assert!(p.config_json.contains("192.0.2.54"));
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, WG, None, &["192.0.2.54".into()]).unwrap_err(),
        ImportError::Duplicate
    );
    for dns in [
        "search.example",
        "198.18.0.1",
        "fd00:7872::2",
        "0.0.0.0",
        "224.0.0.1",
    ] {
        assert_eq!(
            import_profile(ProfileFormat::Wireguard, &text, None, &[dns.into()]).unwrap_err(),
            ImportError::Dns
        );
    }
}
#[test]
fn wireguard_rejects_hooks_extensions_duplicate_scalars_and_invalid_peers() {
    for field in [
        "PreUp=secret",
        "PostUp=secret",
        "PreDown=secret",
        "PostDown=secret",
        "Table=off",
        "SaveConfig=true",
        "ListenPort=1234",
        "FwMark=42",
        "Jc=4",
        "PrivateKey=secret",
        "DNS=search.example",
    ] {
        let text = WG.replace("[Interface]", &format!("[Interface]\n{field}"));
        let err = import_profile(ProfileFormat::Wireguard, &text, None, &[]).unwrap_err();
        assert!(!err.to_string().contains("secret"));
    }
    for text in [
        WG.replace("MTU = 1420", "MTU=1500"),
        WG.replace("PublicKey =", "Unknown ="),
        WG.replace("AllowedIPs =", "NotAllowedIPs ="),
        WG.replace("[Peer]", "[Other]"),
        WG.replace("198.51.100.0/24", "::ffff:198.51.100.0/120"),
        WG.replace(
            "Endpoint = First.Example.:51820",
            "Endpoint=[fe80::1%1]:51820",
        ),
        WG.replace("PersistentKeepalive = 25", "PersistentKeepalive=65536"),
    ] {
        assert!(import_profile(ProfileFormat::Wireguard, &text, None, &[]).is_err());
    }
}
/// Xray-core's `reserved` is one value for the outbound. A `Reserved` line
/// under [Interface] or [Peer] carries it, as decimal bytes or base64.
#[test]
fn wireguard_reserved_lines_become_the_outbound_reserved() {
    for (text, expected) in [
        (
            WG.replace("MTU = 1420", "MTU = 1420\nReserved = 1, 2, 3"),
            json!([1, 2, 3]),
        ),
        (
            WG.replace("MTU = 1420", "MTU = 1420\nreserved=[209,98,59]"),
            json!([209, 98, 59]),
        ),
        (
            WG.replace(
                "PersistentKeepalive = 25",
                "PersistentKeepalive = 25\nReserved = AQID",
            ),
            json!([1, 2, 3]),
        ),
        (
            WG.replace(
                "PersistentKeepalive = 25",
                "PersistentKeepalive = 25\nReserved = 1,2,3",
            )
            .replace(
                "AllowedIPs = 198.51.100.7/32",
                "Reserved = AQID\nAllowedIPs = 198.51.100.7/32",
            ),
            json!([1, 2, 3]),
        ),
        (
            WG.replace("MTU = 1420", "MTU = 1420\nReserved = 0,0,0"),
            json!([0, 0, 0]),
        ),
    ] {
        let root = config(ProfileFormat::Wireguard, &text);
        assert_eq!(
            root["outbounds"][1]["settings"]["reserved"], expected,
            "{text}"
        );
        let parsed = xray_config::parse_xray_json(&root.to_string()).unwrap();
        let xray_config::OutboundSettings::Wireguard(settings) =
            &parsed.config.outbounds[1].settings
        else {
            panic!()
        };
        let bytes: Vec<u8> = expected
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(
            settings.reserved,
            Some([bytes[0], bytes[1], bytes[2]]).filter(|b| *b != [0; 3])
        );
    }
    assert!(
        config(ProfileFormat::Wireguard, WG)["outbounds"][1]["settings"]
            .get("reserved")
            .is_none()
    );
    for value in [
        "1,2", "1,2,3,4", "256,0,0", "-1,0,0", "1,,3", "1.0,2,3", "AQ==", "AQIDBA==", "AQID=",
        "1 2 3", "",
    ] {
        let text = WG.replace("MTU = 1420", &format!("MTU = 1420\nReserved = {value}"));
        assert!(
            import_profile(ProfileFormat::Wireguard, &text, None, &[]).is_err(),
            "{value}"
        );
    }
    // One value for the outbound: peers that disagree are refused, and so
    // is a second line in one section.
    for text in [
        WG.replace("MTU = 1420", "MTU = 1420\nReserved = 1,2,3")
            .replace(
                "PersistentKeepalive = 25",
                "PersistentKeepalive = 25\nReserved = 1,2,4",
            ),
        WG.replace(
            "MTU = 1420",
            "MTU = 1420\nReserved = 1,2,3\nReserved = 1,2,3",
        ),
    ] {
        assert!(import_profile(ProfileFormat::Wireguard, &text, None, &[]).is_err());
    }
}
#[test]
fn import_request_limits_unknown_duplicate_fields_and_diagnostics_are_bounded() {
    let request = json!({"format":"hysteria2","text":HY,"name":"Imported"}).to_string();
    assert_eq!(import_request(&request).unwrap().name, "Imported");
    for text in [
        r#"{"format":"hysteria2","format":"wireguard","text":"secret"}"#,
        r#"{"format":"hysteria2","text":"secret","secret":"secret"}"#,
        r#"{"format":"other-secret","text":"secret"}"#,
    ] {
        assert_eq!(import_request(text).unwrap_err(), ImportError::Request);
    }
    assert_eq!(
        import_request(&" ".repeat(MAX_REQUEST_BYTES + 1)).unwrap_err(),
        ImportError::TooLarge
    );
    assert_eq!(
        import_profile(
            ProfileFormat::Wireguard,
            &"x".repeat(MAX_TEXT_BYTES + 1),
            None,
            &[]
        )
        .unwrap_err(),
        ImportError::TooLarge
    );
    for name in ["", "line\nbreak", &"x".repeat(129)] {
        assert_eq!(
            import_profile(ProfileFormat::Hysteria2, HY, Some(name), &[]).unwrap_err(),
            ImportError::Name
        );
    }
}

#[test]
fn names_reject_bidi_overrides_but_keep_direction_marks() {
    for name in [
        "\u{202E}evil",
        "a\u{202A}b",
        "\u{2066}x\u{2069}",
        "\u{2068}x",
    ] {
        assert_eq!(
            import_profile(ProfileFormat::Hysteria2, HY, Some(name), &[]).unwrap_err(),
            ImportError::Name,
            "{name:?}"
        );
    }
    // The same rule applies to a name taken from the link fragment.
    assert_eq!(
        import_profile(
            ProfileFormat::Http,
            "http://proxy.example#%E2%80%AEevil",
            None,
            &[]
        )
        .unwrap_err(),
        ImportError::Name
    );
    for name in ["שרת\u{200F}", "خادم\u{061C}", "\u{200E}Office"] {
        assert_eq!(
            import_profile(ProfileFormat::Hysteria2, HY, Some(name), &[])
                .unwrap()
                .name,
            name
        );
    }
}

#[test]
fn wireguard_peer_prefix_address_and_dns_budgets_fail_before_output() {
    let (interface, first_peer) = WG.split_once("[Peer]").unwrap();
    let first_peer = first_peer.split("[Peer]").next().unwrap();
    let nine_peers = format!("{interface}{}", format!("[Peer]{first_peer}").repeat(9));
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, &nine_peers, None, &[]).unwrap_err(),
        ImportError::TooLarge
    );
    let prefixes = std::iter::repeat_n("198.51.100.0/24", 257)
        .collect::<Vec<_>>()
        .join(",");
    let too_many = WG.replace("198.51.100.0/24, 2001:db8:a::/64", &prefixes);
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, &too_many, None, &[]).unwrap_err(),
        ImportError::TooLarge
    );
    let addresses = WG.replace("Address =", "Address = 10.1.0.2/32, ");
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, &addresses, None, &[]).unwrap_err(),
        ImportError::TooLarge
    );
    let dns = WG.replace(
        "DNS = 192.0.2.53, 2001:db8::53",
        &format!("DNS = {}", ["192.0.2.53"; 9].join(",")),
    );
    assert_eq!(
        import_profile(ProfileFormat::Wireguard, &dns, None, &[]).unwrap_err(),
        ImportError::TooLarge
    );
}

#[test]
fn wireguard_file_keys_require_standard_padded_base64_and_full_routes_are_preserved() {
    let secret = WG
        .lines()
        .find_map(|l| l.strip_prefix("PrivateKey = "))
        .unwrap();
    for invalid in [
        "42".repeat(32),
        secret.trim_end_matches('=').into(),
        "_".repeat(43) + "=",
    ] {
        assert!(import_profile(
            ProfileFormat::Wireguard,
            &WG.replace(secret, &invalid),
            None,
            &[]
        )
        .is_err());
    }
    let root = config(
        ProfileFormat::Wireguard,
        &WG.replace("198.51.100.0/24, 2001:db8:a::/64", "0.0.0.0/0, ::/0"),
    );
    assert_eq!(root["routing"]["rules"][0]["ip"][0], "0.0.0.0/0");
    assert_eq!(root["routing"]["rules"][0]["ip"][1], "::/0");
    assert!(root["inbounds"][0].get("sniffing").is_none());
}
