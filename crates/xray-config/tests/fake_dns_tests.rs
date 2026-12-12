//! Xray-core's FakeDNS: a `fakedns` entry in `dns.servers`, with the pools of
//! root `fakeDns`, read as the core's `dns.fakeIp`.

use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity, DnsFakeIpConfig, IpCidr, ParsedConfig};

fn parse(raw: &Value) -> ParsedConfig {
    parse_xray_json(&raw.to_string()).unwrap_or_else(|error| panic!("{raw}: {error:?}"))
}

fn warnings(parsed: &ParsedConfig) -> Vec<(String, String)> {
    parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning)
        .map(|diagnostic| {
            (
                diagnostic.path.clone().unwrap_or_default(),
                diagnostic.message.clone(),
            )
        })
        .collect()
}

fn error_paths(raw: &Value) -> Vec<String> {
    parse_xray_json(&raw.to_string())
        .expect_err("config must be refused")
        .diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .filter_map(|diagnostic| diagnostic.path)
        .collect()
}

fn fake_ip(pool: &str, prefix: u8, pool_size: u32) -> DnsFakeIpConfig {
    DnsFakeIpConfig {
        enabled: true,
        ipv4_pool: IpCidr::new(pool.parse().unwrap(), prefix).unwrap(),
        pool_size,
        ttl: 60,
    }
}

fn profile(extra: Value) -> Value {
    let mut raw = json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun",
            "sniffing": {"enabled": true, "destOverride": ["fakedns", "http", "tls"]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    });
    for (key, value) in extra.as_object().unwrap() {
        raw[key] = value.clone();
    }
    raw
}

#[test]
fn fakedns_first_hands_out_xrays_automatic_pool_for_every_name() {
    let parsed = parse(&profile(
        json!({"dns": {"servers": ["fakedns", "192.0.2.53"]}}),
    ));
    assert_eq!(
        parsed.config.dns.fake_ip,
        Some(fake_ip("198.18.0.0", 15, 32_768))
    );
    // Destination lookups never ask `fakedns`.
    assert_eq!(parsed.config.dns.servers.len(), 1);
    assert!(warnings(&parsed).is_empty(), "{:?}", warnings(&parsed));

    // Xray-core's IPv4-only automatic pool is larger.
    let parsed = parse(&profile(json!({"dns": {
        "queryStrategy": "UseIPv4",
        "servers": [{"address": "FakeDNS"}, "192.0.2.53"]
    }})));
    assert_eq!(
        parsed.config.dns.fake_ip,
        Some(fake_ip("198.18.0.0", 15, 65_535))
    );
}

#[test]
fn root_fake_dns_pools_map_onto_the_fake_ip_pool() {
    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.19.0.0/16", "poolSize": 1000},
        "dns": {"servers": ["fakedns"]}
    })));
    assert_eq!(
        parsed.config.dns.fake_ip,
        Some(fake_ip("198.19.0.0", 16, 1000))
    );
    assert!(parsed.config.dns.servers.is_empty());

    // The array form, spelled as Go's case-insensitive decoding also takes
    // it: the first IPv4 pool is used, IPv6 pools are not.
    let parsed = parse(&profile(json!({
        "fakedns": [
            {"ipPool": "fc00::/18", "poolSize": 65535},
            {"ipPool": "198.18.0.0/15", "poolSize": 65535},
            {"ipPool": "198.20.0.0/16"}
        ],
        "dns": {"servers": ["fakedns", "192.0.2.53"]}
    })));
    assert_eq!(
        parsed.config.dns.fake_ip,
        Some(fake_ip("198.18.0.0", 15, 65_535))
    );
    let warnings = warnings(&parsed);
    assert!(
        warnings
            .iter()
            .any(|(path, message)| path == "$.fakedns[0]" && message.contains("IPv6 fake pool")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|(path, message)| path == "$.fakedns[2]" && message.contains("first IPv4")),
        "{warnings:?}"
    );

    // An absent or zero poolSize takes up to 65535 addresses.
    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.19.0.0/24", "poolSize": 0},
        "dns": {"servers": ["fakedns"]}
    })));
    assert_eq!(parsed.config.dns.fake_ip.unwrap().pool_size, 254);
}

#[test]
fn the_mapping_is_the_one_dns_fake_ip_spells_out() {
    let xray = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.19.0.0/16", "poolSize": 32768},
        "dns": {"servers": ["fakedns", "192.0.2.53"]}
    })));
    let native = parse(&profile(json!({"dns": {
        "fakeIp": {"enabled": true, "ipv4Pool": "198.19.0.0/16", "poolSize": 32768, "ttl": 60},
        "servers": ["192.0.2.53"]
    }})));
    assert_eq!(xray.config.dns, native.config.dns);
}

/// The positions of the split's `fakedns` entries, and how many other
/// servers there are.
fn split_positions(parsed: &ParsedConfig) -> (Vec<usize>, usize) {
    let split = parsed
        .config
        .dns
        .fake_dns_split
        .as_ref()
        .expect("a split fakedns");
    (
        split.servers.iter().map(|server| server.position).collect(),
        parsed.config.dns.servers.len(),
    )
}

#[test]
fn a_fakedns_xray_reaches_only_for_some_names_stays_in_place() {
    // Anywhere Xray-core's plan sends `fakedns` some names only, or only
    // after another server fails, it stays a server in its place.
    for (servers, positions, others) in [
        (json!(["192.0.2.53", "fakedns"]), vec![1], 1),
        (
            json!([{"address": "fakedns", "domains": ["domain:lan"]}, "192.0.2.53"]),
            vec![0],
            1,
        ),
        (
            json!(["fakedns", {"address": "192.0.2.53", "domains": ["domain:example.net"]}]),
            vec![0],
            1,
        ),
        // `localhost` takes Xray-core's local names first.
        (json!(["fakedns", "localhost"]), vec![0], 1),
        (
            json!([{"address": "FakeDNS"}, {"address": "LocalHost"}]),
            vec![0],
            1,
        ),
        // First and without domains, but it leaves names out.
        (
            json!([{"address": "fakedns", "skipFallback": true}, "192.0.2.53"]),
            vec![0],
            1,
        ),
        (
            json!([{"address": "fakedns", "queryStrategy": "UseIPv6"}, "192.0.2.53"]),
            vec![0],
            1,
        ),
        (
            json!([{"address": "fakedns", "expectIPs": ["10.0.0.0/8"]}, "192.0.2.53"]),
            vec![0],
            1,
        ),
        // Several entries, each a client in its place.
        (
            json!([
                {"address": "fakedns", "domains": ["domain:a.test"]},
                "192.0.2.53",
                "fakedns",
                {"address": "192.0.2.54", "domains": ["domain:b.test"]}
            ]),
            vec![0, 2],
            2,
        ),
    ] {
        let parsed = parse(&profile(json!({"dns": {"servers": servers}})));
        assert_eq!(parsed.config.dns.fake_ip, None, "{servers}");
        assert_eq!(split_positions(&parsed), (positions, others), "{servers}");
        assert_eq!(
            parsed.config.dns.fake_dns_split.unwrap().fake_ip,
            fake_ip("198.18.0.0", 15, 32_768),
            "{servers}"
        );
    }
}

#[test]
fn a_split_fakedns_keeps_the_fields_its_client_reads() {
    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.19.0.0/16", "poolSize": 1000},
        "dns": {"queryStrategy": "UseIPv4", "servers": [
            "192.0.2.53",
            {"address": "fakedns", "domains": "domain:a.test,full:b.test",
                "skipFallback": true, "finalQuery": true, "queryStrategy": "UseIPv4",
                "expectIPs": ["198.19.0.0/16"], "unexpectedIPs": ["198.19.0.1/32"],
                "tag": "ignored", "timeoutMs": 100}
        ]}
    })));
    let split = parsed.config.dns.fake_dns_split.unwrap();
    assert_eq!(split.fake_ip, fake_ip("198.19.0.0", 16, 1000));
    let [server] = split.servers.as_slice() else {
        panic!("one fakedns entry: {:?}", split.servers)
    };
    assert_eq!(server.position, 1);
    assert!(server.domains.matches("x.a.test") && server.domains.matches("b.test"));
    assert!(!server.domains.matches("x.b.test"));
    assert!(server.skip_fallback && server.final_query);
    assert_eq!(
        server.query_strategy,
        xray_config::DnsQueryStrategy::UseIpv4
    );
    assert!(!server.expected_ips.is_empty() && !server.unexpected_ips.is_empty());

    // Under UseIPv6 a split answers AAAA empty for what it fakes and never
    // asks the pool, so the automatic one stands.
    let parsed = parse(&profile(json!({"dns": {
        "queryStrategy": "UseIPv6",
        "servers": ["192.0.2.53", "fakedns"]
    }})));
    assert_eq!(split_positions(&parsed), (vec![1], 1));
}

#[test]
fn split_fakedns_shapes_that_cannot_be_reproduced_fail_by_name() {
    for (dns, path, message) in [
        (
            json!({"fakeIp": {"enabled": true, "ipv4Pool": "198.20.0.0/16", "poolSize": 200, "ttl": 30},
                "servers": ["192.0.2.53", "fakedns"]}),
            "$.dns.servers[1]",
            "dns.fakeIp fakes every name",
        ),
        (
            json!({"enableParallelQuery": true, "servers": ["192.0.2.53", "fakedns"]}),
            "$.dns.servers[1]",
            "enableParallelQuery",
        ),
        (
            json!({"servers": [{"address": "fakedns", "domains": ["domain:lan"]}]}),
            "$.dns.servers[0]",
            "needs another server",
        ),
        (
            json!({"queryStrategy": "UseIPv4",
                "servers": ["192.0.2.53", {"address": "fakedns", "queryStrategy": "UseIPv6"}]}),
            "$.dns.servers[1].queryStrategy",
            "no address family in common",
        ),
        (
            json!({"servers": ["192.0.2.53", {"address": "fakedns", "skipFallback": "yes"}]}),
            "$.dns.servers[1].skipFallback",
            "",
        ),
    ] {
        let raw = profile(json!({ "dns": dns }));
        assert_eq!(error_paths(&raw), [path], "{dns}");
        let error = parse_xray_json(&raw.to_string()).unwrap_err();
        assert!(
            error
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains(message)),
            "{dns}: {:?}",
            error.diagnostics
        );
    }

    let raw = profile(json!({
        "fakeDns": {"ipPool": "fc00::/18", "poolSize": 65535},
        "dns": {"servers": ["192.0.2.53", "fakedns"]}
    }));
    assert_eq!(error_paths(&raw), ["$.dns.servers[1]"]);
    let error = parse_xray_json(&raw.to_string()).unwrap_err();
    assert!(error
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("needs an IPv4 fake pool")));
}

#[test]
fn todays_every_name_shape_still_maps_onto_dns_fake_ip() {
    for servers in [
        json!(["fakedns", "192.0.2.53"]),
        json!([{"address": "fakedns", "queryStrategy": "UseIP"}, "192.0.2.53"]),
        json!(["fakedns", "192.0.2.53", {"address": "fakedns", "domains": ["domain:a.test"]}]),
    ] {
        let parsed = parse(&profile(json!({"dns": {"servers": servers}})));
        assert_eq!(parsed.config.dns.fake_dns_split, None, "{servers}");
        assert!(parsed.config.dns.fake_dns_overrides.is_empty(), "{servers}");
        assert_eq!(
            parsed.config.dns.fake_ip,
            Some(fake_ip("198.18.0.0", 15, 32_768)),
            "{servers}"
        );
    }
}

#[test]
fn plain_fakedns_keeps_domain_overrides_out_of_destination_servers() {
    let parsed = parse(&profile(json!({"dns": {"servers": [
        "fakedns", "192.0.2.53",
        {"address": "fakedns", "domains": ["domain:filtered.test"],
            "unexpectedIPs": ["198.18.0.0/15"], "finalQuery": true}
    ]}})));
    let dns = parsed.config.dns;
    assert_eq!(dns.fake_ip, Some(fake_ip("198.18.0.0", 15, 32_768)));
    assert!(dns.fake_dns_split.is_none());
    assert_eq!(dns.servers.len(), 1);
    assert_eq!(dns.fake_dns_overrides.len(), 2);
    assert_eq!(dns.fake_dns_overrides[0].position, 0);
    let matched = &dns.fake_dns_overrides[1];
    assert_eq!(matched.position, 2);
    assert!(matched.domains.matches("a.filtered.test"));
    assert!(matched.final_query);
    assert!(!matched.unexpected_ips.is_empty());
}

#[test]
fn fakedns_without_an_ipv4_pool_stays_off_with_a_warning() {
    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "fc00::/18", "poolSize": 65535},
        "dns": {"servers": ["fakedns", "192.0.2.53"]}
    })));
    assert_eq!(parsed.config.dns.fake_ip, None);
    assert_eq!(parsed.config.dns.servers.len(), 1);
    assert!(warnings(&parsed)
        .iter()
        .any(|(path, message)| path == "$.dns.servers[0]" && message.contains("no IPv4 pool")));

    let parsed = parse(&profile(json!({"dns": {
        "queryStrategy": "UseIPv6",
        "servers": ["fakedns", "192.0.2.53"]
    }})));
    assert_eq!(parsed.config.dns.fake_ip, None);
    assert!(warnings(&parsed)
        .iter()
        .any(|(_, message)| message.contains("UseIPv6")));
}

#[test]
fn unused_pools_and_explicit_fake_ip_win_with_warnings() {
    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 65535},
        "dns": {"servers": ["192.0.2.53"]}
    })));
    assert_eq!(parsed.config.dns.fake_ip, None);
    assert!(warnings(&parsed)
        .iter()
        .any(|(path, message)| path == "$.fakeDns" && message.contains("no dns server")));

    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}
    })));
    assert!(warnings(&parsed)
        .iter()
        .any(|(path, _)| path == "$.fakeDns"));

    let parsed = parse(&profile(json!({
        "fakeDns": {"ipPool": "198.19.0.0/16", "poolSize": 100},
        "dns": {
            "fakeIp": {"enabled": true, "ipv4Pool": "198.20.0.0/16", "poolSize": 200, "ttl": 30},
            "servers": ["fakedns"]
        }
    })));
    assert_eq!(
        parsed.config.dns.fake_ip,
        Some(DnsFakeIpConfig {
            ttl: 30,
            ..fake_ip("198.20.0.0", 16, 200)
        })
    );
    assert!(warnings(&parsed)
        .iter()
        .any(|(_, message)| message.contains("dns.fakeIp")));
}

#[test]
fn malformed_pools_fail_as_xray_core_fails_them() {
    for (fake_dns, path) in [
        (json!("198.18.0.0/15"), "$.fakeDns"),
        (
            json!({"ipPool": "198.18.0.1", "poolSize": 10}),
            "$.fakeDns.ipPool",
        ),
        (json!({"ipPool": 1918, "poolSize": 10}), "$.fakeDns.ipPool"),
        (json!({"poolSize": 10}), "$.fakeDns.ipPool"),
        (
            json!({"ipPool": "198.18.0.0/15", "poolSize": -1}),
            "$.fakeDns.poolSize",
        ),
        (
            json!({"ipPool": "198.18.0.0/24", "poolSize": 1000}),
            "$.fakeDns.poolSize",
        ),
        (
            json!({"ipPool": "198.18.0.0/15", "lruSize": 10}),
            "$.fakeDns.lruSize",
        ),
        (json!([{"ipPool": "198.18.0.0/15"}, 7]), "$.fakeDns[1]"),
    ] {
        let raw = profile(json!({"fakeDns": fake_dns, "dns": {"servers": ["fakedns"]}}));
        assert_eq!(error_paths(&raw), [path], "{fake_dns}");
    }

    let raw = profile(json!({
        "fakeDns": {"ipPool": "198.18.0.0/15"},
        "fakedns": {"ipPool": "198.19.0.0/16"},
        "dns": {"servers": ["fakedns"]}
    }));
    assert_eq!(error_paths(&raw), ["$.fakedns"]);

    // A fakedns entry is checked as an object server is.
    let raw = profile(json!({"dns": {"servers": [{"address": "fakedns", "pool": "x"}]}}));
    assert_eq!(error_paths(&raw), ["$.dns.servers[0].pool"]);
}
