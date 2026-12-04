//! `dokodemo-door` without `followRedirect`: Xray-core's fixed-destination
//! forwarder (`infra/conf/dokodemo.go`, `proxy/dokodemo/dokodemo.go`).
use serde_json::{json, Value};
use std::net::IpAddr;
use xray_config::{
    parse_xray_json, DiagnosticSeverity, ForwardSettings, InboundProtocol, TargetAddr,
};

fn config(inbound: Value) -> Value {
    json!({"inbounds":[inbound],"outbounds":[{"protocol":"freedom"}]})
}

fn forward(settings: Value) -> Value {
    config(
        json!({"protocol":"dokodemo-door","listen":"127.0.0.1","port":10853,"settings":settings}),
    )
}

fn parsed(value: &Value) -> (InboundProtocol, Vec<String>) {
    let parsed = parse_xray_json(&value.to_string())
        .unwrap_or_else(|error| panic!("{value}: {:?}", error.diagnostics));
    let warnings = parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning)
        .map(|diagnostic| diagnostic.path.clone().unwrap_or_default())
        .collect();
    (parsed.config.inbounds[0].protocol.clone(), warnings)
}

fn errors(value: &Value) -> Vec<(String, String)> {
    parse_xray_json(&value.to_string())
        .map(|_| Vec::new())
        .unwrap_or_else(|error| {
            error
                .diagnostics
                .into_iter()
                .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
                .map(|diagnostic| (diagnostic.path.unwrap_or_default(), diagnostic.message))
                .collect()
        })
}

fn ip(text: &str) -> Option<TargetAddr> {
    Some(TargetAddr::Ip(text.parse::<IpAddr>().unwrap()))
}

#[test]
fn v2rayng_local_dns_inbound_is_a_forwarder() {
    // v2rayNG 1.8's `dns-in`, routed by inboundTag to its `dns-out`.
    let value = json!({
        "inbounds":[{"tag":"dns-in","port":10853,"listen":"127.0.0.1","protocol":"dokodemo-door",
            "settings":{"address":"1.1.1.1","port":53,"network":"tcp,udp"}}],
        "outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"dns","tag":"dns-out"}],
        "routing":{"rules":[{"type":"field","inboundTag":["dns-in"],"outboundTag":"dns-out"}]}
    });
    let parsed = parse_xray_json(&value.to_string()).unwrap();
    let inbound = &parsed.config.inbounds[0];
    assert_eq!(
        inbound.protocol,
        InboundProtocol::Forward(ForwardSettings {
            tcp: true,
            udp: true,
            address: ip("1.1.1.1"),
            port: 53,
        })
    );
    assert_eq!(inbound.port, 10853);
    assert!(!inbound.allow_unauthenticated_lan);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
}

#[test]
fn v2rayn_api_inbound_loads_with_its_ignored_fields() {
    // v2rayN 6.x writes `udp` and `allowTransparent`, which Go skips.
    let (protocol, warnings) = parsed(&forward(
        json!({"udp":false,"address":"127.0.0.1","allowTransparent":false}),
    ));
    assert_eq!(
        protocol,
        InboundProtocol::Forward(ForwardSettings {
            tcp: true,
            udp: false,
            address: ip("127.0.0.1"),
            port: 0,
        })
    );
    assert_eq!(
        warnings,
        [
            "$.inbounds[0].settings.udp",
            "$.inbounds[0].settings.allowTransparent"
        ]
    );
    assert!(!errors(&forward(json!({"udp":"no"}))).is_empty());
}

#[test]
fn forwarder_fields_and_aliases_read_as_xray_core_builds_them() {
    for (settings, expected) in [
        // No settings: TCP to the loopback address on the inbound's port.
        (Value::Null, (true, false, None, 0)),
        (json!({}), (true, false, None, 0)),
        (
            json!({"rewriteAddress":"example.com","rewritePort":8443,"allowedNetwork":"udp"}),
            (
                false,
                true,
                Some(TargetAddr::Domain("example.com".into())),
                8443,
            ),
        ),
        // The new names win; a zero port and a null address fall back.
        (
            json!({"address":"[2001:db8::1]","rewriteAddress":"example.com","port":0,"rewritePort":53}),
            (true, false, ip("2001:db8::1"), 53),
        ),
        (
            json!({"address":null,"rewriteAddress":"192.0.2.1","port":5353,"rewritePort":53,
                "network":["udp","tcp"],"followRedirect":false,"userLevel":1}),
            (true, true, ip("192.0.2.1"), 5353),
        ),
        (
            json!({"address":" 192.0.2.7 ","followRedirect":null,"network":null,"allowedNetwork":["tcp"]}),
            (true, false, ip("192.0.2.7"), 0),
        ),
    ] {
        let value = forward(settings.clone());
        let (protocol, _) = parsed(&value);
        let (tcp, udp, address, port) = expected;
        assert_eq!(
            protocol,
            InboundProtocol::Forward(ForwardSettings {
                tcp,
                udp,
                address,
                port
            }),
            "{settings}"
        );
    }
    let mut tunnel = forward(json!({"address":"1.1.1.1","port":53}));
    tunnel["inbounds"][0]["protocol"] = json!("tunnel");
    tunnel["inbounds"][0]["settings"]["userLevel"] = json!(2);
    let parsed = parse_xray_json(&tunnel.to_string()).unwrap();
    assert_eq!(parsed.config.inbounds[0].user_level, Some(2));
    assert!(matches!(
        parsed.config.inbounds[0].protocol,
        InboundProtocol::Forward(_)
    ));
}

#[test]
fn port_map_entry_for_the_inbound_port_rewrites_the_destination() {
    for (port_map, address, port) in [
        (json!({"10853":"9.9.9.9:5353"}), ip("9.9.9.9"), 5353),
        (json!({"10853":":5353"}), ip("1.1.1.1"), 5353),
        (json!({"10853":"[2001:db8::2]:"}), ip("2001:db8::2"), 53),
        (
            json!({"10853":"dns.example:853"}),
            Some(TargetAddr::Domain("dns.example".into())),
            853,
        ),
        (json!({}), ip("1.1.1.1"), 53),
        (Value::Null, ip("1.1.1.1"), 53),
    ] {
        let value = forward(json!({"address":"1.1.1.1","port":53,"portMap":port_map}));
        let (protocol, _) = parsed(&value);
        assert_eq!(
            protocol,
            InboundProtocol::Forward(ForwardSettings {
                tcp: true,
                udp: false,
                address,
                port
            }),
            "{port_map}"
        );
    }
}

#[test]
fn port_map_parts_that_need_other_ports_or_cannot_be_read_are_refused() {
    for (port_map, message) in [
        (
            json!({"53":"1.1.1.1:53"}),
            "listens only on port 10853, and port ranges are unsupported",
        ),
        (json!({"10853":"1.1.1.1"}), "missing port in address"),
        (
            json!({"10853":"1.1.1.1:dns"}),
            "number from 1 through 65535",
        ),
        (json!({"10853":"1.1.1.1:0"}), "number from 1 through 65535"),
        (
            json!({"10853":"1.1.1.1:70000"}),
            "number from 1 through 65535",
        ),
        (json!({"10853":53}), "portMap values must be strings"),
        (json!(["10853"]), "portMap must be an object"),
    ] {
        let value = forward(json!({"address":"1.1.1.1","port":53,"portMap":port_map}));
        let errors = errors(&value);
        assert!(
            errors.iter().any(
                |(path, error)| path.starts_with("$.inbounds[0].settings.portMap")
                    && error.contains(message)
            ),
            "{port_map}: {errors:?}"
        );
    }
    let mut ephemeral = forward(json!({"portMap":{"0":":53"}}));
    ephemeral["inbounds"][0]["port"] = json!(0);
    assert!(errors(&ephemeral)
        .iter()
        .any(|(_, error)| error.contains("this inbound has no fixed port")));
}

#[test]
fn nearest_refused_forwarder_forms() {
    for (settings, stream, path) in [
        (
            json!({"address":""}),
            Value::Null,
            "$.inbounds[0].settings.address",
        ),
        (
            json!({"address":"env:DNS"}),
            Value::Null,
            "$.inbounds[0].settings.address",
        ),
        (
            json!({"address":53}),
            Value::Null,
            "$.inbounds[0].settings.address",
        ),
        (
            json!({"port":65536}),
            Value::Null,
            "$.inbounds[0].settings.port",
        ),
        (
            json!({"port":"53"}),
            Value::Null,
            "$.inbounds[0].settings.port",
        ),
        (
            json!({"rewritePort":-1}),
            Value::Null,
            "$.inbounds[0].settings.rewritePort",
        ),
        (
            json!({"network":"tcp,icmp"}),
            Value::Null,
            "$.inbounds[0].settings.network",
        ),
        (
            json!({"followRedirect":"yes"}),
            Value::Null,
            "$.inbounds[0].settings.followRedirect",
        ),
        (
            json!({"timeout":30}),
            Value::Null,
            "$.inbounds[0].settings.timeout",
        ),
        // A TPROXY socket option belongs to the followRedirect form.
        (
            json!({"address":"1.1.1.1"}),
            json!({"sockopt":{"tproxy":"tproxy"}}),
            "$.inbounds[0].streamSettings.sockopt.tproxy",
        ),
        (
            json!({"address":"1.1.1.1"}),
            json!({"sockopt":{"mark":1}}),
            "$.inbounds[0].streamSettings.sockopt.mark",
        ),
        (
            json!({"address":"1.1.1.1"}),
            json!({"network":"ws"}),
            "$.inbounds[0].streamSettings",
        ),
        (
            json!({"address":"1.1.1.1"}),
            json!({"security":"tls"}),
            "$.inbounds[0].streamSettings",
        ),
    ] {
        let mut value = forward(settings.clone());
        if !stream.is_null() {
            value["inbounds"][0]["streamSettings"] = stream.clone();
        }
        let errors = errors(&value);
        assert!(
            errors.iter().any(|(error_path, _)| error_path == path),
            "{settings} {stream}: {errors:?}"
        );
    }
    // Raw transport without security is what a forwarder listens with.
    let mut raw = forward(json!({"address":"1.1.1.1"}));
    raw["inbounds"][0]["streamSettings"] = json!({"network":"raw","security":"none","sockopt":{}});
    parsed(&raw);
    // A port range or list is still refused.
    let mut range = forward(json!({"address":"1.1.1.1"}));
    range["inbounds"][0]["port"] = json!("10853-10854");
    assert!(errors(&range)
        .iter()
        .any(|(path, _)| path == "$.inbounds[0].port"));
}

#[test]
fn redirect_mode_stays_refused() {
    // followRedirect without TPROXY is Xray-core's REDIRECT mode.
    let value = forward(json!({"followRedirect":true,"network":"tcp"}));
    let errors = errors(&value);
    assert!(
        errors
            .iter()
            .any(|(path, error)| path == "$.inbounds[0].streamSettings"
                && error.contains("REDIRECT mode is not")),
        "{errors:?}"
    );
}

#[test]
fn forwarder_listens_beyond_loopback_only_with_consent() {
    let mut value = forward(json!({"address":"1.1.1.1","port":53}));
    value["inbounds"][0]["listen"] = json!("192.168.1.10");
    let errors = errors(&value);
    assert!(
        errors
            .iter()
            .any(|(path, error)| path == "$.inbounds[0].listen"
                && error.contains("allowUnauthenticatedLan")),
        "{errors:?}"
    );
    value["inbounds"][0]["listen"] = json!("0.0.0.0");
    assert!(!self::errors(&value).is_empty());

    value["inbounds"][0]["settings"]["allowUnauthenticatedLan"] = json!(true);
    let consented = parse_xray_json(&value.to_string()).unwrap();
    assert!(consented.config.inbounds[0].allow_unauthenticated_lan);
    assert!(consented
        .diagnostics
        .iter()
        .any(
            |diagnostic| diagnostic.severity == DiagnosticSeverity::Warning
                && diagnostic.path.as_deref() == Some("$.inbounds[0].listen")
        ));
    value["inbounds"][0]["listen"] = json!("192.168.1.10");
    let (_, warnings) = parsed(&value);
    assert_eq!(warnings, ["$.inbounds[0].listen"]);

    // Loopback names and the default need no consent.
    for listen in [
        json!("::1"),
        json!("[::1]"),
        json!("localhost"),
        Value::Null,
    ] {
        let mut value = forward(json!({"address":"1.1.1.1"}));
        if listen.is_null() {
            value["inbounds"][0]
                .as_object_mut()
                .unwrap()
                .remove("listen");
        } else {
            value["inbounds"][0]["listen"] = listen.clone();
        }
        assert!(self::errors(&value).is_empty(), "{listen}");
    }
}
