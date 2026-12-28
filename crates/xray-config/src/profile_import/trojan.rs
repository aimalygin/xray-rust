use super::*;
use std::collections::BTreeMap;

pub(super) fn import(text: &str, dns: &[String]) -> Result<ImportedProfile, ImportError> {
    let text = text.trim();
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ImportError::Syntax);
    }
    let (scheme, body) = text.split_once("://").ok_or(ImportError::Syntax)?;
    if !scheme.eq_ignore_ascii_case("trojan") {
        return Err(ImportError::Unsupported);
    }
    let (body, fragment) = body
        .split_once('#')
        .map_or((body, None), |(a, b)| (a, Some(b)));
    if fragment.is_some_and(|v| v.contains('#')) {
        return Err(ImportError::Syntax);
    }
    let name = fragment
        .map(hysteria::decode)
        .transpose()?
        .filter(|v| !v.is_empty())
        .map_or_else(|| "Trojan".into(), |v| v.to_string());
    let (authority, query) = body.split_once('?').map_or((body, ""), |v| v);
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains('/') {
        return Err(ImportError::Syntax);
    }
    let (password, address) = authority.split_once('@').ok_or(ImportError::Syntax)?;
    if address.contains('@') {
        return Err(ImportError::Syntax);
    }
    let password = hysteria::decode(password)?;
    if password.is_empty() || password.len() > xray_proxy::trojan::MAX_PASSWORD_LENGTH {
        return Err(ImportError::Configuration);
    }
    let (host, port) = host_port(address, Some(443))?;
    let mut params = BTreeMap::new();
    if !query.is_empty() {
        if query.split('&').count() > 32 {
            return Err(ImportError::TooLarge);
        }
        for item in query.split('&') {
            let (key, value) = item.split_once('=').ok_or(ImportError::Syntax)?;
            let key = hysteria::decode(key)?;
            let value = hysteria::decode(value)?;
            let key = match key.as_str() {
                "peer" => "sni",
                "insecure" => "allowInsecure",
                key => key,
            }
            .to_owned();
            if params.insert(key, value).is_some() {
                return Err(ImportError::Duplicate);
            }
        }
    }
    if params.remove("flow").is_some_and(|v| !v.is_empty()) {
        return Err(ImportError::Unsupported);
    }
    if params
        .remove("allowInsecure")
        .is_some_and(|v| !matches!(v.as_str(), "0" | "false"))
    {
        return Err(ImportError::Unsupported);
    }
    let mut stream = stream_settings(&mut params, &host)?;
    if !params.is_empty() {
        return Err(ImportError::Unsupported);
    }
    let fm = stream.0.get("finalmask").is_some();
    let mut root = SecretJson(
        json!({"inbounds":[inbound()],"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":host,"port":port,"password":password.as_str()},"streamSettings":stream.0.take()}],"routing":{"domainStrategy":"AsIs","rules":[]}}),
    );
    root.0["dns"] = if dns.is_empty() {
        json!({"queryStrategy":"UseIPv4","fakeIp":{"enabled":true,"ipv4Pool":"198.19.0.0/16","poolSize":32768,"ttl":60}})
    } else {
        json!({"servers":dns_ips(dns)?})
    };
    finish_masked(ProfileFormat::Trojan, name, host, &root.0, fm)
}

pub(super) fn stream_settings(
    params: &mut BTreeMap<String, Zeroizing<String>>,
    host: &str,
) -> Result<SecretJson, ImportError> {
    let network = params
        .remove("type")
        .unwrap_or_else(|| Zeroizing::new("tcp".into()));
    let security = params
        .remove("security")
        .unwrap_or_else(|| Zeroizing::new("tls".into()));
    let mut stream = SecretJson(json!({"network":network.as_str(),"security":security.as_str()}));
    // Without a name the client presents the server's address, which is what
    // Xray-core does with an empty `serverName` too.
    let server_name = |params: &mut BTreeMap<String, Zeroizing<String>>| {
        params
            .remove("sni")
            .filter(|sni| !sni.is_empty())
            .unwrap_or_else(|| Zeroizing::new(host.into()))
    };
    match security.as_str() {
        "tls" => {
            let sni = server_name(params);
            if !valid_host(&sni) {
                return Err(ImportError::Syntax);
            }
            stream.0["tlsSettings"] = json!({"serverName":sni.as_str()});
            if let Some(fp) = params.remove("fp") {
                stream.0["tlsSettings"]["fingerprint"] = json!(fp.as_str());
            }
            if let Some(alpn) = params.remove("alpn") {
                if alpn.len() > 256 {
                    return Err(ImportError::TooLarge);
                }
                // A TLS protocol name is 1..255 bytes (RFC 7301); Go's TLS
                // client refuses an empty one at the handshake.
                if alpn
                    .split(',')
                    .any(|v| v.is_empty() || v.contains(char::is_whitespace))
                {
                    return Err(ImportError::UnsupportedParameter("alpn"));
                }
                stream.0["tlsSettings"]["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            // Xray-core reads both as comma-separated strings; the parser
            // validates them as it validates canonical JSON.
            for (uri, field) in [
                ("pcs", "pinnedPeerCertSha256"),
                ("vcn", "verifyPeerCertByName"),
            ] {
                if let Some(value) = params.remove(uri) {
                    stream.0["tlsSettings"][field] = json!(value.as_str());
                }
            }
            if params.contains_key("cs") {
                return Err(ImportError::UnsupportedParameter("cs"));
            }
        }
        "reality" => {
            let sni = server_name(params);
            let key = params.remove("pbk").ok_or(ImportError::Configuration)?;
            if !valid_host(&sni) {
                return Err(ImportError::Syntax);
            }
            stream.0["realitySettings"] =
                json!({"serverName":sni.as_str(),"publicKey":key.as_str()});
            for (uri, field) in [
                ("sid", "shortId"),
                ("spx", "spiderX"),
                ("fp", "fingerprint"),
                ("pqv", "mldsa65Verify"),
            ] {
                if let Some(value) = params.remove(uri) {
                    stream.0["realitySettings"][field] = json!(value.as_str());
                }
            }
        }
        "none" => {}
        _ => return Err(ImportError::Unsupported),
    }
    let (block, fields): (&str, &[(&str, &str)]) = match network.as_str() {
        "raw" | "tcp" => ("", &[]),
        "ws" | "websocket" => ("wsSettings", &[("host", "host"), ("path", "path")]),
        "httpupgrade" => ("httpupgradeSettings", &[("host", "host"), ("path", "path")]),
        "grpc" => (
            "grpcSettings",
            &[("serviceName", "serviceName"), ("authority", "authority")],
        ),
        "xhttp" | "splithttp" => (
            "xhttpSettings",
            &[("host", "host"), ("path", "path"), ("mode", "mode")],
        ),
        _ => return Err(ImportError::Unsupported),
    };
    if !block.is_empty() {
        stream.0[block] = json!({});
        for (uri, field) in fields {
            if let Some(value) = params.remove(*uri) {
                stream.0[block][*field] = json!(value.as_str());
            }
        }
    }
    match network.as_str() {
        // The core sends no RAW header obfuscation, so only its absence imports.
        "raw" | "tcp" => {
            if params
                .remove("headerType")
                .is_some_and(|v| !matches!(v.as_str(), "" | "none"))
            {
                return Err(ImportError::UnsupportedParameter("headerType"));
            }
        }
        "ws" | "websocket" => {
            if let Some(period) = params.remove("heartbeatPeriod") {
                if period.is_empty() || !period.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ImportError::Syntax);
                }
                let period: u32 = period.parse().map_err(|_| ImportError::Syntax)?;
                stream.0[block]["heartbeatPeriod"] = json!(period);
            }
        }
        "grpc" => match params.remove("mode").as_deref().map(String::as_str) {
            None | Some("gun") => {}
            Some("multi") => stream.0[block]["multiMode"] = json!(true),
            Some(_) => return Err(ImportError::UnsupportedParameter("mode")),
        },
        "xhttp" | "splithttp" => {
            if let Some(extra) = params.remove("extra") {
                let extra: Value = serde_json::from_str(&extra).map_err(|_| ImportError::Syntax)?;
                if !extra.is_object() {
                    return Err(ImportError::Syntax);
                }
                stream.0[block]["extra"] = extra;
            }
        }
        _ => {}
    }
    if let Some(mask) = params.remove("fm").filter(|v| !v.is_empty()) {
        stream.0["finalmask"] = final_mask(&mask)?;
    }
    Ok(stream)
}
