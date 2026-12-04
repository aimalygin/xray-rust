use super::*;
use crate::{WireguardOutboundSettings, WireguardPeerSettings};
use xray_proxy::wireguard::{AllowedIp, KeyMaterial};

impl Parser<'_> {
    pub(super) fn parse_wireguard_settings(
        &mut self,
        outbound: &Value,
        index: usize,
    ) -> Option<WireguardOutboundSettings> {
        let path = format!("$.outbounds[{index}].settings");
        let parsed = (|| {
            let settings = outbound.get("settings").filter(|v| v.is_object())?;
            self.reject_unknown_fields(settings, &path, &surface::WIREGUARD);
            // Xray-core reads `sockopt` and the UDP masks from a WireGuard
            // outbound's streams: it dials its socket through
            // `FinalMask.DialUDP`. The stream parser refuses a stream that is
            // not an object.
            if let Some(fields) = outbound.get("streamSettings").and_then(Value::as_object) {
                for key in fields
                    .keys()
                    .filter(|key| !matches!(key.as_str(), "sockopt" | "finalmask"))
                {
                    self.error(
                        format!("$.outbounds[{index}].streamSettings.{key}"),
                        "WireGuard takes only streamSettings.sockopt and finalmask.udp",
                    );
                }
                // It dials no TCP and no QUIC, where Xray-core leaves those
                // masks unused. Filters wrap nothing on any client, so they
                // go unused here as everywhere.
                if let Some(finalmask) = fields.get("finalmask").and_then(Value::as_object) {
                    for key in ["tcp", "quicParams"] {
                        let unused = finalmask.get(key).is_some_and(|value| match value {
                            Value::Null => false,
                            Value::Array(masks) => masks
                                .iter()
                                .any(|mask| key == "quicParams" || !super::filter::is_filter(mask)),
                            _ => true,
                        });
                        if unused {
                            self.error(
                                format!("$.outbounds[{index}].streamSettings.finalmask.{key}"),
                                "WireGuard takes only streamSettings.sockopt and finalmask.udp",
                            );
                        }
                    }
                }
            }
            let dialer_proxy = outbound
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .is_some_and(|tag| !tag.is_empty());
            if outbound.get("proxySettings").is_some() || dialer_proxy {
                self.error(
                    format!("$.outbounds[{index}]"),
                    "WireGuard chaining is unsupported",
                );
            }
            if let Some(value) = settings.get("noKernelTun") {
                value.as_bool()?;
            }
            // Xray-core's `Reserved []byte`: null, an array of 0..255 or a
            // base64 string, as Go's `encoding/json` reads a byte slice, of
            // 0 or 3 bytes (`infra/conf/wireguard.go`).
            let reserved = match settings.get("reserved") {
                None => None,
                Some(value) => {
                    let bytes = match value {
                        // Go leaves a null element at zero.
                        Value::Array(items) => items
                            .iter()
                            .map(|item| match item {
                                Value::Null => Some(0),
                                item => item.as_u64().and_then(|byte| u8::try_from(byte).ok()),
                            })
                            .collect::<Option<Vec<u8>>>(),
                        value => super::header_custom::xray_byte_slice(Some(value), ""),
                    }
                    .and_then(|bytes| match bytes.len() {
                        0 => Some(None),
                        3 => Some(Some([bytes[0], bytes[1], bytes[2]])),
                        _ => None,
                    });
                    let Some(bytes) = bytes else {
                        self.error(
                            format!("{path}.reserved"),
                            "reserved must be empty or 3 bytes: an array of numbers 0..255 or a base64 string",
                        );
                        return None;
                    };
                    bytes.filter(|bytes| *bytes != [0; 3])
                }
            };
            let secret_key = KeyMaterial::parse(settings.get("secretKey")?.as_str()?).ok()?;
            let values = settings.get("peers")?.as_array()?;
            if values.is_empty() || values.len() > 8 {
                return None;
            }
            let mut peers: Vec<WireguardPeerSettings> = Vec::with_capacity(values.len());
            let mut prefix_count = 0;
            for (peer_index, value) in values.iter().enumerate() {
                let peer = value.as_object()?;
                self.reject_unknown_fields(
                    value,
                    &format!("{path}.peers[{peer_index}]"),
                    &surface::WIREGUARD_PEER,
                );
                let public_key = KeyMaterial::parse(peer.get("publicKey")?.as_str()?).ok()?;
                let preshared_key = match peer.get("preSharedKey") {
                    None => None,
                    Some(value) => match value.as_str()? {
                        "" => None,
                        text => {
                            let key = KeyMaterial::parse(text).ok()?;
                            // The WireGuard UAPI treats an all-zero PSK as unset.
                            (!key.expose_bytes().iter().all(|b| *b == 0)).then_some(key)
                        }
                    },
                };
                // Reject obviously unusable identities here; the runtime also verifies
                // X25519 contribution before constructing the device or opening sockets.
                if public_key.expose_bytes().iter().all(|b| *b == 0) {
                    return None;
                }
                let (endpoint, port) = parse_endpoint(peer.get("endpoint")?.as_str()?)?;
                let keepalive = optional_u16(peer.get("keepAlive"), 0)?;
                let allowed_ips = match peer.get("allowedIPs") {
                    None => vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                    Some(value) => {
                        let values = value.as_array()?;
                        if values.is_empty() || values.len() > 256 {
                            return None;
                        }
                        values
                            .iter()
                            .map(|v| v.as_str()?.parse::<AllowedIp>().ok())
                            .collect::<Option<Vec<_>>>()?
                    }
                };
                prefix_count += allowed_ips.len();
                if prefix_count > 256 || peers.iter().any(|p| p.public_key == public_key) {
                    return None;
                }
                peers.push(WireguardPeerSettings {
                    public_key,
                    preshared_key,
                    endpoint,
                    port,
                    allowed_ips,
                    keepalive,
                });
            }
            let mtu = optional_u16(settings.get("mtu"), 1420)?;
            let mtu = if mtu == 0 { 1420 } else { mtu };
            if !(1280..=1420).contains(&mtu) {
                return None;
            }
            let addresses = match settings.get("address") {
                None => vec![
                    "10.0.0.1".parse().unwrap(),
                    "fd59:7153:2388:b5fd::1".parse().unwrap(),
                ],
                Some(value) => {
                    let values = value.as_array()?;
                    if values.is_empty() || values.len() > 2 {
                        return None;
                    }
                    values
                        .iter()
                        .map(|v| parse_address(v.as_str()?))
                        .collect::<Option<Vec<_>>>()?
                }
            };
            if addresses.iter().filter(|ip| ip.is_ipv4()).count() > 1
                || addresses.iter().filter(|ip| ip.is_ipv6()).count() > 1
            {
                return None;
            }
            let remote_dns = match settings.get("remoteDNS") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(values)) if values.len() <= 8 => values
                    .iter()
                    .map(|v| {
                        v.as_str()?
                            .parse::<IpAddr>()
                            .ok()
                            .filter(|ip| usable_ip(*ip))
                    })
                    .collect::<Option<Vec<_>>>()?,
                _ => {
                    self.error(
                        format!("{path}.remoteDNS"),
                        "remoteDNS must be an array of at most 8 usable IP literals",
                    );
                    return None;
                }
            };
            let remote_dns = if remote_dns.is_empty() {
                [
                    "1.1.1.1",
                    "1.0.0.1",
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001",
                ]
                .into_iter()
                .map(|ip| ip.parse().unwrap())
                .collect()
            } else {
                remote_dns
            };
            if !remote_dns
                .iter()
                .any(|ip| tunnel_routes(&peers, &addresses, *ip))
            {
                self.warning(format!("{path}.remoteDNS"),
                    "no remoteDNS server is routable through the tunnel (covered by a peer's allowedIPs, with a local address of its family); destination domains resolve with the caller's DNS outside the tunnel");
            }
            // Xray-core v26.10.31 has no WireGuard `domainStrategy` and so
            // reads none, of any value.
            if settings.get("domainStrategy").is_some() {
                self.warning(format!("{path}.domainStrategy"),
                    "WireGuard domainStrategy is not read, as in Xray-core: destinations take the families of the local addresses, and streamSettings.sockopt.domainStrategy selects the peer endpoint's");
            }
            Some(WireguardOutboundSettings {
                secret_key,
                peers,
                addresses,
                mtu,
                remote_dns,
                reserved,
            })
        })();
        if parsed.is_none() {
            self.error(path, "invalid or unsupported WireGuard configuration (1..8 distinct peers, at most 256 total allowed IPs, valid keys/endpoints/addresses, MTU 1280..1420)");
        }
        parsed
    }
}
/// The runtime's test for sending DNS through the tunnel: a peer covers the
/// server and the device has a local address of its family.
fn tunnel_routes(peers: &[WireguardPeerSettings], addresses: &[IpAddr], ip: IpAddr) -> bool {
    addresses
        .iter()
        .any(|local| local.is_ipv4() == ip.is_ipv4())
        && peers
            .iter()
            .flat_map(|peer| &peer.allowed_ips)
            .any(|prefix| prefix.contains(ip))
}
fn optional_u16(value: Option<&Value>, fallback: u16) -> Option<u16> {
    value.map_or(Some(fallback), |v| u16::try_from(v.as_u64()?).ok())
}
fn parse_address(input: &str) -> Option<IpAddr> {
    let (text, prefix) = input
        .split_once('/')
        .map_or((input, None), |(ip, p)| (ip, Some(p)));
    let ip = text.parse::<IpAddr>().ok()?;
    if let Some(prefix) = prefix {
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        AllowedIp::new(ip, prefix.parse().ok()?).ok()?;
    }
    if !usable_ip(ip) {
        return None;
    }
    Some(ip)
}
fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => v4 != std::net::Ipv4Addr::BROADCAST,
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}
fn parse_endpoint(input: &str) -> Option<(TargetAddr, u16)> {
    if input.len() > 260 {
        return None;
    }
    if let Ok(addr) = input.parse::<SocketAddr>() {
        if addr.port() == 0
            || !usable_ip(addr.ip())
            || matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0)
        {
            return None;
        }
        return Some((TargetAddr::Ip(addr.ip()), addr.port()));
    }
    let (host, port) = input.rsplit_once(':')?;
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        || port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((TargetAddr::Domain(host.to_string()), port))
}
