//! `dokodemo-door` (or `tunnel`) as a fixed-destination forwarder, read as
//! Xray-core v26.11.9 builds it in `infra/conf/dokodemo.go` and runs it in
//! `proxy/dokodemo/dokodemo.go` without `followRedirect`.
use super::*;
use crate::ForwardSettings;

impl Parser<'_> {
    /// Whether a `dokodemo-door` inbound is the TPROXY form: Go reads
    /// `followRedirect` as a bool, and a `null` as false.
    pub(super) fn dokodemo_follows_redirect(inbound: &Value) -> bool {
        inbound
            .get("settings")
            .and_then(|settings| settings.get("followRedirect"))
            .and_then(Value::as_bool)
            == Some(true)
    }

    pub(super) fn parse_forward(&mut self, inbound: &Value, index: usize) -> ForwardSettings {
        let path = format!("$.inbounds[{index}]");
        let settings_path = format!("{path}.settings");
        let empty = Value::Object(serde_json::Map::new());
        let settings = match inbound.get("settings") {
            None | Some(Value::Null) => &empty,
            Some(settings @ Value::Object(_)) => settings,
            Some(_) => {
                self.error(settings_path.clone(), "settings must be an object");
                &empty
            }
        };
        self.reject_unknown_fields(settings, &settings_path, &surface::FORWARD_SETTINGS);
        if settings
            .get("followRedirect")
            .is_some_and(|value| !value.is_null() && !value.is_boolean())
        {
            self.error(
                format!("{settings_path}.followRedirect"),
                "field `followRedirect` must be a boolean",
            );
        }
        // Fields Xray-core's DokodemoConfig does not have, which Go's JSON
        // decoding skips: v2rayN 6.x writes both on its `api` inbound.
        for key in ["udp", "allowTransparent"] {
            if let Some(value) = settings.get(key).filter(|value| !value.is_null()) {
                let field_path = format!("{settings_path}.{key}");
                if value.is_boolean() {
                    self.warning(
                        field_path,
                        format!("`{key}` is not a dokodemo-door field; Xray-core ignores it, and so does this core"),
                    );
                } else {
                    self.error(field_path, format!("field `{key}` must be a boolean"));
                }
            }
        }
        let (tcp, udp) = self.dokodemo_networks(settings, &path);

        // `address` replaces `rewriteAddress` unless null; `port` replaces
        // `rewritePort` unless 0.
        let address = match settings.get("address").filter(|value| !value.is_null()) {
            Some(address) => self.forward_address(address, format!("{settings_path}.address")),
            None => settings
                .get("rewriteAddress")
                .filter(|value| !value.is_null())
                .and_then(|address| {
                    self.forward_address(address, format!("{settings_path}.rewriteAddress"))
                }),
        };
        let port = self
            .forward_port(settings, "port", &settings_path)
            .filter(|port| *port != 0)
            .or_else(|| self.forward_port(settings, "rewritePort", &settings_path))
            .unwrap_or(0);

        if let Some(stream) = inbound.get("streamSettings").filter(|s| !s.is_null()) {
            self.validate_forward_stream(stream, &path);
        }

        ForwardSettings {
            tcp,
            udp,
            address,
            port,
        }
    }

    /// Xray-core's `Address`: a string, an IP literal (bracketed or not) or
    /// else a domain. Its `env:` form and an empty address are refused.
    fn forward_address(&mut self, value: &Value, path: String) -> Option<TargetAddr> {
        let Some(text) = value.as_str() else {
            self.error(path, "address must be a string");
            return None;
        };
        if text.starts_with("env:") {
            self.error(path, "`env:` addresses are unsupported");
            return None;
        }
        Self::forward_target_addr(text).or_else(|| {
            self.error(path, "address must not be empty");
            None
        })
    }

    fn forward_target_addr(text: &str) -> Option<TargetAddr> {
        let text = normalize_xray_address_text(text);
        if text.is_empty() {
            return None;
        }
        Some(
            text.parse::<IpAddr>()
                .map_or_else(|_| TargetAddr::Domain(text.to_owned()), TargetAddr::Ip),
        )
    }

    /// A Go `uint16`: a JSON integer from 0 through 65535, `null` as 0.
    fn forward_port(&mut self, settings: &Value, key: &str, settings_path: &str) -> Option<u16> {
        let value = settings.get(key).filter(|value| !value.is_null())?;
        match value.as_u64().and_then(|port| u16::try_from(port).ok()) {
            Some(port) => Some(port),
            None => {
                self.error(
                    format!("{settings_path}.{key}"),
                    format!("field `{key}` must be an integer from 0 through 65535"),
                );
                None
            }
        }
    }

    /// A forwarder listens with raw TCP and no transport security, so only
    /// those may be named; any socket option is refused, `tproxy` with a
    /// pointer to the TPROXY form.
    fn validate_forward_stream(&mut self, stream: &Value, path: &str) {
        let stream_path = format!("{path}.streamSettings");
        if !stream.is_object() {
            self.error(stream_path, "streamSettings must be an object");
            return;
        }
        self.reject_unknown_fields(stream, &stream_path, &surface::FORWARD_STREAM);
        if stream
            .get("network")
            .is_some_and(|n| !n.is_null() && !matches!(n.as_str(), Some("tcp" | "raw")))
            || stream
                .get("security")
                .is_some_and(|n| !n.is_null() && !matches!(n.as_str(), Some("" | "none")))
        {
            self.error(
                stream_path.clone(),
                "a dokodemo-door forwarder listens with raw transport and no transport security",
            );
        }
        let Some(sockopt) = stream.get("sockopt").filter(|s| !s.is_null()) else {
            return;
        };
        let sockopt_path = format!("{stream_path}.sockopt");
        let Some(sockopt) = sockopt.as_object() else {
            self.error(sockopt_path, "sockopt must be an object");
            return;
        };
        for key in sockopt.keys() {
            if key == "tproxy" {
                self.error(
                    format!("{sockopt_path}.tproxy"),
                    "a TPROXY listener needs settings.followRedirect=true; a forwarder takes no tproxy",
                );
            } else {
                self.error(
                    child_path(&sockopt_path, key),
                    format!(
                        "unsupported field `{key}`: a dokodemo-door forwarder takes no socket options"
                    ),
                );
            }
        }
    }

    /// Xray-core's `portMap`, keyed by the port a flow arrived on: an entry
    /// for this inbound's port replaces the destination's host and/or port
    /// with the nonempty parts of its `host:port` value. Every other key
    /// could only match on another listening port, which needs the port
    /// ranges this core does not take, and is refused.
    pub(super) fn apply_forward_port_map(
        &mut self,
        inbound: &Value,
        index: usize,
        inbound_port: u16,
        settings: &mut ForwardSettings,
    ) {
        let path = format!("$.inbounds[{index}].settings.portMap");
        let Some(port_map) = inbound
            .get("settings")
            .and_then(|settings| settings.get("portMap"))
            .filter(|value| !value.is_null())
        else {
            return;
        };
        let Some(port_map) = port_map.as_object() else {
            self.error(path, "portMap must be an object of strings");
            return;
        };
        for (key, value) in port_map {
            let entry_path = child_path(&path, key);
            let Some(value) = value.as_str() else {
                self.error(entry_path, "portMap values must be strings");
                continue;
            };
            // Xray-core refuses a value net.SplitHostPort cannot split.
            let (host, port) = match go_split_host_port(value) {
                Ok(parts) => parts,
                Err(reason) => {
                    self.error(entry_path, format!("invalid portMap `{value}`: {reason}"));
                    continue;
                }
            };
            let port = if port.is_empty() {
                None
            } else {
                // Xray-core reads it with strconv.Atoi and panics on text
                // that is not a number; a sign or a port out of range is
                // refused too.
                match port
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
                    .then(|| port.parse::<u16>().ok())
                    .flatten()
                {
                    Some(port) if port != 0 => Some(port),
                    _ => {
                        self.error(
                            entry_path,
                            format!(
                                "invalid portMap `{value}`: the port must be a number from 1 through 65535"
                            ),
                        );
                        continue;
                    }
                }
            };
            if inbound_port == 0 || *key != inbound_port.to_string() {
                self.error(
                    entry_path,
                    if inbound_port == 0 {
                        format!(
                            "portMap key `{key}` never matches: this inbound has no fixed port, and port ranges are unsupported"
                        )
                    } else {
                        format!(
                            "portMap key `{key}` never matches: this inbound listens only on port {inbound_port}, and port ranges are unsupported"
                        )
                    },
                );
                continue;
            }
            if let Some(host) = Self::forward_target_addr(host) {
                settings.address = Some(host);
            }
            if let Some(port) = port {
                settings.port = port;
            }
        }
    }
}
