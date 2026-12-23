use super::*;
use crate::VmessOutboundSettings;
impl Parser<'_> {
    pub(super) fn parse_vmess_settings(
        &mut self,
        outbound: &Value,
        index: usize,
    ) -> Option<VmessOutboundSettings> {
        let root = format!("$.outbounds[{index}].settings");
        let Some(settings) = outbound.get("settings").filter(|v| v.is_object()) else {
            self.error(root, "VMess settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &root, &surface::VMESS);
        let multiplex = self.parse_settings_multiplex(settings, &root);
        // As in Xray-core, a non-null `address` puts the server and its user
        // in `settings`, and `vnext` is not read.
        let flattened = settings
            .get("address")
            .is_some_and(|address| !address.is_null());
        let vnext = settings.get("vnext").filter(|vnext| !vnext.is_null());
        if flattened && vnext.is_some_and(|vnext| !vnext.is_array()) {
            self.error(
                format!("{root}.vnext"),
                "field `vnext` must be an array or null",
            );
            return None;
        }
        let (server, user, path, user_path) = if let Some(vnext) = vnext.filter(|_| !flattened) {
            let Some(servers) = vnext.as_array().filter(|v| v.len() == 1) else {
                self.error(format!("{root}.vnext"), "VMess requires exactly one server");
                return None;
            };
            let path = format!("{root}.vnext[0]");
            if !servers[0].is_object() {
                self.error(path, "VMess server must be an object");
                return None;
            }
            self.reject_unknown_fields(&servers[0], &path, &surface::VMESS_SERVER);
            let Some(users) = servers[0]
                .get("users")
                .and_then(Value::as_array)
                .filter(|v| v.len() == 1)
            else {
                self.error(format!("{path}.users"), "VMess requires exactly one user");
                return None;
            };
            let user_path = format!("{path}.users[0]");
            if !users[0].is_object() {
                self.error(user_path, "VMess user must be an object");
                return None;
            }
            self.reject_unknown_fields(&users[0], &user_path, &surface::VMESS_USER);
            (&servers[0], &users[0], path, user_path)
        } else {
            (settings, settings, root.clone(), root)
        };
        let Some(address) = self.string_at(server, "address") else {
            self.error(format!("{path}.address"), "VMess requires an address");
            return None;
        };
        let address = normalize_xray_address_text(address);
        if address.is_empty()
            || address.len() > 255
            || address.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            self.error(format!("{path}.address"), "invalid VMess address");
            return None;
        }
        let server_address = address
            .parse::<IpAddr>()
            .map_or_else(|_| TargetAddr::Domain(address.into()), TargetAddr::Ip);
        let port = self.u16_at(server, "port", format!("{path}.port"))?;
        if port == 0 {
            self.error(format!("{path}.port"), "VMess port must be nonzero");
        }
        // A UUID, or 1 to 30 bytes of text that name one, as Xray-core's
        // `uuid.ParseString` reads it.
        let Some(id) = self.string_at(user, "id").and_then(crate::xray_uuid::parse) else {
            self.error(format!("{user_path}.id"), "VMess requires a UUID");
            return None;
        };
        let user_id = zeroize::Zeroizing::new(*id.as_bytes());
        // Xray-core v26.11.9's `VMessAccount` has no alterId field: whatever
        // it holds is ignored and the AEAD header is always used.
        // `VMessAccount.Build` lowercases security and reads every value but
        // aes-128-gcm and chacha20-poly1305, none and zero included, as auto.
        let security = self
            .nullable_string_at(user, "security", format!("{user_path}.security"))?
            .to_ascii_lowercase();
        let security = match security.as_str() {
            "aes-128-gcm" | "chacha20-poly1305" => security,
            _ => "auto".to_owned(),
        };
        let mut options = xray_proxy::vmess::Options::default();
        if let Some(experiments) =
            self.optional_string_at(user, "experiments", format!("{user_path}.experiments"))
        {
            for option in experiments.split('|').filter(|v| !v.is_empty()) {
                match option {
                    "AuthenticatedLength" if !options.authenticated_length => {
                        options.authenticated_length = true
                    }
                    "NoTerminationSignal" if !options.no_termination_signal => {
                        options.no_termination_signal = true
                    }
                    _ => {
                        self.error(
                            format!("{user_path}.experiments"),
                            "unsupported or duplicate VMess experiment",
                        );
                        break;
                    }
                }
            }
        }
        let level = self
            .optional_u32_at(user, "level", format!("{user_path}.level"))
            .unwrap_or_default();
        self.optional_string_at(user, "email", format!("{user_path}.email"));
        Some(VmessOutboundSettings {
            multiplex,
            server: server_address,
            port,
            user_id,
            security,
            options,
            level,
        })
    }
}
