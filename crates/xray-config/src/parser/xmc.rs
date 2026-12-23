//! The `xmc` finalmask, as Xray-core v26.10.31's `XMC.Build` reads it.
use super::*;
use crate::{XmcMask, XmcPaddingTurn, XmcProfile, XmcYggdrasil, XmcYggdrasilAllow};

/// The longest password Xray-core's client can send: RSA-1024 with PKCS #1
/// v1.5 carries 117 bytes, and the server's verify token takes four.
pub(super) const MAX_XMC_PASSWORD: usize = 113;

impl Parser<'_> {
    /// `XMC`: `hostname`, `password` and `profiles`, with v26.12.22's
    /// padding, channel, protocol and Yggdrasil settings.
    pub(super) fn parse_xmc(&mut self, settings: &Value, path: &str) -> Option<XmcMask> {
        let empty = Value::Object(Default::default());
        let settings = match settings {
            Value::Null => &empty,
            Value::Object(_) => settings,
            _ => {
                self.error(path, "xmc settings must be an object or null");
                return None;
            }
        };
        self.reject_unknown_fields(settings, path, &surface::XMC_MASK);
        let hostname = self.nullable_string_at(settings, "hostname", format!("{path}.hostname"));
        let password = self.nullable_string_at(settings, "password", format!("{path}.password"));
        let profiles = self.xmc_profiles(settings, &format!("{path}.profiles"));
        let no_padding = match settings.get("noPadding") {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.error(
                    format!("{path}.noPadding"),
                    "field `noPadding` must be a boolean",
                );
                None
            }
        };
        let paddings = self.xmc_paddings(settings, path);
        let data_channel =
            self.nullable_string_at(settings, "dataChannel", format!("{path}.dataChannel"));
        let padding_channel =
            self.nullable_string_at(settings, "paddingChannel", format!("{path}.paddingChannel"));
        let protocol_version = match settings.get("protocolVersion") {
            None | Some(Value::Null) => Some(0),
            Some(raw) => raw.as_u64().and_then(|v| u32::try_from(v).ok()),
        };
        if protocol_version.is_none() {
            self.error(
                format!("{path}.protocolVersion"),
                "field `protocolVersion` must fit in u32",
            );
            return None;
        }
        let protocol_version = protocol_version.unwrap();
        if !matches!(protocol_version, 0 | 767..=777) {
            self.error(
                format!("{path}.protocolVersion"),
                format!("unsupported protocol version {protocol_version} (supported: 767 (1.21.1) to 777 (26.3))"),
            );
            return None;
        }
        let yggdrasil = self.xmc_yggdrasil(settings, path)?;
        let (hostname, password, profiles, no_padding, paddings, data_channel, padding_channel) = (
            hostname?,
            password?,
            profiles?,
            no_padding?,
            paddings?,
            data_channel?,
            padding_channel?,
        );
        let mut valid = true;
        let data_channel = if data_channel.is_empty() {
            "xmc:data"
        } else {
            data_channel
        };
        let padding_channel = if padding_channel.is_empty() {
            "xmc:pad"
        } else {
            padding_channel
        };
        for (key, channel) in [
            ("dataChannel", data_channel),
            ("paddingChannel", padding_channel),
        ] {
            if let Err(message) = validate_xmc_channel(channel) {
                self.error(format!("{path}.{key}"), message);
                valid = false;
            }
        }
        if data_channel == padding_channel {
            self.error(
                path,
                format!("data and padding channels must differ: \"{data_channel}\""),
            );
            valid = false;
        }
        // Go distinguishes an absent `paddings` pointer from an explicit empty
        // array; the latter disables padding just like `noPadding`.
        let paddings_explicit = settings.get("paddings").is_some_and(|v| v.is_array());
        let paddings_turns = paddings.as_deref().unwrap_or(&[]);
        if no_padding && !paddings_turns.is_empty() {
            self.error(
                path,
                "minecraft padding: noPadding and paddings are exclusive",
            );
            valid = false;
        }
        let effective_no_padding = no_padding || (paddings_explicit && paddings_turns.is_empty());
        if !effective_no_padding && !paddings_turns.is_empty() {
            if let Err(message) = validate_xmc_paddings(paddings_turns) {
                self.error(format!("{path}.paddings"), message);
                valid = false;
            }
        }
        // Yggdrasil mode does not use the password or profiles for the
        // transport key; legacy mode requires both.
        if yggdrasil.is_none() {
            if profiles.is_empty() {
                self.error(
                    format!("{path}.profiles"),
                    "minecraft profiles are required",
                );
                valid = false;
            }
            if password.is_empty() {
                self.error(format!("{path}.password"), "empty password");
                valid = false;
            } else if password.len() > MAX_XMC_PASSWORD {
                self.error(
                    format!("{path}.password"),
                    format!(
                        "an xmc password is at most {MAX_XMC_PASSWORD} bytes, which RSA-1024 carries beside the server's verify token"
                    ),
                );
                valid = false;
            }
        }
        valid.then(|| XmcMask {
            hostname: hostname.to_owned(),
            password: password.to_owned().into(),
            profiles,
            no_padding: effective_no_padding,
            paddings: paddings.unwrap_or_default(),
            data_channel: data_channel.to_owned(),
            padding_channel: padding_channel.to_owned(),
            protocol_version,
            yggdrasil,
        })
    }

    /// `paddings`: absent or null keeps the preset; an array (including an
    /// empty one) replaces it. Each turn validates as XMC.ValidatePadding.
    fn xmc_paddings(
        &mut self,
        settings: &Value,
        path: &str,
    ) -> Option<Option<Vec<XmcPaddingTurn>>> {
        let raw = match settings.get("paddings") {
            None | Some(Value::Null) => return Some(None),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.error(
                    format!("{path}.paddings"),
                    "paddings must be an array or null",
                );
                return None;
            }
        };
        let mut turns = Vec::with_capacity(raw.len());
        let mut valid = true;
        for (i, item) in raw.iter().enumerate() {
            let turn_path = format!("{path}.paddings[{i}]");
            if !item.is_object() {
                self.error(turn_path, "a padding turn must be an object");
                valid = false;
                continue;
            }
            let length = self.nullable_string_at(item, "length", format!("{turn_path}.length"));
            let direction =
                self.nullable_string_at(item, "direction", format!("{turn_path}.direction"));
            let delay = self.nullable_string_at(item, "delay", format!("{turn_path}.delay"));
            let (Some(length), Some(direction), Some(delay)) = (length, direction, delay) else {
                valid = false;
                continue;
            };
            let Some((length_min, length_max)) = parse_range_i64(length) else {
                self.error(
                    format!("{turn_path}.length"),
                    format!("invalid range string: {length}"),
                );
                valid = false;
                continue;
            };
            let Some((delay_min, delay_max)) = parse_range_i64(delay) else {
                self.error(
                    format!("{turn_path}.delay"),
                    format!("invalid range string: {delay}"),
                );
                valid = false;
                continue;
            };
            let direction_value = match direction {
                "c2s" | "client-to-server" => 1,
                "s2c" | "server-to-client" => 2,
                _ => {
                    self.error(
                        format!("{turn_path}.direction"),
                        format!("invalid direction {direction:?} (must be \"c2s\" or \"s2c\")"),
                    );
                    valid = false;
                    continue;
                }
            };
            turns.push(XmcPaddingTurn {
                length_min,
                length_max,
                direction: direction_value,
                delay_min,
                delay_max,
            });
        }
        valid.then_some(Some(turns))
    }

    fn xmc_yggdrasil(&mut self, settings: &Value, path: &str) -> Option<Option<XmcYggdrasil>> {
        let raw = match settings.get("yggdrasil") {
            None | Some(Value::Null) => return Some(None),
            Some(raw @ Value::Object(_)) => raw,
            Some(_) => {
                self.error(
                    format!("{path}.yggdrasil"),
                    "field `yggdrasil` must be an object or null",
                );
                return None;
            }
        };
        let ypath = format!("{path}.yggdrasil");
        let api = self.nullable_string_at(raw, "api", format!("{ypath}.api"))?;
        let username = self.nullable_string_at(raw, "username", format!("{ypath}.username"))?;
        let password = self.nullable_string_at(raw, "password", format!("{ypath}.password"))?;
        let player = self.nullable_string_at(raw, "player", format!("{ypath}.player"))?;
        if api.is_empty() {
            self.error(format!("{ypath}.api"), "empty minecraft yggdrasil api");
            return None;
        }
        let Some((scheme, rest)) = api.split_once("://") else {
            self.error(format!("{ypath}.api"), "invalid minecraft yggdrasil api");
            return None;
        };
        if scheme != "http" && scheme != "https" {
            self.error(
                format!("{ypath}.api"),
                format!("invalid minecraft yggdrasil api scheme: {scheme:?}"),
            );
            return None;
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            self.error(
                format!("{ypath}.api"),
                "invalid minecraft yggdrasil api: missing host",
            );
            return None;
        }
        if api.contains('?') || api.contains('#') {
            self.error(
                format!("{ypath}.api"),
                "invalid minecraft yggdrasil api: query and fragment are not allowed",
            );
            return None;
        }
        if username.is_empty() != password.is_empty() {
            self.error(
                &ypath,
                "minecraft yggdrasil username and password must be set together",
            );
            return None;
        }
        if !player.is_empty() && !valid_xmc_username(player) {
            self.error(
                format!("{ypath}.player"),
                format!("invalid minecraft yggdrasil player: {player:?}"),
            );
            return None;
        }
        let allow = match raw.get("allow") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut allow = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let item_path = format!("{ypath}.allow[{i}]");
                    if !item.is_object() {
                        self.error(item_path, "a yggdrasil allow entry must be an object");
                        return None;
                    }
                    let uuid =
                        self.nullable_string_at(item, "uuid", format!("{item_path}.uuid"))?;
                    let name =
                        self.nullable_string_at(item, "name", format!("{item_path}.name"))?;
                    let Some(uuid) = crate::xray_uuid::parse_google(uuid) else {
                        self.error(
                            format!("{item_path}.uuid"),
                            format!("minecraft yggdrasil allow {i}: invalid UUID"),
                        );
                        return None;
                    };
                    if allow
                        .iter()
                        .any(|entry: &XmcYggdrasilAllow| entry.uuid == uuid)
                    {
                        continue;
                    }
                    allow.push(XmcYggdrasilAllow {
                        uuid,
                        name: name.to_owned(),
                    });
                }
                allow
            }
            Some(_) => {
                self.error(
                    format!("{ypath}.allow"),
                    "field `allow` must be an array or null",
                );
                return None;
            }
        };
        Some(Some(XmcYggdrasil {
            api: api.trim_end_matches('/').to_owned(),
            username: username.to_owned(),
            password: password.to_owned().into(),
            player: player.to_owned(),
            allow,
        }))
    }

    /// `profiles`: null or an array of profiles, a null entry read as an
    /// empty profile, which has no valid username.
    fn xmc_profiles(&mut self, settings: &Value, path: &str) -> Option<Vec<XmcProfile>> {
        let items = match settings.get("profiles") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.error(path, "xmc profiles must be an array or null");
                return None;
            }
        };
        let empty = Value::Object(Default::default());
        let mut profiles = Vec::with_capacity(items.len());
        let mut valid = true;
        for (i, item) in items.iter().enumerate() {
            let item_path = format!("{path}[{i}]");
            let item = match item {
                Value::Null => &empty,
                Value::Object(_) => item,
                _ => {
                    self.error(item_path, "an xmc profile must be an object or null");
                    valid = false;
                    continue;
                }
            };
            match self.xmc_profile(item, &item_path) {
                Some(profile) => profiles.push(profile),
                None => valid = false,
            }
        }
        valid.then_some(profiles)
    }

    /// `XMCProfile.Build`.
    fn xmc_profile(&mut self, profile: &Value, path: &str) -> Option<XmcProfile> {
        self.reject_unknown_fields(profile, path, &surface::XMC_PROFILE);
        let field = |parser: &mut Self, key: &str| {
            parser
                .nullable_string_at(profile, key, format!("{path}.{key}"))
                .map(str::to_owned)
        };
        let username = field(self, "username");
        let uuid = field(self, "uuid");
        let textures_value = field(self, "texturesValue");
        let textures_signature = field(self, "texturesSignature");
        let (username, uuid, textures_value, textures_signature) =
            (username?, uuid?, textures_value?, textures_signature?);
        let name_valid = (3..=16).contains(&username.len())
            && username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !name_valid {
            self.error(
                format!("{path}.username"),
                format!("invalid minecraft profile username: {username:?}"),
            );
            return None;
        }
        let Some(uuid) = crate::xray_uuid::parse_google(&uuid) else {
            self.error(format!("{path}.uuid"), "invalid minecraft profile UUID");
            return None;
        };
        if textures_value.is_empty() || textures_signature.is_empty() {
            self.error(path, "incomplete minecraft profile textures");
            return None;
        }
        Some(XmcProfile {
            username,
            uuid,
            textures_value,
            textures_signature,
        })
    }
}

fn parse_range_i64(raw: &str) -> Option<(i64, i64)> {
    if let Ok(value) = raw.parse::<i64>() {
        return Some((value, value));
    }
    if raw.is_empty() {
        return Some((0, 0));
    }
    let split = if let Some(rest) = raw.strip_prefix('-') {
        let dash = rest.find('-')?;
        1 + dash
    } else {
        raw.find('-')?
    };
    let left = raw[..split].parse::<i64>().ok()?;
    let right = raw[split + 1..].parse::<i64>().ok()?;
    Some((left, right))
}

fn validate_xmc_channel(channel: &str) -> Result<(), String> {
    if channel.is_empty() {
        return Err("empty channel id".into());
    }
    if channel.len() > 128 {
        return Err(format!("channel id {channel:?} is longer than 128 bytes"));
    }
    let Some((namespace, path)) = channel.split_once(':') else {
        return Err(format!("channel id {channel:?} is not namespace:path"));
    };
    if path.contains(':') {
        return Err(format!("channel id {channel:?} is not namespace:path"));
    }
    let namespace_ok = !namespace.is_empty()
        && namespace != ".."
        && namespace.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        });
    if !namespace_ok {
        return Err(format!(
            "channel id {channel:?} has an invalid namespace: only a-z, 0-9, '_', '.' and '-' are allowed, and it cannot be \"..\""
        ));
    }
    if namespace == "minecraft" {
        return Err(format!(
            "channel id {channel:?} uses the vanilla \"minecraft\" namespace; vanilla custom payload ids belong to the game"
        ));
    }
    if path.is_empty()
        || !path.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(format!(
            "channel id {channel:?} has an invalid path: only a-z, 0-9, '_', '-', '.' and '/' are allowed"
        ));
    }
    Ok(())
}

fn valid_xmc_username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_xmc_paddings(turns: &[XmcPaddingTurn]) -> Result<(), String> {
    const MAX_TURNS: usize = 256;
    const MAX_TURN_LENGTH: i64 = 8 * 1024 * 1024;
    const MAX_TOTAL_LENGTH: i64 = 64 << 20;
    const MAX_DELAY_MS: i64 = 110_000;
    if turns.len() > MAX_TURNS {
        return Err(format!(
            "too many padding turns: {} (at most {MAX_TURNS})",
            turns.len()
        ));
    }
    let mut total_length = 0i64;
    let mut total_delay = 0i64;
    for (i, turn) in turns.iter().enumerate() {
        if turn.length_min < 1
            || turn.length_max < turn.length_min
            || turn.length_max > MAX_TURN_LENGTH
        {
            return Err(format!("invalid padding length range at turn {i}"));
        }
        if turn.delay_min < 0 || turn.delay_max < turn.delay_min {
            return Err(format!(
                "invalid padding delay range {}-{} at turn {i} (must be non-negative and ordered)",
                turn.delay_min, turn.delay_max
            ));
        }
        if turn.delay_max > MAX_DELAY_MS {
            return Err(format!(
                "padding delay range {}-{} at turn {i} is too large",
                turn.delay_min, turn.delay_max
            ));
        }
        total_length += turn.length_max;
        if total_length > MAX_TOTAL_LENGTH {
            return Err(format!(
                "padding turns are longer than {MAX_TOTAL_LENGTH} bytes in total"
            ));
        }
        total_delay += turn.delay_max;
        if total_delay > MAX_DELAY_MS {
            return Err("padding pauses are longer than 1m50s in total".into());
        }
    }
    Ok(())
}
