//! An outbound's Mux.Cool pools: `settings.multiplex`, which Xray-core has
//! since v26.12.22 for VLESS and VMess, and the top-level `mux` before it.
//! Xray-core now ignores the latter with a warning; here it still works for
//! VLESS and VMess, so profiles written for older releases keep their pools.
use super::*;
use crate::{legacy_mux_concurrency, MuxSettings, MuxUdp443};
use std::num::NonZeroU16;

impl Parser<'_> {
    pub(super) fn parse_outbound_mux(
        &mut self,
        outbound: &Value,
        index: usize,
        settings: &OutboundSettings,
        stream: &StreamSettings,
    ) -> Option<MuxSettings> {
        let path = format!("$.outbounds[{index}]");
        let legacy = self.parse_legacy_mux(outbound, &path);
        let pools = matches!(
            settings,
            OutboundSettings::Vless(_) | OutboundSettings::Vmess(_)
        );
        if !pools {
            if legacy.is_some() {
                self.warning(
                    format!("{path}.mux"),
                    "`mux` is ignored: Xray-core v26.12.22 multiplexes VLESS and VMess only, and its servers no longer take Mux connections over other protocols",
                );
            }
            return None;
        }
        let vision = matches!(settings, OutboundSettings::Vless(vless)
            if vless.users.first().is_some_and(|user| user.flow.is_some()));
        let xhttp = matches!(&stream.transport, StreamTransport::Xhttp(_));

        let multiplex = outbound
            .pointer("/settings/multiplex")
            .filter(|multiplex| !multiplex.is_null());
        if let Some(multiplex) = multiplex {
            if legacy.is_some() {
                self.warning(
                    format!("{path}.mux"),
                    "`mux` is ignored: `settings.multiplex` takes its place",
                );
            }
            let path = format!("{path}.settings.multiplex");
            let mux = self.parse_multiplex(multiplex, &path)?;
            if mux.concurrency > 0 && vision {
                self.error(
                    format!("{path}.maxInnerConns"),
                    "a VLESS Vision server takes only UDP over Mux; leave maxInnerConns at 0 and use xudpMaxInnerConns",
                );
            } else if mux.concurrency > 0 && xhttp {
                self.warning(
                    format!("{path}.maxInnerConns"),
                    "XHTTP already multiplexes its connections, and servers older than Xray-core v26.12.22 take only UDP over Mux there",
                );
            }
            return Some(mux);
        }

        let mux = legacy?;
        // Xray's VLESS inbound for a Vision account, and its XHTTP inbound
        // before v26.12.22, restrict a Mux.Cool connection to UDP children
        // and break the whole connection on the first TCP child.
        if mux.concurrency > 0 && xhttp {
            self.error(
                format!("{path}.mux.concurrency"),
                "XHTTP requires negative TCP Mux concurrency; use xudpConcurrency for UDP pooling",
            );
        } else if mux.concurrency > 0 && vision {
            self.error(
                format!("{path}.mux.concurrency"),
                "VLESS Vision requires negative TCP Mux concurrency; use xudpConcurrency for UDP pooling",
            );
        }
        Some(mux)
    }

    /// `settings.multiplex` as `MultiplexConfig.Build` reads it; `None` when
    /// both pools are off.
    fn parse_multiplex(&mut self, multiplex: &Value, path: &str) -> Option<MuxSettings> {
        if !multiplex.is_object() {
            self.error(path, "field `multiplex` must be an object");
            return None;
        }
        self.reject_unknown_fields(multiplex, path, &surface::MULTIPLEX);
        let concurrency = self.multiplex_number(multiplex, "maxInnerConns", i16::MAX.into(), path);
        let xudp_concurrency =
            self.multiplex_number(multiplex, "xudpMaxInnerConns", i16::MAX.into(), path);
        let reuse = self.multiplex_number(multiplex, "maxReuseTimes", i32::MAX, path);
        let xudp_reuse = self.multiplex_number(multiplex, "xudpMaxReuseTimes", i32::MAX, path);
        let udp443 = self.mux_udp443(multiplex, path);
        let (concurrency, xudp_concurrency) = (concurrency?, xudp_concurrency?);
        let (reuse, xudp_reuse, udp443) = (reuse?, xudp_reuse?, udp443?);
        if concurrency == 0 && xudp_concurrency == 0 {
            return None;
        }
        // Session ids are 16 bits wide, so Xray-core's connections take no
        // more children than that either.
        let reuse_times = |times: i32| {
            NonZeroU16::new(u16::try_from(times).unwrap_or(u16::MAX))
                .unwrap_or(MuxSettings::DEFAULT_REUSE_TIMES)
        };
        Some(MuxSettings {
            concurrency: concurrency as i16,
            xudp_concurrency: xudp_concurrency as i16,
            udp443,
            max_reuse_times: reuse_times(reuse),
            xudp_max_reuse_times: reuse_times(xudp_reuse),
        })
    }

    /// One of `multiplex`'s numbers, null and absent being zero.
    fn multiplex_number(
        &mut self,
        multiplex: &Value,
        key: &str,
        max: i32,
        path: &str,
    ) -> Option<i32> {
        let value = match multiplex.get(key) {
            None | Some(Value::Null) => return Some(0),
            Some(value) => value,
        };
        let number = value
            .as_i64()
            .and_then(|number| i32::try_from(number).ok())
            .filter(|number| (0..=max).contains(number));
        if number.is_none() {
            self.error(
                format!("{path}.{key}"),
                format!("field `{key}` must be an integer from 0 to {max}"),
            );
        }
        number
    }

    fn mux_udp443(&mut self, mux: &Value, path: &str) -> Option<MuxUdp443> {
        let path = format!("{path}.xudpProxyUDP443");
        match self.nullable_string_at(mux, "xudpProxyUDP443", path.clone())? {
            "" | "reject" => Some(MuxUdp443::Reject),
            "allow" => Some(MuxUdp443::Allow),
            "skip" => Some(MuxUdp443::Skip),
            _ => {
                self.error(path, "unsupported Mux UDP/443 policy");
                None
            }
        }
    }

    /// The top-level `mux`, checked as Xray-core v26.11.9 read it; `None`
    /// unless it is enabled.
    fn parse_legacy_mux(&mut self, outbound: &Value, outbound_path: &str) -> Option<MuxSettings> {
        let mux = outbound.get("mux").filter(|mux| !mux.is_null())?;
        let path = format!("{outbound_path}.mux");
        if !mux.is_object() {
            self.error(path, "outbound mux must be an object");
            return None;
        }
        self.reject_unknown_fields(mux, &path, &surface::MUX);
        let enabled = self
            .optional_bool_at(mux, "enabled", format!("{path}.enabled"))
            .unwrap_or(false);
        let mut numbers = [0i16; 2];
        for (slot, key) in numbers.iter_mut().zip(["concurrency", "xudpConcurrency"]) {
            if let Some(value) = mux.get(key) {
                // Xray-core decodes both into an int16.
                if let Some(n) = value.as_i64().and_then(|n| i16::try_from(n).ok()) {
                    *slot = n;
                } else {
                    self.error(
                        format!("{path}.{key}"),
                        "Mux concurrency must be an integer between -32768 and 32767",
                    );
                }
            }
        }
        let udp443 = self.mux_udp443(mux, &path).unwrap_or(MuxUdp443::Reject);
        enabled.then_some(MuxSettings {
            concurrency: legacy_mux_concurrency(numbers[0]),
            xudp_concurrency: numbers[1],
            udp443,
            max_reuse_times: MuxSettings::DEFAULT_REUSE_TIMES,
            xudp_max_reuse_times: MuxSettings::DEFAULT_REUSE_TIMES,
        })
    }
}
