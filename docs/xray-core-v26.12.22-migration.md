# Xray-core v26.12.22 migration

Source baseline: Xray-core v26.11.9
(`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`, Go 1.27.3).
Target: v26.12.22 (`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`), Go 1.27.3.
The range has 97 commits, 640 files and `+35519/-28506` lines. Dated benchmark
and device-result reports keep their original source identities; the active
oracle and CI pins now name the new tag and commit.

## Rust changes in this sync

- **`settings.multiplex` for VLESS and VMess** (`infra/conf/vless.go`,
  `vmess.go`): `maxInnerConns`, `xudpMaxInnerConns`, `maxReuseTimes`,
  `xudpMaxReuseTimes` and `xudpProxyUDP443`. Both zero disables multiplexing,
  reuse limits default to 1024 and negative values/policy typos fail. The
  runtime uses the exact `maxInnerConns` (no longer normalizing 0..128 to 128)
  and honors separate TCP/UDP reuse limits. The legacy top-level `mux` is still
  accepted as a compatibility extension; v26.12.22 ignores it with a warning.
  The previous Vision/XHTTP UDP-only Mux restrictions were removed.
- **Freedom `firewall` and `reply`** (`infra/conf/freedom.go`): `firewall`
  replaces deprecated `finalRules` (warned, with `firewall` taking precedence
  even when empty). Block rules accept `reply` (`none`, `http`, `custom`
  standard base64); `BlockedStream` now delivers the configured HTTP 403 or
  custom bytes before holding and discarding traffic. `proxyProtocol` is
  documented as deprecated in favor of the TCP mask.
- **TCP `proxy-protocol` finalmask**: settings accept `version` 1 or 2 with 0
  defaulting to 2 and reject other values or malformed shapes. The runtime
  header emission from the generic mask is not wired yet (freedom's legacy
  `proxyProtocol` still works); tracked in `docs/xray-core-differences.md`.
- **XMC additions** (`infra/conf/transport_finalmask.go`): `paddings`,
  `noPadding`, `dataChannel`, `paddingChannel`, `protocolVersion` (0 or
  767..=777) and `yggdrasil` (`api`, `username`/`password`, `player`, `allow`
  UUIDs) are parsed and validated. The runtime mask still runs the legacy
  password login; custom padding/channels, protocol selection, Yggdrasil and
  the new padding preset are not executed yet.
- **XDNS `alphabet`**: a custom 32-character lower-case base32 alphabet is
  validated and stored; the runtime encoder still uses the standard alphabet.
- **Documentation/tooling**: `docs/config-contract.json` was regenerated,
  tooling fixtures cover `settings.multiplex` and firewall `reply`, and active
  oracle/CI version pins were moved to `v26.12.22` / `cb0b20ee...`.

## Verification performed

- `cargo test --locked -p xray-config --tests`: all suites pass, including
  new tests for embedded `settings.multiplex`, firewall reply parsing,
  XMC/XDNS additions, and the Shadowsocks `settings.servers` verdict corpus.
- `python3 scripts/check-config-verdicts.py /root/xray-real/xray-26.12.22
  tests/fixtures/shadowsocks/config-verdicts.json`: 6 of 6 recorded Xray
  v26.12.22 verdicts match.
- `cargo test --locked -p xray-core-rs --lib`: **988 passed, 0 failed, 4
  ignored**. `cargo check --locked --workspace --exclude xray-rust-fuzz` and
  strict clippy (`-D warnings -W clippy::perf -W clippy::suspicious`) and
  `cargo fmt --all -- --check` pass.
- Full Go oracle regeneration (`scripts/verify-oracle-fixtures.sh`) and the
  real-Xray gates were not completed for this tag before handoff: many
  persisted verdict/primitives files were updated only in their recorded
  commit metadata, so their verdict values must be regenerated with the
  `cb0b20ee` binary before treating them as fresh oracle evidence.

## Upstream v26.12.22 behaviour not fully ported yet

- Shadowsocks `settings.servers` is now rejected on every spelling (alone,
  mixed with flat fields, null or empty) with the Xray-core v26.12.22
  removed-feature error, checked by `tests/fixtures/shadowsocks/config-verdicts.json`
  and its parser comparison test. Other removed legacy config forms
  (HTTP/SOCKS/Trojan `servers`, VLESS/VMess `vnext`, blackhole alias) remain
  accepted as compatibility extensions here; the new Xray-core rejects them.
  Runtime fields such as `h2Params` are still accepted without full wire
  behavior.
- Vision record boundaries, Chromium TLS impersonation defaults, uTLS profile
  updates, newer XHTTP `scMaxEachPostBytes` defaults and bandwidth parsing are
  not fully synchronized.
- New TURN finalmask and XMC Yggdrasil/padding wire execution are not
  implemented; unsupported combinations remain fail-closed where enforced.
