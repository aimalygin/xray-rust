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
  and honors separate TCP/UDP reuse limits. The legacy top-level outbound
  `mux` is accepted with Xray's warning and ignored for every JSON value
  (including `42`, null and objects); only VLESS/VMess `settings.multiplex`
  enables Mux, and XDRIVE gets a default 128-child pool when it is absent.
  The previous Vision/XHTTP UDP-only Mux restrictions were removed.
- **Freedom `firewall` and `reply`** (`infra/conf/freedom.go`): `firewall`
  replaces deprecated `finalRules` (warned, with `firewall` taking precedence
  even when empty). Block rules accept `reply` (`none`, `http`, `custom`
  standard base64); `BlockedStream` now delivers the configured HTTP 403 or
  custom bytes before holding and discarding traffic. `proxyProtocol` is
  documented as deprecated in favor of the TCP mask.
- **TCP `proxy-protocol` finalmask**: settings accept `version` 1 or 2 with 0
  defaulting to 2 and reject other values or malformed shapes. The runtime
  now writes the v1/v2 TCP header on direct and chained carriers before the
  other masks (freedom's legacy `proxyProtocol` remains supported, avoiding a
  duplicate mask).
- **XMC additions** (`infra/conf/transport_finalmask.go`): `paddings`,
  `noPadding`, `dataChannel`, `paddingChannel`, `protocolVersion` (0 or
  767..=777) and `yggdrasil` (`api`, `username`/`password`, `player`, `allow`
  UUIDs) are parsed and validated. The runtime mask still runs the legacy
  password login; custom padding/channels, protocol selection, Yggdrasil and
  the new padding preset are not executed yet.
- **XDNS `alphabet`**: a custom 32-character lower-case base32 alphabet is
  validated, stored from config into transport, and used by the runtime
  encoder/decoder for query names.
- **Browser masquerade defaults**: ported Xray-core v26.12.22's 16-day
  Chrome/Firefox version cadence (anchors 153/155, seven-day rollout and
  42-day late-update spread) and the `Edg/` separator space; refreshed the
  masquerade headers and version-distribution Go-oracle fixtures.
- **Documentation/tooling**: `docs/config-contract.json` was regenerated,
  tooling fixtures cover `settings.multiplex` and firewall `reply`, and active
  oracle/CI version pins were moved to `v26.12.22` / `cb0b20ee...`.

## Verification performed

- `cargo test --locked -p xray-config --tests`: all suites pass, including
  new tests for embedded `settings.multiplex`, firewall reply parsing,
  XMC/XDNS additions, XDNS custom alphabet, TCP `proxy-protocol`, TUN `guid`,
  decimal bandwidth units and the Shadowsocks `settings.servers` verdict
  corpus.
- `cargo test --locked -p xray-transport --lib`: **865 passed, 0 failed**,
  including the new custom-XDNS-alphabet and resolved-carrier PROXY-header
  tests; `stream_http_headers_tests` **23 passed**.
- `scripts/verify-oracle-fixtures.sh`: **55 of 55 fixtures reproduced** with
  Xray-core v26.12.22, including refreshed masquerade and gRPC fixtures.
- `python3 scripts/check-config-verdicts.py /root/xray-real/xray-26.12.22`
  recorded fresh v26.12.22 verdicts for the mux, masque and xdrive corpora and
  rechecked the Shadowsocks corpus (6 of 6).
- `cargo test --locked -p xray-core-rs --lib`: **987 passed, 0 failed, 4
  ignored**. `cargo check --locked --workspace --exclude xray-rust-fuzz` and
  strict clippy (`-D warnings -W clippy::perf -W clippy::suspicious`) and
  `cargo fmt --all -- --check` pass.
- Full workspace tests ran locally with all code suites passing; two
  xray-ffi mobile artifact checks require LF checkouts and fail only on a
  Windows CRLF working copy. Full real-Xray live interop gates beyond the
  recorded config-verdict corpora were not completed.

## Upstream v26.12.22 behaviour not fully ported yet

- Shadowsocks `settings.servers` is now rejected on every spelling (alone,
  mixed with flat fields, null or empty) with the Xray-core v26.12.22
  removed-feature error, checked by `tests/fixtures/shadowsocks/config-verdicts.json`
  and its parser comparison test. Other removed legacy config forms
  (HTTP/SOCKS/Trojan `servers`, VLESS/VMess `vnext`, blackhole alias) remain
  accepted as compatibility extensions here; the new Xray-core rejects them.
  Top-level `mux` now matches v26.12.22 (warning and ignore).
  Runtime fields such as `h2Params` are still accepted without full wire
  behavior.
- Vision record boundaries, Chromium TLS/QUIC impersonation defaults, uTLS
  profile updates and XHTTP `h2Params` runtime handling are not fully
  synchronized. The v26.12.22 decimal bandwidth units, `scMaxEachPostBytes`
  range checks, TUN `guid` validation, top-level `mux` ignoring, MASQUE AnyIP
  address defaults, browser masquerade header defaults and TCP
  `proxy-protocol` / XDNS `alphabet` runtime support are synchronized.
- New TURN finalmask and XMC Yggdrasil/padding wire execution are not
  implemented; unsupported combinations remain fail-closed where enforced.
