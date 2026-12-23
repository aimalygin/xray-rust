- Synced the compatibility target with Xray-core v26.12.22 (`cb0b20ee`).
  VLESS/VMess `settings.multiplex` now carries exact pool sizes and reuse
  limits; freedom `firewall` supersedes `finalRules` and supports block
  `reply` bytes; `proxy-protocol`, XMC padding/channel/protocol/Yggdrasil and
  XDNS alphabet settings are parsed and validated; active CI/oracle pins were
  moved to `v26.12.22`. See `docs/xray-core-v26.12.22-migration.md` for the
  remaining runtime gaps and oracle regeneration work.
- Shadowsocks outbound `settings.servers` now fails closed with Xray-core
  v26.12.22's removed-feature error for every spelling (including mixed
  `address` + `servers`, null and empty arrays); a recorded six-case verdict
  corpus and parser comparison test cover it.
- v26.12.22 follow-up: decimal bandwidth units, XHTTP `scMaxEachPostBytes`
  validation, TUN `guid` validation, runtime XDNS custom alphabet and generic
  TCP `proxy-protocol` header emission are implemented and covered by tests.
- Top-level outbound `mux` now matches Xray-core v26.12.22: any JSON value is
  accepted, warned about and ignored; VLESS/VMess use `settings.multiplex`
  only, XDRIVE defaults to a 128-child pool, and MASQUE accepts absent/null/
  empty `address` as AnyIP.
- Refreshed the pinned Xray-core v26.12.22 oracle fixtures: all 55 Go-oracle
  fixtures reproduce; masquerade headers/version distribution now match the
  new Chrome/Firefox two-week release model and Edge User-Agent spacing, and
  active Rust test constants/version expectations match `cb0b20ee`.
