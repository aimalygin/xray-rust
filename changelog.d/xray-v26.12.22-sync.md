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
