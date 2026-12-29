- **The Xray-core reference is now v26.12.22**
  ([migration record](docs/xray-core-v26.12.22-migration.md)). Profiles written
  for older releases keep working: `vnext`, `servers`, `proxySettings` and the
  top-level `mux` of VLESS and VMess are still read, though the new Xray-core
  dropped them.
  - VLESS and VMess take `settings.multiplex` (`maxInnerConns`,
    `xudpMaxInnerConns`, `maxReuseTimes`, `xudpMaxReuseTimes`,
    `xudpProxyUDP443`), which wins over `mux`.
  - Freedom takes `firewall`, the new name of `finalRules`, with a `reply` for
    blocked connections and UDP flows. `finalRules` still works, with a
    deprecation warning.
  - The `proxy-protocol` TCP mask writes a PROXY protocol header on proxy
    connections, freedom's and MASQUE's over HTTP/2.
  - xdns takes an `alphabet` and sends names outside ASCII in Punycode. For
    such a name an older server needs the Punycode form in its own settings.
  - MASQUE reads an absent or empty `address` as `0.0.0.0` instead of failing
    the configuration.
  - Browser headers follow the two-week releases of Chrome and Firefox, and the
    QUIC handshake carries Chrome's `trust_anchors` extension.
- **Changed: Mux over Trojan and Shadowsocks is ignored with a warning**, as in
  Xray-core v26.12.22, whose servers drop such connections. Shadowsocks UDP
  then leaves as datagrams to the server's port, also when TCP uses WebSocket
  or gRPC, and no longer passes an HTTP proxy or a freedom outbound it is
  chained through. UDP/443 over either, refused before unless `xudpProxyUDP443`
  allowed it, now passes.
  An enabled `mux` on the other outbounds gets the same warning instead of an
  error.
- **Changed: bandwidths such as `100 mbps` are decimal**, 4.6% lower than the
  binary values read before, as in Xray-core v26.12.22. A `brutalUp` or
  `brutalDown` at the minimum of 65,536 bytes per second or just above it, such
  as `512 kbps`, now falls below it and fails the configuration. An XHTTP
  `scMaxEachPostBytes` that is negative or starts at 0 and an invalid TUN
  `guid` now fail the configuration.
- Known limits: the `xmc` mask and the `google-drive` and `template` services of
  the `xdrive` transport still speak the protocols of Xray-core v26.11.9 and do
  not work with v26.12.22 servers. The `local` and `s3` services do.
