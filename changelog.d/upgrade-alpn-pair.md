- Shaped TLS for WebSocket and HTTPUpgrade now offers an explicit
  `["h2", "http/1.1"]` ALPN pair even when the fingerprint has no ALPN, as in
  Xray-core v26.11.9.
