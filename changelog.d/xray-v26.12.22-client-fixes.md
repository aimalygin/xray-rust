- **Fixed: the first VLESS connection after the phone slept could fail** with
  0-RTT `encryption`. The ticket's lifetime ran on a clock that stops during
  sleep, so the client offered a ticket the server had already dropped. It now
  runs on the wall clock too, as in Xray-core v26.12.22.
- **Fixed: a continuous upload under `xtls-rprx-vision` could stay padded and
  encrypted twice to its end**, when none of its writes ended exactly on an
  inner TLS record boundary. Records are now followed across writes, as in
  Xray-core v26.12.22, and the switch to direct mode comes at the last boundary
  in a write.
- **Changed: `fingerprint: "random"` and `"randomized"` draw from five
  browsers** on plain TLS, as REALITY already did: Firefox 148, Chrome 131, 133
  and 155, and Safari 26.3. The seven older ones Xray-core v26.12.22 took out
  still work by name.
- WebSocket, HTTPUpgrade and RAW with `alpn` `["http/1.1"]` no longer send
  Chrome's `application_settings` extension, which Chrome leaves out of
  HTTP/1.1 connections.
