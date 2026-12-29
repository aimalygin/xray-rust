- The runtime log says why something failed. Where `xray-error.log` and
  `xray-access.log` had `error=<redacted>` or `reason=<redacted>`, they now
  have one fixed word: `address-in-use`, `auth`, `cancelled`, `closed`,
  `config`, `denied`, `dns`, `http-status`, `io`, `limit`, `other`, `panic`,
  `protect`, `protocol`, `reality`, `refused`, `rejected`, `reset`,
  `routing`, `timeout`, `tls`, `transport`, `udp443` or `unreachable`. It
  comes from the type of the error, never from its text, so addresses and
  names stay out of the logs as before. gRPC, XHTTP and other transports that
  keep only the text of an error are `transport`.
- `xray-error.log` records when a core starts, fails to start and stops, and
  when the host reports a network change or asks for a rebind, as lines that
  begin with `Debug core`.
- A UDP flow from the tunnel whose outbound does not open is logged for every
  proxy protocol. Only VLESS was, and the others were just counted.
