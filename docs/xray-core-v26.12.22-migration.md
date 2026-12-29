# Xray-core v26.12.22 migration

Source baseline: v26.11.9 (`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`).
Target: v26.12.22 (`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`), with Go 1.27.3
as before. The range has 97 commits. `go.mod` moves `apernet/quic-go` to
v0.65.1, `golang.org/x/net` to v0.65.0, `golang.org/x/crypto` to v0.61.0 and
`google.golang.org/grpc` to v1.86.0. Dated benchmark and device reports keep
their original source identities.

The release also removes configuration forms and changes two protocols. This
migration keeps every old form working and moves the two protocols later; see
[Compatibility kept](#compatibility-kept) and [Not ported yet](#not-ported-yet).

## Changes that affect the Rust client

- **`settings.multiplex`** (#7364, #4231, `proxy/vless/multiplex`). VLESS and
  VMess take their Mux.Cool pools from it: `maxInnerConns`,
  `xudpMaxInnerConns`, `maxReuseTimes`, `xudpMaxReuseTimes` and
  `xudpProxyUDP443`. A child limit is used as written, where `mux.concurrency`
  up to 128 ran as 128. A Vision account still takes only UDP children; XHTTP
  servers no longer limit them. See [Mux](config-compatibility.md#vless-mux).
- **Freedom `firewall`** (#7281) replaces `finalRules`, which still works with a
  warning. A block rule may answer with a `reply`: nothing, an HTTP 403 or
  given bytes. A first rule that blocks everything blocks a domain without
  looking it up.
- **The `proxy-protocol` TCP mask** (#7281) writes a PROXY protocol header as the first
  bytes of a connection. See
  [the mask](config-compatibility.md#proxy-protocol-tcp-mask).
- **xdns `alphabet`** (#7457) chooses the 32 characters a query's data is
  written in. Names outside ASCII now go out in Punycode, as in Xray-core.
- **Browser versions** (#7725, `common/utils/browser.go`). Chrome and
  Firefox follow their two-week releases, from 153 and 155 in September 2026,
  a step every 16 days after a week, less up to 42 days drawn per process.
  Edge's `User-Agent` gained the space before `Edg/`.
- **ChromeParrot** sends the `trust_anchors` extension (`0xca34`) in its QUIC
  ClientHello. `tests/fixtures/chrome-parrot/initials.json` is regenerated from
  v26.12.22's own dialer.
- **VLESS encryption's 0-RTT ticket** (#7692) runs out on the wall clock, as
  the server's copy does. The monotonic clock stops while a phone sleeps, so
  the first connection after a long sleep offered a ticket the server had
  dropped, and failed. The client keeps the monotonic limit as well.
- **Vision** (#7452) follows the inner TLS records across writes and ends its
  padding on the last record boundary in a write. An upload whose writes never
  end on a boundary used to stay padded and encrypted twice to its end.
- **`random`** (#7432) draws from the five browsers that send an
  X25519MLKEM768 key share, on plain TLS as REALITY already did.
- **ALPS** (#7539): a hello that offers `http/1.1` alone goes without the
  `application_settings` extension `0x44cd`.
- **Bandwidth units are decimal**: `100 mbps` is 100,000,000 bits per second,
  4.6% below the binary value read before.
- **Checks**: an XHTTP `scMaxEachPostBytes` that is negative or starts at 0
  fails, a TUN `guid` must be a GUID, and an absent MASQUE `address` reads as
  `0.0.0.0`.

## Compatibility kept

Xray-core v26.12.22 no longer reads these; xray-rust does:

- The top-level `mux` on VLESS and VMess. `settings.multiplex` wins when both
  are set.
- `vnext` and `servers` on every outbound.
- `proxySettings`.
- Freedom's `proxyProtocol` on UDP flows.

**Mux over Trojan and Shadowsocks is the exception.** Servers from v26.12.22 on
do not understand it and drop every connection. An enabled `mux` on these
outbounds is now ignored with a warning, so one configuration works with old
and new servers. Shadowsocks UDP then goes straight to the server's port, not
through a WebSocket or gRPC transport. An enabled `mux` on freedom, SOCKS, HTTP
and the rest, which used to fail the configuration, gets the same warning.

## Not ported yet

- **xmc** has a new login, padding settings and Yggdrasil accounts (#6769,
  #7416, #7423, #7593 and others). The client speaks the login of v26.11.9 and
  does not connect to a v26.12.22 server; the new settings are refused.
- **XDRIVE** stores sessions in a new form on Google Drive and through a
  template (#7548): new slot frames, and a `.commit` object after each segment.
  There the client speaks the form of v26.11.9. The `local` and `s3` services
  kept their form and work with both releases.
- Closing a uTLS or REALITY connection without a `close_notify` alert (#7661).
  The client still sends one when a flow's upload ends, because it closes that
  direction alone and the download may go on.
- Chromium-like HTTP/2 (#7674, #7613 with `h2Params`) and the TURN mask (#7532).
- `udp+local://` and `udp://` DNS servers (#7420), Hysteria's reworked Brutal
  (#7356), and the VLESS UDP/443 refusal's new form (#7467).

`scripts/check-xmc-interop.sh` and `scripts/check-xdrive-interop.sh` therefore
run against a second checkout, of v26.11.9; the latter repeats its `local` and
`s3` cases against v26.12.22. Every other check runs against v26.12.22.
