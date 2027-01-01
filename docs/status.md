# Project status

`xray-rust` is a mobile/client-first core with a focused compatibility surface
for local proxy and mobile TUN integrations. The architecture is designed for
an embeddable client runtime today and can grow to cover server-side protocols
in future releases.

The implementation has extensive automated tests, including optional local
interoperability tests against a user-supplied Xray-core checkout. It has not
been independently security audited. “Supported” below means implemented in
this repository and covered by tests; it does not imply complete behavioral
parity with every Xray-core release.

The latest release is `0.13.0`: the core, the mobile SDK, its Maven Central
package and the KMP library were published on 2026-12-31, with C ABI 1.20 and
Xray-core v26.12.22 as the compatibility reference
([migration record](xray-core-v26.12.22-migration.md)); see the
[changelog](../CHANGELOG.md) and the [0.13.0 release record](v0130-release.md).
After the `v0.7.0` baseline, which added Hysteria 2 and WireGuard
([0.7 performance record](v07-performance.md)), 0.8.0 added Trojan,
Shadowsocks 2022 and VMess AEAD, bounded shared Mux/XUDP and shared imports
(C ABI 1.11); 0.9.0 the SOCKS and HTTP outbounds and the classic Shadowsocks
AEAD methods; 0.10.0 mKCP, MASQUE, XDRIVE, the VLESS reverse bridge, the
loopback outbound and the new finalmask masks; 0.11.0 TUN TCP sniffing and
C ABI 1.18; 0.12.0 XHTTP H2 memory and latency work and five TUN counters
(C ABI 1.19); 0.13.0 the Xray-core v26.12.22 reference and one call for a
changed network (C ABI 1.20). Each release record names its candidate, its CI and device
evidence and the limitations the owner accepted:
[0.8.0](v08-stable-promotion.md), [0.8.1](v081-release.md),
[0.9.0](v090-release.md), [0.10.0](v0100-release.md),
[0.10.1](v0101-release.md), [0.11.0](v0110-release.md),
[0.12.0](v0120-release.md) and [0.13.0](v0130-release.md).
The 0.8 [three-client protocol comparison](benchmarks/results/2026-09-30-v08-protocols/README.md)
completes 1050 payload/cleanup-verified trials. Sampled RSS is lower in every
case, while SS2022/VMess bulk throughput and CPU targets are unmet against both
references. Host functional success does not establish performance parity.

The earlier `v0.6.0` stable source preserves the runtime and dependencies of the
published candidate
[`v0.6.0-rc.1`](https://github.com/aimalygin/xray-rust/releases/tag/v0.6.0-rc.1),
with the matching [mobile SDK](https://github.com/aimalygin/xray-rust-mobile/releases/tag/v0.6.0-rc.1).
It adds `IPOnDemand` routing, bounded VLESS 1-RTT/0-RTT encryption with mixed
relay chains and configurable padding, independent XHTTP `downloadSettings`
for packet-up/stream-up, and parser-backed configuration tooling. The full
release CI and candidate-bound performance/physical-device gates passed.
[Published evidence](v06-release-evidence.md#published-v060-rc1) records the
exact revisions, artifacts and bounded coverage. The original RC remains a
GitHub-only prerelease; stable core/mobile publication results are available
from [core v0.6.0](https://github.com/aimalygin/xray-rust/releases/tag/v0.6.0)
and [mobile v0.6.0](https://github.com/aimalygin/xray-rust-mobile/releases/tag/v0.6.0).
The owner confirmed real-application profile import, connect, disconnect and
reconnect on 2026-09-08 and authorized [stable v0.6.0 publication](v06-stable-promotion.md).
Long device soak campaigns are
removed from the current checklist; the completed bounded evidence remains
recorded with its original RC identity.

## Runtime capabilities

| Capability | Status | Verification boundary |
| --- | --- | --- |
| SOCKS5 no-auth or RFC 1929 password TCP `CONNECT` | Supported | Local echo, authentication failure, and routing integration tests. Since 0.10.0 the handshake is read as Xray-core v26.10.31 reads it: IP-literal domains route as IPs, refused names and commands close or get `REP = 0x07` as there, Tor `RESOLVE` connects, and `users` is accepted; checked live against Xray-core |
| SOCKS5 `UDP ASSOCIATE` | Supported | Freedom, VLESS datagram, XUDP, and Vision XUDP tests; password mode requires a declared client endpoint and rejects other local senders, including one arriving first; `"udp": false` refuses the request with Xray-core's `REP = 0x07` reply and no relay or dial |
| HTTP `CONNECT` | Supported | Local VLESS and routing integration tests |
| Platform-neutral TUN packet boundary | Supported | TCP, UDP, routing, backpressure, malformed-packet, and ICMP tests |
| Direct fd-backed TUN | Supported | Raw-IP Android and Darwin-utun framing paths; host integration is platform-owned |
| Freedom/direct outbound | Supported | TCP and UDP integration tests |
| TLS ClientHello fragmentation | Supported since 0.8.0 | Bounded opt-in FinalMask and dedicated freedom `dialerProxy`; byte/timer/cancellation/protection tests and live pinned TLS/REALITY/Vision checks. Since 0.10.0 `packets` also selects writes (every write, a number or a range) cut into raw pieces on any TCP carrier, with live checks against Xray-core's server over TLS and plaintext. [Configuration limits](config-compatibility.md#v08-tls-clienthello-fragmentation); UDP noise is implemented on Hysteria2/XHTTP H3 through bounded FinalMask settings. |
| header-custom TCP mask | Supported since 0.10.0 | Xray-core's scripted handshake before every TCP carrier (raw, WebSocket, HTTPUpgrade, gRPC, XHTTP; none, TLS or REALITY), with every item kind, transform op and the carrier's addresses as metadata. Handshake bytes and outcomes recorded from Xray-core v26.10.31's own client and server for 23 configs, 55 matching `xray run -test` verdicts, dialer ordering tests, and live interop against its server on each TCP carrier (`scripts/check-header-custom-interop.sh`); [configuration limits](config-compatibility.md#header-custom-tcp-mask) |
| header-custom UDP mask | Supported since 0.10.0 | mKCP, Hysteria and XHTTP H3 prefixes and standalone handshakes, captures/reuse/transforms, per-peer five-second state, and ordering with noise, Salamander and mkcp-legacy. Thirteen recorded Xray-core UDP exchanges, lifecycle tests, and live interop for both modes against Xray-core's mKCP, Hysteria and XHTTP H3 servers in three mask orders each, with a mismatched client refused; [configuration limits](config-compatibility.md#header-custom-udp-mask) |
| sudoku mask | Supported since 0.10.0 | The TCP mask on every TCP carrier, REALITY included, outermost of the TCP masks, and the UDP mask on mKCP, Hysteria and XHTTP H3, whose carrier lets the system fragment its datagrams, with entropy, ASCII and custom layouts and padding. Tables from Go `math/rand` reimplemented; fresh output of Xray-core's own mask decoded on every run, and live interop against its servers on each carrier with another password refused; [configuration limits](config-compatibility.md#sudoku-mask) |
| xmc mask | Supported since 0.10.0 | Works with Xray-core servers up to v26.11.9; v26.12.22 changed the login. The TCP mask on every TCP carrier except REALITY, outermost of the TCP masks: a Minecraft 26.1.2 login with the RSA key Xray-core derives from the password, AES-128-CFB8, the startup padding schedule, and custom payload packets with keep-alives answered. The keys Xray-core derives are compared on every run, and live interop against its server on each carrier carries TCP and UDP, with another password and an unknown profile refused; [configuration limits](config-compatibility.md#xmc-mask) |
| MASQUE client | Supported since 0.10.0 | The `masque` outbound and transport over HTTP/3 and HTTP/2: CONNECT-IP tunnels pooled as Xray-core's `xmux` pools them, Basic authorization, assigned addresses, and TCP and UDP from SOCKS, HTTP and TUN through the WireGuard outbound's userspace stack, names resolved through the tunnel. Capsules, datagrams, ICMP Packet Too Big, packet admission and the HTTP/2 client's frames compared with Xray-core v26.10.31's own code on every run, 137 configuration cases against `xray run -test` (124 matching, 13 deliberate), each accepted one also building a core but three the core refuses, and live interop against its MASQUE server over both: TCP and UDP of both families, names, eight flows on one tunnel, the BBR profiles and the UDP masks over HTTP/3, realm's introduction and xicmp (as root on Linux) among them, a uTLS fingerprint and the TCP masks over HTTP/2, a refused password. `warp` for Cloudflare WARP: its keys and addresses read as Xray-core reads 286 cases, and UDP carried over all four WARP forms against a stand-in built from Xray-core's warp tests, never Cloudflare (`scripts/check-masque-interop.sh`); [configuration limits](config-compatibility.md#masque) |
| XDRIVE client | Supported since 0.10.0 (all four services) | `local` and `s3` work with Xray-core servers up to v26.12.22, `google-drive` and `template` up to v26.11.9: v26.12.22 changed what those two store. VLESS with encryption and Mux over the `xdrive` transport: sessions announced and carried as numbered segments with end and failure marks in a storage both ends reach, the writer's coalescing and the reader's polling, hole timeout and deletes, the server address never looked up. `local` in a folder; `google-drive` in a Drive folder, sessions in rings of slots by file id; `s3` in a bucket, SigV4-signed, path-style or virtual-hosted, listed with continuation; `template` in any HTTP storage a JSON template describes, with `none`, `static`, `oauth2` or `basic` auth, two-step `hrefPath` operations, flat names, Go-regexp listings, retries and Go's redirects; the HTTP storages reached as Xray-core's Go client reaches them (TLS or a Chrome hello, HTTP/2 or HTTP/1.1, Go's HTTP/2 framing, XMUX, fronting through `streamSettings.address`), over HTTP/3 too, with ChromeParrot unless `disableChromeParrot`. Tuning, names, local name resolution and step-by-step replays of Xray-core v26.10.31's own segment writer and reader, S3 URLs and signatures, S3 answers, templates, `namesRegex` matches, URL resolution, redirects, Go's HTTP/2 request frames, slot frames, rings and Drive requests compared on every run, 228 configuration cases against `xray run -test` (218 matching, 10 deliberate), each accepted one also building a core, and live interop against its XDRIVE server through a shared folder, an S3 bucket that checks every signature, a template's REST store and Xray-core's own fake Drive in slots over HTTP/2 and HTTP/3 (`scripts/check-xdrive-interop.sh`); [configuration limits](config-compatibility.md#xdrive) |
| xdns mask | Supported since 0.10.0 | mKCP, Hysteria and XHTTP H3 carried in DNS queries to recursive resolvers over UDP and TCP, the server answering as the domain's authoritative server; also on freedom's and WireGuard's direct UDP. Names, queries, fragments, polls and answers recorded from Xray-core's own code and replayed, and live interop against its servers over UDP and TCP resolvers (`scripts/check-xdns-interop.sh`); DNS over HTTPS resolvers and resolver names are not supported yet; [configuration limits](config-compatibility.md#xdns-mask) |
| realm mask | Supported since 0.10.0 | mKCP, Hysteria, XHTTP H3 and MASQUE over HTTP/3 introduced to a server behind NAT: STUN over the carrier's socket, the Hysteria realm rendezvous over HTTP or HTTPS, candidates with predictable symmetric-NAT ports, and the punch. Verdicts, STUN reading, punch packets, candidates and rendezvous exchanges recorded from Xray-core v26.10.31's own code and replayed, and live interop against its servers through a local rendezvous; `portMapping` is read but not acted on; [configuration limits](config-compatibility.md#realm-mask) |
| xicmp mask | Supported since 0.10.0 | mKCP, Hysteria, XHTTP H3 and MASQUE over HTTP/3 in ICMP echo requests and replies, over datagram sockets (no privilege on macOS, iOS, Android and Linux within `ping_group_range`) or raw ones, a socket per server address. Settings verdicts, echoes, checksums and message reading recorded from Xray-core v26.10.31's own code and replayed, and live interop against its servers on Linux, where its server reads ICMP on raw sockets, with datagram and raw clients. On devices, mKCP under `xicmp` against Xray-core's server on a Linux VPS passed in the 0.10.0 and 0.11.0 release campaigns on an iPhone 17 Pro Max (iOS 27.0.1, inside the Network Extension) and a Samsung SM-A145F (Android 15) ([0.10.0](device-results/2026-11-15-v0100-candidate/README.md), [0.11.0](device-results/2026-12-01-v0110-candidate/README.md)), and on a OnePlus 15 (Android 17) in a contributor's run reported in [#236](https://github.com/aimalygin/xray-rust/issues/236); Hysteria, XHTTP H3 and MASQUE under it and network changes were not run on a device; [configuration limits](config-compatibility.md#xicmp-mask) |
| QUIC BBR profiles | Supported since 0.10.0 | `quicParams.bbrProfile` `conservative` and `aggressive` on Hysteria and XHTTP H3 run a port of Xray-core's BBR sender, switching from NewReno where Xray's dialer installs its controller; `standard` keeps Quinn's BBR pending a decision. Xray-core's own sender replayed to the same state after each of 4,399 recorded congestion events, 184 matching `xray run -test` verdicts, and live interop with every profile against its Hysteria and XHTTP H3 servers; [profiles and differences](config-compatibility.md#bbr-profiles) |
| ChromeParrot | Supported since 0.10.0 | Hysteria, XHTTP H3 and XDRIVE's storages over HTTP/3 shape their QUIC handshake like Chrome's, as Xray-core's default ChromeParrot does, unless `quicParams.disableChromeParrot` is true: uTLS's Chrome QUIC ClientHello, Chrome's transport parameters and pinned values, and quic-go's chaos-protected 1,250-byte Initial packets, one packet per datagram until the handshake is confirmed. Xray-core's own Hysteria dialer recorded under a deterministic `crypto/rand`, its transport parameters and four Initial datagrams reproduced byte for byte and its ClientHello but for the key material, 35 matching `xray run -test` verdicts, and live interop against its Hysteria (also under Salamander) and XHTTP H3 servers with ChromeParrot on and off, the first flight checked on the wire, as on every QUIC connection of an XDRIVE storage over HTTP/3, Xray-core's own XDRIVE client first; [behavior and differences](config-compatibility.md#chromeparrot) |
| UDP noise | Supported since 0.8.0 | Bounded FinalMask for Hysteria2/XHTTP H3; idle reset, cancellable delays and Salamander order. Pinned interop covers both Hysteria mask orders/hopping and all three H3 modes. Since 0.10.0 `exp` packets, checked against a corpus Xray-core's own configuration reads (`tools/noise-exp-oracle`); a Lua `script` is refused. Freedom's deprecated `noises` since 0.10.0, before each SOCKS and TUN UDP flow's first datagram. |
| UDP masks on freedom and WireGuard | Supported since 0.10.0 | Freedom's UDP flows (SOCKS, TUN, routed DNS) and WireGuard's one socket under noise, header-custom, Salamander with Gecko, sudoku, xdns and xicmp, through the QUIC carriers' own mask code one datagram at a time, as Xray-core's `FinalMask.DialUDP` wraps them; masked sockets keep the system's fragmentation. Unit tests of the masked socket, a TUN flow under noise and a header-custom prefix, and live interop against Xray-core v26.10.31's `tunnel` inbound (freedom) and WireGuard inbound under the same masks: Salamander with noise on either side, header-custom, sudoku, sudoku inside Salamander, and another password carrying nothing (`scripts/check-hysteria-interop.sh`). udphop and realm are refused on both; WireGuard's masks take one peer; [configuration limits](config-compatibility.md#udp-masks-on-freedom-and-wireguard) |
| Linux TPROXY inbound | Supported since 0.8.0 | Transparent IPv4/IPv6 TCP/UDP with shared routing/protocol handling, bounded flows and source-preserving replies; exercised through actual Linux interception in an isolated network. Requires operator-owned firewall/routes; unsupported mobile platforms reject startup. |
| Hysteria 2 / WireGuard | Supported subset since 0.7 | Bounded TCP/UDP client paths, shared imports, native adapters and independent-server tests; v0.8 adds Hysteria Salamander/port hopping, host stream budgets and Android rebind; [configuration limits](config-compatibility.md) and [0.7 performance evidence](v07-performance.md) retain their original acceptance boundaries. |
| Trojan / Shadowsocks 2022 / VMess AEAD | Supported since 0.8.0 | TCP/UDP, IPv4/IPv6/domains, SOCKS/HTTP/TUN/DNS, shared imports and Swift/Kotlin protocol capabilities introduced in ABI 1.8; the current ABI is 1.19 (0.12.0), 1.20 on `main`. Pinned Xray and independent sing-box matrices pass. SS2022 supports all three 2022 methods and AES identity chains; the same `shadowsocks` outbound also accepts the classic AEAD methods (`aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305` and Xray aliases) with Go-derived vectors and live pinned-Xray TCP/UDP interop. VMess requires absent/zero alterId. Released in 0.8.0, the classic AEAD methods in 0.9.0, with the device limitations the owner accepted in the [promotion record](v08-stable-promotion.md); see [bounds and evidence](v08-implementation-plan.md). |
| Shared Mux/XUDP | Supported since 0.8.0 | Bounded pooling for VLESS and VMess, configured by `settings.multiplex` or the older `mux`, with cancellation/backpressure tests. XHTTP and VLESS Vision permit UDP Mux only, as the pinned server does; VLESS pools over every carrier, with TLS or REALITY and with VLESS encryption, and is verified against Xray-core `v26.10.21` on SOCKS and TUN (`scripts/check-mux-interop.sh`). VMess also supports standalone XUDP. Exact pool, queue and transport limits are in [configuration compatibility](config-compatibility.md). |
| SOCKS5 outbound | Supported since 0.9.0 | Xray `socks` client settings in the flat and legacy `servers` forms, with optional RFC 1929 credentials that travel in cleartext without TLS. TCP `CONNECT` and UDP `UDP ASSOCIATE` over every transport (raw, WebSocket, HTTPUpgrade, gRPC, XHTTP) with none, TLS or REALITY for the control connection since 0.10.0; the association declares the relay socket's real port, ends when the server closes the control connection, and drops bad relay datagrams one by one. Mux is ignored with a warning, and chaining follows the documented subset, UDP included over a `dialerProxy` hop that carries it. Parser, tooling-fixture, wire and round-trip handshake tests, plus runtime tests through a password-protected xray-rust SOCKS upstream (TCP and UDP echo, rejected login) and a scripted upstream (declared endpoint, control close, malformed and fragmented datagrams), and TCP/UDP interop against the pinned Xray-core (now `v26.12.22`) in both forms, plain/TLS control, IPv4/IPv6/domain destinations, and TUN UDP/DNS with static bootstrap (`scripts/check-socks-interop.sh`), plus TCP and UDP over each transport and security against Xray-core `v26.10.31`'s SOCKS inbound (`scripts/check-v08-carrier-interop.sh`). The reverse-direction Go-client test preserves the password-UDP restriction; Android and Apple carrier bootstrap arrived with [PR #86](https://github.com/aimalygin/xray-rust/pull/86) in 0.9.0; [configuration limits](config-compatibility.md#socks-outbound) |
| HTTP outbound | Supported since 0.9.0 | Xray `http` client settings in the flat and legacy `servers` forms with optional Basic credentials, which travel in cleartext without TLS. `CONNECT` over every transport (raw, WebSocket, HTTPUpgrade, gRPC, XHTTP) with none, TLS or REALITY since 0.10.0, status 200 required: HTTP/2 when the raw transport's TLS picks `h2`, with tunnels sharing the connection as in Xray-core v26.10.31, and HTTP/1.1 otherwise; custom `headers` with Go templates are sent as Xray-core v26.10.31 sends them (checked byte for byte against it over HTTP/1.1, field by field over HTTP/2); UDP is refused, Mux is ignored with a warning, and `proxySettings` chaining follows the TCP subset. Wire, parser, tooling-fixture and in-process runtime tests (IPv4/IPv6/domain targets, early tunnel bytes, refused statuses, HTTP/2 tunnels and shared connections, the HTTP version TLS picks, chaining, probes), Android/Apple carrier bootstrap, and HTTP-inbound interop against the pinned Xray-core (now `v26.12.22`) in both forms over plain and TLS plus a byte comparison with the Go client's `CONNECT` (`scripts/check-http-interop.sh`); [configuration limits](config-compatibility.md#http-outbound) |
| Blackhole outbound | Supported | Xray-compatible `none`/`http` responses for SOCKS, HTTP, TUN TCP, and UDP; a UDP flow is dispatched once and discards its datagrams until idle. Works with rules, defaults, and balancer fallbacks. SOCKS/HTTP/TUN integration tests assert the byte-exact 403 reply, FIN close, reset of continued upload, one recorded session per UDP flow, and that no outbound socket is allocated |
| VLESS reverse proxy (bridge) | Supported since 0.10.0 | A VLESS outbound with `reverse` keeps tunnels to its portal as Xray-core v26.10.31's does, over every carrier, VLESS encryption and Vision included, and serves the portal's TCP and UDP sessions as from an inbound tagged `reverse.tag`, with the portal's client as source and the outbound's email as user; freedom refuses them unless its `finalRules` allow. The portal's frames, the bridge's answers, its control messages and the tunnel request compared with Xray-core's own code on every run, 47 configuration cases against `xray run -test` (45 matching, 2 deliberate), each accepted one building a core but two the core refuses, and live interop with Xray-core as the portal over raw, VLESS encryption, TLS with Vision, WebSocket, gRPC and XHTTP: TCP and UDP services behind the bridge, freedom's refusal, a wrong UUID, the second tunnel after a drain (`scripts/check-reverse-interop.sh`). The portal's side is not supported; [configuration](config-compatibility.md#vless-reverse-proxy) |
| Loopback outbound | Supported since 0.10.0 | Routes a connection again from its `inboundTag`, keeping source and user but not sniffed protocol or attrs, by the address it goes to and without routing's DNS lookups, as Xray-core v26.10.31 does; checked live against it. At most 8 in a row. Its own `sniffing` cannot be enabled yet. [Configuration](config-compatibility.md#loopback-outbound) |
| VLESS over TCP | Supported | Local fake-server and optional Xray-core interoperability tests; plaintext public servers fail closed while Xray's private/reserved/test IP and private/test/dotless domain set remains available for local fixtures. The guard covers the simplified form and `vnext`, as Xray-core v26.10.31's does. |
| VLESS encryption | Supported subset since 0.6.0 | Bounded 1-RTT/0-RTT `native`/`xorpub`/`random`, one-to-eight mixed X25519/ML-KEM-768 relay keys, bounded configurable padding, raw/WS/HTTPUpgrade/gRPC/XHTTP, optional Vision, TCP/UDP/XUDP. Tickets are memory-only and fail closed on rejected/cancelled resumption. Pinned Go vectors, real resumed-session checks, encrypted-record and full-Xray none/TLS/REALITY interop run in CI. Swift/Kotlin share-link import uses shared validation fixtures; dedicated handshake/record fuzz targets are implemented. 540 full-Xray application flows cover 204 profiles; focused independent review and its remediation are complete; exact-candidate release gates passed within the [published coverage](v06-release-evidence.md#published-v060-rc1); see [design](vless-encryption-design.md). |
| VLESS over WebSocket / HTTPUpgrade | Supported subset | Browser-masqueraded HTTP/1.1 upgrade with early data and keepalive; REALITY is refused; Vision requires VLESS encryption, matching Xray; live Xray-core interoperability tests |
| VLESS over gRPC | Supported subset | One pooled HTTP/2 connection per outbound carrying `Hunk` or `MultiHunk` messages, with grpc-go's keepalive gate and dormancy; REALITY is accepted; Vision requires VLESS encryption, matching Xray; Go-oracle wire fixtures and live Xray-core interoperability tests |
| VLESS over XHTTP | Supported subset | All three modes over production HTTP/1.1, pooled HTTP/2, and protected HTTP/3 over QUIC v1, including UUID/custom-table `sessionID*` generation, xmux, hermetic wire/lifecycle/pooling coverage, and live Xray-core interoperability for `packet-up`, `stream-up`, and `stream-one`. The v0.6 RC adds an independently validated download stack through `downloadSettings` for packet-up/stream-up; see [design](xhttp-download-design.md) |
| mKCP | Supported since 0.10.0 | VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP over Xray-core's mKCP, plain or under TLS with Vision, and the `mkcp-legacy` masks with noise and Salamander (not Gecko). Engine tests with explicit time, mask vectors recorded from Xray-core v26.10.31's own finalmask code, loopback stream tests, and live interop against its mKCP server for each protocol but SOCKS, whose Xray-core inbound panics over mKCP, and for each mask, Mux and Vision direct mode (`scripts/check-kcp-interop.sh`); [configuration limits](config-compatibility.md#mkcp) |
| TLS | Supported subset | Certificate-verified local integration tests; the uTLS-shaped ClientHello sent by default is covered by per-fingerprint shape tests. Canonical `allowInsecure: true` fails closed. `pinnedPeerCertSha256` supports Xray's full-DER leaf short-circuit and presented-CA pin; comma-separated `verifyPeerCertByName` supports ORed DNS/IP SAN verification against system roots or the pinned CA without changing SNI. |
| REALITY client | Supported subset | Deterministic primitive tests and optional local Xray-core REALITY+Vision interoperability tests |
| TCP Happy Eyeballs | Supported subset | Opt-in Xray-compatible Freedom/VLESS raw-TCP candidate race; bounded and cancellation-safe, with one TLS/REALITY handshake after connect |
| `xtls-rprx-vision` | Supported subset | TCP and XUDP paths; direct mode over raw-transport TLS and REALITY and over mKCP's TLS, with optional local Xray-core interop carrying a real inner TLS session through each direct switch; UDP/443 behavior follows the selected Vision flow |
| Domain/IP/network/port routing | Supported subset | Ordered `field` rules with inbound tags, domain/CIDR/private/geodata matchers, network selectors, and numeric/range port selectors; populated selectors inside one rule are ANDed |
| Routing-policy hot replacement | Supported | ABI 1.4 plus Swift/Kotlin atomically replace scoped ordered rules, `domainStrategy`, and compiled geodata matchers for new flows. Outbound/balancer topology and existing flows remain immutable; invalid updates retain the prior revision. |
| Outbound selector groups and chaining | Supported subset | Xray `routing.balancers` prefix selectors, random/round-robin/`leastPing`, bounded rolling-window `leastLoad`, fallback tags, `balancerTag` rules, atomic validated host overrides, bounded `observatory` URL probes, typed health snapshots, and health-aware failover over shared handler pools; ABI 1.2 plus Swift/Kotlin expose capability-gated override and versioned selection/health snapshots. Explicit `proxySettings.transportLayer: true` adds validated cycle-free TCP Freedom/VLESS edges; 0.8.0 added Trojan/SS2022/VMess carrier edges. Protocol-layer, mKCP, DNS, Hysteria, WireGuard, MASQUE, QUIC and XHTTP HTTP/3 chaining remain unsupported; XHTTP downloadSettings legs follow the outbound's chain under `sockopt.penetrate`, otherwise take their own independent `sockopt.dialerProxy` target or dial directly. |
| Configured DNS | Supported subset | Static single/ordered-array hosts, global and per-server `UseIP`/`UseIPv4`/`UseIPv6`, and since 0.10.0 `UseSystem` with a protected per-lookup route probe, routed multi-address A/AAAA/CNAME resolution with one per-Core family-aware positive/negative TTL cache and single-flight shared by TUN/SOCKS/HTTP/probes, optional bounded positive stale-while-revalidate, injectable platform fallback with explicit non-recursive `System`/`StaticOnly` bootstrap roles, ordered upstream failover, classic UDP/TCP, routed certificate-verified `tls://` DoT, routed/local HTTP/2 DoH with bounded RFC 8484 POST bodies, and provider-local `quic+local://` DoQ with exact ALPN `doq`, all-IP `IPIfNonMatch`, and a hybrid TUN anchor with managed ordinary A/AAAA Hijack, raw DNSSEC/non-IP forwarding, bounded persistent RFC 7766/DoT connections, query-aware failover, and transparent zone-transfer fallback for IP/domain servers. Xray DNS-outbound Direct/Drop/Return/Hijack with `qType`/`rCode`, component rewrite, own-link recursion escape, TLS/REALITY stream security, and bounded UDP-to-TCP session reuse execute through one core-wide TUN/SOCKS/HTTP runtime. DoH and DoQ keep one connection per server and route between queries: parallel HTTP/2 streams or one QUIC stream per query, dropped on an error, a close, idleness (300 s for DoH, 30 s for DoQ) and an OS network change, at most 8 of each per Core. |
| Fake IP | Supported subset | Bounded per-Core IPv4 pool with TTL-leased mappings and UDP/TCP synthesis shared by DNS outbound plus TUN/SOCKS/HTTP reverse routing |
| `geosite.dat` / `geoip.dat` | Supported | Xray-style protobuf data is loaded on demand with size and matcher budgets |
| Connection management | Supported | ABI 1.3 plus equivalent Swift/Kotlin APIs expose revisioned typed inventory and addressable cancellation for routed SOCKS TCP/UDP, HTTP TCP, and TUN TCP/UDP opening and active flows; cumulative per-outbound byte/connection accounting survives host close and reports live bytes of active flows. |
| Network-change report | Supported since ABI 1.20 | `xray_core_network_changed` plus Swift/Kotlin `networkChanged()`: one call for an OS network change. It makes the WireGuard and QUIC rebind requests and retires what cannot move: pooled Mux.Cool/XUDP, gRPC, XHTTP HTTP/1.1 and HTTP/2, HTTP outbound HTTP/2, MASQUE HTTP/2 and XDRIVE HTTP/1.1 and HTTP/2 connections, VLESS `testpre` connections, the DNS cache (negative and stale answers included) and persistent DoT/DoH/DoQ and DNS-over-TCP connections. No flow is closed and nothing is dialed. Per-pool tests, core tests that change the network under a running core, FFI, header, Swift and JVM tests; run on an iPhone and a Samsung for [0.13.0](device-results/2026-12-30-v0130-candidate/README.md#checks-of-what-0130-changes); [contract](ffi.md#network-changes) |
| Structured diagnostics | Supported | The capability-gated C queues and equivalent Swift/Kotlin APIs expose typed TUN TCP slow-flow, flow-summary, remote-write-slow, and open-error events plus UDP slow-flow, response-gap, and QUIC-blocked events. |
| Startup probe and runtime stats | Supported | Core and FFI integration tests |
| On-demand outbound probe | Supported | ABI 1.9 plus Swift/Kotlin run one host-scheduled HTTP(S) probe through a leaf outbound and return its delay or typed failure without changing health or selector state; core, FFI, header, and JVM tests |

## Configuration scope

The parser intentionally accepts only the modeled Xray JSON subset and reports
unsupported fields with JSON paths. The first outbound is the default unless a
routing rule selects another tagged outbound.

See [configuration compatibility](config-compatibility.md) for accepted values.
Since `0.6`, the core includes a generated [configuration contract and tooling](config-tooling.md):
`xray-rust config check --config client.json --json` reports exact parser
diagnostics without starting the core, and `config example` exports canonical
starting profiles. Parser acceptance is separate from core compilation and host
runtime validation.
Notable unsupported areas include:

- Shadowsocks stream ciphers and `none`, legacy VMess authentication, and server-side proxy protocols;
- generic HTTP/2 and QUIC transports, and stream transports beyond raw,
  WebSocket, HTTPUpgrade, gRPC, XHTTP, mKCP and MASQUE;
- the reverse proxy's portal (server) side, observatory command/API services, and outbound
  chaining outside the documented transport-layer subset;
- HTTP inbound transparent proxy mode;
- full Xray DNS, policy/statistics, sniffing, and routing semantics.

## Platform status

| Platform | Repository integration | Artifact |
| --- | --- | --- |
| iOS 15+ | Swift Package, SwiftUI sample host, Packet Tunnel provider | Static XCFramework device and universal simulator slices |
| tvOS 17+ | Swift Package, SwiftUI sample host, Packet Tunnel provider | Static XCFramework device and universal simulator slices |
| macOS 13+ | Swift Package, app/menu-bar sample, Packet Tunnel provider | Universal `arm64 + x86_64` static XCFramework slice |
| Android API 24+ | Kotlin wrapper, JNI bridge, `VpnService` adapter, and test-only physical-device host/probe apps | Four-ABI AAR with 16 KiB-aligned native libraries |

These are reference integrations. Production applications must provide their
own signing, entitlements or manifest policy, secure profile UX, VPN consent,
foreground/background behavior, release hardening, and distribution.

The lower-level Apple artifacts have wider deployment floors than the reference
hosts: the Rust XCFramework targets iOS 15, tvOS 14, and macOS 11, while the
Swift Package declares iOS 15, tvOS 17, and macOS 11. On macOS 11 and 12 only
the lower-level adapter/shared products are in scope; the checked-in UI and
Packet Tunnel provider APIs require macOS 13.

## Compatibility evidence

The default test suite is hermetic and does not require a network connection.
Local tests that directly launch a user-supplied Go reference binary remain
ignored by default. Release-candidate tags add a blocking `rc-interop` job that
checks out exact Xray-core `v26.12.22` commit
`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`, builds the release xray-rust
binary, and runs the bounded supported-surface matrix. A weekly pinned job runs
the broader ignored matrix and resource checks; a separate warning-only weekly
smoke records the resolved Xray-core `main` revision. Upstream-main evidence
cannot satisfy or fail the pinned RC contract. Live-node tests remain ignored
and require credentials supplied through local environment variables.

The fresh [RC4 benchmark publication](benchmarks/results/2026-08-31-v26.7.28/README.md)
adds 139 five-run release series against the exact pinned Xray-core and stable
sing-box v1.13.20, with fail-closed provenance validation and explicit
comparator omissions. A separate v0.5 RC gate now runs every supported stream
transport plus two-minute XHTTP H2/H3 sessions under Linux `tc netem` delay,
jitter, and loss. Mobile energy evidence remains a physical-device gate.

TLS and REALITY ClientHello shaping depends on the maintainer's public
`shaped-rustls` fork rather than the crates.io `rustls` release. The workspace
takes it from crates.io as the package `shaped-rustls`, currently release
0.23.4600: rustls 0.23.46 with the shaping API. `Cargo.lock` pins the release
by checksum, and [shaped-rustls.md](shaped-rustls.md) names the fork revision
it was published from. The upstream `rustls` package is not in the build.
Consumers should include the fork in dependency and security reviews.

### XHTTP HTTP/3 phase-one limits

XHTTP over HTTP/1.1 and HTTP/2 is the complete production path for the modeled
client-side surface: `packet-up`, `stream-up`, and `stream-one`, the request
composer and padding/metadata placements, HTTP connection reuse, and Xray's
xmux slot policy are all active. Plain security selects HTTP/1.1; TLS with the
exact configured ALPN list `["http/1.1"]` also selects HTTP/1.1; REALITY and
every TLS ALPN list other than the exact H1/H3 cases select HTTP/2. REALITY is
accepted. Without VLESS encryption, Vision remains refused because XHTTP returns an HTTP wrapper
rather than the security connection Vision needs to splice into.

XHTTP/H2 uses a fixed 4 MiB stream window on standard hosts. On constrained
hosts, including the mobile profiles, each stream opens at 65,535 bytes and
adapts its window up to 4 MiB as the application reads. Since 0.13.0 the
windows share the room under the 8 MiB read limit, so that paused downloads
do not stop the others. An explicit
[`xhttpSettings.h2StreamReceiveWindow`](config-compatibility.md#http2-stream-receive-window)
of 65,535–16,777,216 bytes fixes the window and bypasses the shared 8 MiB
read limit. Independent downloads have their own setting. With a fixed
window, increasing the credit lets fewer stalled responses exhaust the
16 MiB connection window. The [transport window audit](transport-window-audit.md)
records the tradeoffs for [issue #28](https://github.com/aimalygin/xray-rust/issues/28).
See the [follow-up plan](transport-window-followups.md) for other protocols.
The initial
[iPhone A/B](issue28-iphone-validation.md) exposed shared TUN backpressure.
The accompanying TUN repair keeps neighboring data/control events moving
and bounds remote prefetch to 256 KiB per flow. The repeated
[device campaign](issue28-tun-validation.md) passed stalled-reader and
cancellation checks on XHTTP/H2 and raw VLESS/TCP. These bounded checks do
not establish process-wide OOM safety or remove H2's shared-credit limit.
The separate [Rust/Go client comparison](issue28-client-comparison.md)
measures a single download on the same delayed host path, including a
150 Mbit/s condition and a condition without a configured rate limit.

The production HTTP/3 branch is intentionally narrower. It is selected only by
TLS with the exact configured ALPN list `["h3"]`, opens a protected UDP socket,
races resolved candidates with the normal Happy Eyeballs policy, requires
negotiated ALPN `h3`, and never downgrades to TCP. Its ClientHello is
uTLS's Chrome QUIC one, as Xray-core's default ChromeParrot sends, or stock
TLS 1.3 with `disableChromeParrot`; `tlsSettings.fingerprint` shapes
neither, as in Xray. QUIC v1, Xray's default 300-second idle timeout (30
seconds under ChromeParrot), keepalive, path-MTU control, stream limits,
Reno, and all three XHTTP modes are implemented.

Three performance details are explicit approximations rather than parity
claims. First, since 0.9.0 receive windows grow as quic-go's do, from 2 MiB
per stream and 3 MiB per connection toward 6 MiB and 15 MiB or the configured
maxima, and under ChromeParrot start at its pinned 6 MiB and 15 MiB; a
constrained host holds unconfigured windows at their start, which quic-go
does not ([QUIC surface](config-compatibility.md#http3-phase-one-quic-surface)). Second, Xray's standard BBR selection maps to Quinn BBR with
Xray's initial window, not quic-go's controller; the conservative and
aggressive profiles run a port of Xray's sender. Third, the pool conservatively
allows one active HTTP request per QUIC connection, opening another connection
for concurrent work instead of claiming broader request multiplexing. Explicit
unequal initial/maximum receive windows, QUIC v2,
Brutal/force-Brutal, non-empty UDP hopping, and QUIC debug side
effects fail closed before a socket is opened. The ignored live Xray-core
matrix has passed all three XHTTP modes, establishing functional
interoperability for those cases. RC4 publishes five-run H3 upload, download,
full-duplex, and packet-pressure evidence at one and 32 flows. The 32-flow
upload/full-duplex RSS values are explicitly reported as an optimization
target, and the pinned Xray-core pressure/32 reset/timeout boundary is recorded
as an omission rather than replaced by a reduced-load result. The RC
controlled-network gate covers loopback impairment; wide-area paths and
mobile-device measurements remain outside that host result, so this is not a
broad performance-parity claim.

### Known gRPC opening-wire divergences from grpc-go

The first request's opening burst has four declared wire-shape differences.
Three are at the HPACK layer, all measured against a live grpc-go v1.81.0
client making the same call, and none of those three is reachable without
forking the `h2` crate:

- **Pseudo-header order.** `h2` writes `:method`, `:scheme`, `:authority`,
  `:path`; grpc-go writes `:method`, `:scheme`, `:path`, `:authority`.
- **`:path` indexing.** grpc-go encodes it as a literal *with* incremental
  indexing, so the value also enters the dynamic table. `h2` hard-codes `:path`
  as a literal *without* indexing, so the table never sees it — which makes the
  two encodings diverge further over the life of a connection rather than
  converge.
- **Huffman coding of `te`.** grpc-go's encoder codes a string only when coding
  shortens it, and the two-byte name `te` is not shortened, so it goes out raw.
  `h2` codes it regardless.

The two HEADERS payloads are the same length — 65 bytes each for the captured
call — and differ in exactly those three places.

The fourth opening-wire difference is not an HPACK question and is not forced
on us; it is chosen:

- **One extra `WINDOW_UPDATE(stream 0)` in the opening burst.** We open the
  connection-level receive window at 16 MiB, so a `WINDOW_UPDATE` with an
  increment of `16 MiB − 65535` follows the SETTINGS frame. A grpc-go client
  under Xray writes no such frame, because Xray never sets
  `InitialConnWindowSize`. The reason we do is that `h2` pins its
  connection-level receive window at 65535 whatever SETTINGS say and releases
  it only from the application's read path, while the pool puts every flow of
  an outbound on one connection: at the default, one flow whose consumer stops
  reading holds the window every other flow on that outbound needs, and the
  outbound's whole downlink is capped at 65535 bytes per round trip. Both
  relays in this repository stop reading under backpressure, so that is an
  ordinary state rather than a pathological one. grpc-go avoids it by
  returning the connection window as frames are parsed
  (`internal/transport/http2_client.go:1183-1203`).

  It is worth being clear about what the alternative was. Under Xray's default
  `grpcSettings`, grpc-go's BDP estimator is live and grows *both* windows
  mid-connection up to the same 16 MiB, so a connection window that never moves
  is also a divergence — a later and quieter one. The choice is an earlier,
  smaller, constant divergence over a starvation bug and a throughput ceiling,
  not a divergence over none.

The parity bar is set to what can actually be held. The connection preface and
the client's own SETTINGS frame are compared byte for byte; the burst around
them is compared against grpc-go's plus that one declared frame, so a second
divergence — or a change to this one's stream, length or increment — still
fails. The `Hunk` and `MultiHunk` message framing is compared byte for byte.
The first HEADERS block is compared by its decoded fields and their order, not
by its bytes, with each client's pseudo-header order pinned separately so ours
cannot drift into a third order that neither client emits. **Nothing past the
first request on a connection carries a parity claim**: by the second stream
most of the block is back-references into a dynamic table the two clients
filled differently, and no fixture covers that.

Use [verification](verification.md) for exact commands and prerequisites.
