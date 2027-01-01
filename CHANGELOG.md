# Changelog

All notable changes will be documented in this file.

In this changelog, the stable channel means a non-prerelease tag eligible for
registry publication. Published packages are listed in
[GitHub Releases](https://github.com/aimalygin/xray-rust/releases). All versions
below 1.0 remain pre-1.0 in API and security maturity and do not imply a
long-term supported release series.

## Unreleased

New entries are files in [`changelog.d/`](changelog.d/), one per entry, and
are folded into this file when a release is prepared. This command prints
this section as it will read at release, those files first, newest first,
then the entries below: `python3 scripts/changelog.py unreleased`.

## 0.13.1 - 2027-01-01

- Flows over Hysteria and XHTTP over HTTP/3 usually work again within a second
  or two of the network's return, once the host reports the change. On a phone
  whose Wi-Fi was off for 5 to 45 seconds that could take up to 19. XDRIVE over
  HTTP/3 and MASQUE take the same changes. There were three reasons:
  - an open connection announced its new address with a single packet, and if
    that was lost sent the next one only after the delay it had backed off to
    in the outage. It now starts that delay over;
  - a connection being dialed when the network went away kept its socket and
    its delay, up to 16 seconds, and new flows waited for it. Every reported
    change now starts such a dial afresh, so a host should report a change once
    it has settled;
  - after an outage longer than the idle timeout, 30 seconds by default, new
    flows were given a connection the server had already dropped. They now get
    a new one, except on MASQUE over HTTP/3, where they still wait for the old
    tunnel to time out.
- An XHTTP flow over HTTP/3 that finds the server at another address after a
  change of the network, as on leaving an IPv6 network for one with IPv4 only,
  dials that address. It no longer takes a connection to the old one, or waits
  for a dial towards it, until that times out. Hysteria still does, and so do
  MASQUE and XDRIVE over HTTP/3.
- Fix classic Shadowsocks AEAD connections failing in the middle of a download.
  When a read stopped inside a record of one or two bytes, the core took that
  record's data for the length of the next one: the connection broke, or the
  stream ended early without an error. The fault has been there since 0.12.0;
  Shadowsocks 2022 is not affected. Thanks to Hiyajomaho-num9 for finding it
  (#506).

## 0.13.0 - 2026-12-29

- XDRIVE closes a retired storage connection when its last request ends at the
  same moment. Before, on x86-64 and on Apple silicon Macs, each side could
  leave the closing to the other, and the connection stayed open until the
  outbound's next request. Thanks to carlosqwqqwq for #503.
- A `dialerProxy` hop no longer names the first client on a connection that
  Mux.Cool, `testpre` or gRPC shares between many. Freedom's `proxyProtocol`
  writes the connection's own address there, and `{{.Source}}` in the headers
  of an HTTP hop is `tcp:0.0.0.0:0`, as in Xray-core. A freedom connection that
  no client opened, such as a probe's, also names its own address now instead
  of none.
- The 32 MiB limit on a geodata entry now applies only to the categories a
  configuration selects. A larger entry elsewhere in the file no longer stops
  the configuration from loading.
- Fix Hysteria, XHTTP over HTTP/3 and MASQUE through the `xicmp` mask hanging
  after a moment without a route, as when a phone changes networks. One failed
  ICMP send stopped the QUIC connection without closing it, and new connections
  waited on it until the tunnel was restarted. A failed send is now a lost
  packet, as on the ordinary UDP path.
- A QUIC stream that waits for a lost packet with more than about 2.5 MB
  behind it no longer copies all of that into one new buffer, unless what it
  holds is in about a thousand separate pieces. A Hysteria download over a
  lossy 120 ms path peaked at 13 to 14 MB instead of 15 to 21.
- A Hysteria TCP stream takes the application's bytes as soon as its request
  is written, as Xray-core's client does, instead of a round trip later when
  the server has answered. A refusal, a malformed answer or a missing one now
  fails the stream's first read instead of the open.
- TUN uploads share a memory budget on the phone profiles, as downloads
  already do: 2 MiB on `Mobile`, 4 MiB on `MobilePlus`, 1 MiB on `LowMemory`.
  Each flow could queue 256 KiB towards its outbound whatever the others
  held, and 60 uploads at once took the process past the 50 MB or so that iOS
  allows a packet tunnel. Up to 8 uploading flows keep their whole queue on
  `Mobile`, and none gets less than 32 KiB.
- WireGuard devices and MASQUE tunnels carry 256 TCP flows at once on the phone
  profiles, up from 64, and on the desktop ones, up from 128. One flow on a
  phone may use 1 MiB each way instead of 256 KiB, so a single download over a
  40 ms path reached 104 Mbit/s instead of 34. The busy flows of a stack still
  share 1 MiB of credit, with 64 KiB for each at least when receiving, so 256
  that receive at once may hold 16 MiB where 64 held 4, and as much again on
  the way to applications that read slowly. A flow used to keep the memory of
  its receive buffer until it closed; it now gives it back after five to ten
  seconds without data.
- A burst of DNS lookups that the TUN answers through the managed
  `dns.servers` no longer gets SERVFAIL for the part past the 64th query (the
  32nd on `LowMemory`): the limit is now half the profile's UDP flows, at most
  128, and the queue behind the exchanges has eight places for each of them
  instead of four. With 0.12.0 on a phone, sixty names asked for at once, each
  for A and AAAA, left 18 to 26 of them without an address. `LowMemory` now
  admits 64 such queries at once, so a burst of that size still gets SERVFAIL
  for the rest there: 56 of 120 queries instead of 88.
- The Swift `XrayVlessURLImporter` and Kotlin `XrayVlessUrlImporter` accept a
  `vless://` link with an empty `sni=` and use the server's address as the
  TLS or REALITY server name, as the core importer does. A RAW REALITY link
  without `sni` now imports too, where both importers refused it.
- The Swift `XrayVlessURLImporter` no longer keeps the URL's brackets in the
  server address of an IPv6 link; the packet tunnel provider refused to start
  on such an address.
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
- Runtime log files no longer grow without bound. `xray-access.log` and
  `xray-error.log` each hold up to 32 MiB. A longer file, including one left
  by an earlier version, keeps its newest 16 MiB under the same name, so a host
  that collects the logs needs no change. `xray-error.log` notes every such cut
  as `Debug runtimeLog trimmed`.
- The runtime log writes tunnel statistics every five seconds only while there
  is traffic or a new failure, otherwise once a minute, and once more when the
  core stops. QUIC flows that Vision refuses no longer add an error line each.
  They stay in the `udpVisionUDP443Rejections` counter and in
  `xray-access.log`. On one phone's log of 23 days this would have halved the
  size of `xray-error.log`.
- An empty or absent REALITY `serverName` no longer refuses the whole
  configuration. As in Xray-core, the client presents the server's address in
  its place: the domain, or no SNI when the address is an IP. `vless://`,
  `trojan://` and `vmess://` links with an empty `sni=`, and `trojan://`
  REALITY links without `sni`, import with the host as the server name
  instead of failing.
- The Hysteria TCP stream limit that a host sets before config load now goes up
  to 1024 instead of 256, in `xray_core_set_hysteria_stream_limits`, Kotlin and
  Swift (ABI 1.20). The default stays 64 streams, and the UDP range is
  unchanged. A phone whose whole traffic runs through one Hysteria outbound can
  hold more than 256 connections at once.
- A burst of DNS queries that routing sends to a `dns` outbound now waits for a
  place instead of getting SERVFAIL for the part past the 8 to 64 the profile
  runs at once. A system resolver keeps a SERVFAIL for the name, so sites did
  not open right after the tunnel started or the network changed: of 24 names
  asked for at once on `Mobile`, 8 failed. The wait is part of the query's
  five-second limit, up to eight queries wait for every one that runs, and TUN,
  SOCKS and HTTP clients share the queue. Direct queries and `dns.servers`
  exchanges through freedom also wait for one of the UDP sockets they share.
  Answers from the fake IP pool no longer take a place.
- XHTTP over HTTP/2 on mobile profiles: downloads that an application stops
  reading, such as paused videos, no longer freeze all other XHTTP traffic
  for up to five seconds, and are no longer reset for it. This regression came
  with the shared read limit in 0.12.0: each fast download's window grew to
  4 MiB, so two paused ones filled the 8 MiB limit. Windows now grow only into
  the room that all downloads leave under the limit. Stalled downloads are
  reset only when they leave the others less than an eighth of it, those that
  stopped first going first, or when reads have been paused for five seconds.
  A few parallel downloads on a fast, distant path get smaller windows than
  in 0.12.0: about 2 MiB each for three.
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
- `random`, `roundRobin` and `leastPing` balancers accept an object or `null`
  in `strategy.settings` and ignore its contents as Xray-core's empty strategy
  config does. Other JSON types are refused with the settings path; `leastLoad`
  continues to interpret its settings.
- `leastLoad` balancers accept `regexp: true` tag costs, matched with the
  bounded `regex` engine as Go's `regexp.FindString` finds the first match, and
  Xray's automatic cost from the first decimal number in the matched text when
  `value` is absent, null or non-positive. Invalid regexes fail configuration
  parsing; explicit values remain bounded at 1000.
- XHTTP `downloadSettings` outbounds of every protocol can now be used in
  transport-layer chains, as the entry or as a `dialerProxy` target. The upload
  leg uses the outbound's chain; the download leg uses it under
  `sockopt.penetrate` and otherwise dials with its own `sockopt`, as in
  Xray-core. Nested downloads and HTTP/3 on a leg that dials through a chain
  are still refused.
- XHTTP `downloadSettings.sockopt.dialerProxy` now gives the download leg a
  chain of its own, separate from the upload's, for TCP and UDP. Upload
  `sockopt.penetrate` still replaces the download leg's whole `sockopt`, as in
  Xray-core. A `domainStrategy` or `addressPortStrategy` next to it is still
  refused.
- ABI 1.20: `xray_core_network_changed(handle, wireguard_accepted,
  quic_accepted, error)` and capability bit 32, `NETWORK_CHANGE`: one call by
  which the host reports that the OS network changed, Wi-Fi to cellular or
  back. It makes the WireGuard and Hysteria/QUIC rebind requests and returns
  their counts, and it retires what the core kept of the old network and
  cannot move, which until now was handed to the next flow and failed there
  after a timeout: the pooled connections of Mux.Cool and XUDP, gRPC, XHTTP
  over HTTP/1.1 and HTTP/2, an HTTP outbound's HTTP/2 connection, MASQUE
  tunnels over HTTP/2 and XDRIVE storages over HTTP/1.1 and HTTP/2, the VLESS
  `testpre` connections, the cached DNS answers (name errors and `serveStale`
  answers included) and the persistent DNS connections over TCP, TLS, HTTPS
  and QUIC. An idle connection closes; one that carries flows takes no new
  flow and closes with its last one. No flow is closed, nothing is dialed or
  warmed up, and FakeDNS mappings stay. The call is nonblocking, safe to
  repeat for every path update, and returns zero counts without a loaded
  configuration, before start and after stop. Swift and Kotlin
  `XrayCore.networkChanged()` return `XrayNetworkChangeResult`; the Apple
  packet-tunnel provider and Android's `XrayNetworkChangeCoordinator` make
  this one call when the library has it and the two rebind calls otherwise.
  `xray_core_rebind_wireguard` and `xray_core_rebind_hysteria` are unchanged.
- Select the TUN outbound once per TCP or UDP flow after sniffing. Domain and
  protocol rules can now take precedence over a DNS route, and subsequent UDP
  datagrams keep the same balancer selection.
  Routed UDP DNS queries use per-query permits and a separate, bounded cache
  of route choices. DNS bursts can no longer evict ordinary UDP relays.
  Each UDP query that the TUN routes to a `dns` outbound is now a connection
  in the registry for as long as it is in flight: the outbound's accounting
  counts it and its bytes, and closing it cancels the query.
- A TUN TCP flow no longer drops the rest of an upload when the server
  finishes its response. The last downloaded bytes and the server FIN still
  reach the application, and the upload continues until the application
  finishes it, the flow is cancelled, or `uplinkOnly` elapses. A failed
  read of the server still ends the flow instead of half-closing it.
  `tcp_remote_closed_events` still counts each clean server EOF, which no
  longer means that the flow ended with it. Until the upload ends, such a
  flow keeps its relay and outbound connection, about 4 KiB more than before.
- Keep fresh HTTPS, h2c and DoQ queries running when a stalled connection
  returns a malformed or truncated DNS reply, a server error or a stream
  failure. A fresh reply still returns without waiting for the stalled connection.
- With a plain `fakedns` first in `dns.servers`, TUN and DNS outbounds now
  honor later domain matches that restrict IPv4 answers. Rejected answers
  leave the fake address pool unchanged.
- When a WireGuard or MASQUE UDP socket's send queue fills, TUN now counts
  each dropped datagram in `udp_remote_write_errors` and excludes its bytes
  from `udp_remote_written_bytes`. TUN and SOCKS exclude these drops from
  outbound uplink totals. The UDP flow stays open as before.
- Report XICMP send backpressure and retry QUIC and masked UDP writes when an
  ICMP socket can send again.

## 0.12.0 - 2026-12-16

- Dropping a core after a startup probe now releases the DNS transport and
  outbound router retained by the SRV and TXT resolver for `dns.servers`,
  even when the host never starts or stops that core.
- The observatory skips scheduled checks for members of idle balancers
  after the initial round. The first flow through a skipped balancer
  uses the last known results and triggers fresh checks, up to four at
  a time even with `enableConcurrency: false`. A failed check on resume
  needs confirmation ten seconds later before a previously healthy
  outbound is marked unhealthy. Failure checks and their follow-ups
  still run. Outbounds outside all balancers and the burst observatory
  keep their schedules. Thanks to Loretiks for #316.
- Apple CI reports the release CLI's machine code size by Rust module and
  dependency. Compare two downloaded reports with
  `python3 scripts/report-code-size.py compare before.json after.json` to see
  which parts grew or shrank. This measures linked code on macOS arm64.
- On mobile profiles, XHTTP over HTTP/2 and the HTTP/2 CONNECT outbound
  adjust each download's receive window as its application reads. This
  keeps queues for slow readers small and leaves room for other downloads
  on the same connection. On a Mac with the `Mobile` profile, a 100 ms
  round trip and 64 or 110 downloads read at 50 MiB/s in aggregate, the
  median time for a small request fell from about 124 ms on 0.11.0 to
  102 ms.
- These connections advertise a 65,535-byte stream window and send no BDP
  pings. When response headers arrive, each download gets enough credit to
  bring its window to its share of a 4 MiB opening budget, between 64 KiB
  and 1 MiB. A fast reader can grow its window to 4 MiB. A slow reader's
  queue target is 16–128 KiB.
- At 8 MiB of unread response data across these connections, the core
  pauses socket reads after finishing any frame in progress. Reads resume
  at 7 MiB or sooner if stopped readers hold most of the data. Streams
  with unread data and no progress for 5 seconds can be reset if they
  together hold more than 4 MiB or reads have stayed paused for 5 seconds.
- In comparisons with 0.11.0 on a Mac, CPU cost depended on the size of
  the application's reads. At 40 MiB/s, with reads of at least 16 KiB,
  instructions per byte stayed within 3.5% for 16–110 downloads and rose
  8.5% for 256. With a minimum read of 1,400 bytes, the increase was 3%
  for 16 downloads and 31–46% for 64–256.
- On a path with a 100 ms round trip, eight fast downloads alongside eight
  slow ones could fill the shared buffer in bursts. A small request then
  took about 160 ms (0.11.0 measured about 110 ms). With 16 fast downloads,
  it took about 160 ms (0.11.0 measured 135 ms).
- A response larger than 64 KiB sent at once on a new stream can take one
  extra round trip while the sender waits for credit. Over the same path,
  a 1 MiB response took about 715 ms, up from 611 ms. Twelve concurrent
  downloads of 256 KiB finished as fast as on 0.11.0.
- Standard hosts keep their existing windows. An explicit
  `h2StreamReceiveWindow`, including `4194304`, keeps that XHTTP carrier's
  window fixed and excludes it from the shared read limit.
- The performance gate, the release comparison and the migration benchmark
  give every engine its own WireGuard key and server peer. xray-rust now
  stamps WireGuard handshakes on wireguard-go's TAI64N base, 27 s behind
  the 0.9.0 and 0.11.0 builds the gate compares it with, and a server
  refuses an initiation older than the last one on that key: with one key
  for all of them, a candidate run that followed an anchor run failed.
- A WireGuard outbound that stops now resets the TCP flows it carries:
  WireGuard has no close of its own, and the server used to learn nothing,
  so the far end of each flow stayed open until the server's own timeout
  (no EOF in 20 s in the 0.11.0 device run `android-cancel-v07`). Before
  its device stops, each synchronized TCP flow to a peer it has a session
  with sends one RST, which waits for no answer; the client waits until
  the device has sent everything it was handed, the resets last. The resets
  add at most 250 ms to a stop, and the core's stop (`xray_core_stop`, and
  the CLI on SIGTERM) waits at most 1 s for each WireGuard device it
  closed. Without a live session (the handshake never completed, or the
  session is older than 170 s) no reset is sent and no handshake started.
  Against Xray-core v26.11.9 with 1, 4 and 64 flows, idle, uploading or
  downloading at the SIGTERM, the target saw every flow end within 15 ms in
  each of 20 stops. Flows that carry data both ways at the stop are not
  always ended at once: with an echoing target, 4 of 20 stops with one flow
  and 5 of 20 with four flows left a flow that the server ended only after
  about 5 s.
- WireGuard handshake timestamps use wireguard-go's TAI64N base, 2^62 + 10,
  in place of boringtun's 2^62 + 37, which ran 27 s ahead of it. A server
  accepts an initiation only with a timestamp newer than the peer's last
  one, so Xray-core's client, the official WireGuard apps and the Linux
  module were refused for about 27 s when they took over a key this client
  had just used: against Xray-core v26.11.9 on one key, Xray-core's client
  passed traffic 31 s after this one stopped, and now in 0.1 s. The other
  way round there was no delay and is none. The cost moves to clients of
  the old base: for 27 s after the last handshake of an older xray-rust (or
  another boringtun or GotaTun client) with the same key, this version's
  initiations are refused, and WireGuard's retries every 5 s get through
  after that, so a tunnel restarted on the new version within that window
  waits up to about 33 s for its first handshake (32.7 s measured).
  The timestamp change ships in
  [`xray-gotatun` 0.9.101](https://crates.io/crates/xray-gotatun/0.9.101).
- XHTTP over HTTP/2 copies response data that waits for its reader end to
  end into shared 16 KiB blocks, rather than one allocation per frame. On a
  Mac with the phone profile and 110–256 flows, this takes 2–6 MiB off the
  peak process footprint for the same amount of waiting data. A response
  that waits for nothing holds no block.
- Active TCP downloads now share a TUN read-ahead budget of 4 MiB on
  `Mobile`, 8 MiB on `MobilePlus` and 2 MiB on `LowMemory`. Each flow can
  prefetch up to 256 KiB. A flow with an empty queue can still read 16 KiB
  when the budget is full. For example, on `Mobile` the read-ahead bound
  for 256 flows is 8 MiB, including those extra reads.
- On a Mac with the `Mobile` profile and an application reading 40 MiB/s,
  110 and 256 downloads through freedom peaked at 24 and 32 MiB, down from
  55 and 99 MiB. An iOS packet tunnel also needs memory for the extension
  and its buffers.
- Check that v0.12 release evidence names Android network changes omitted from device testing.
- Burst observatory HEAD probes omit `Accept-Encoding`, matching Xray-core.
- Keep regular `burstObservatory` pings out of the settling interval after
  a network change. A premature failure could suppress the new network's
  probes and leave a balancer using stale results.
- Apply the DNS outbound's socket options to Direct TCP and UDP connections.
  A domain destination now honors `addressPortStrategy` after the DNS rewrite.
- Support Xray-core's `h2c://` and `h2c+local://` DNS servers in the built-in
  resolver, TUN DNS proxy and mobile profile checks. Both schemes explicitly
  select HTTP/2 without TLS. HTTPS keeps a separate encrypted connection.
- A `domain:` rule that starts with a dot matches subdomains of the name
  after that dot, and the dotted pattern, but not that name alone.
- A `fakedns` server whose IP filters reject the proposed fake address no
  longer consumes or renews a lease in the shared FakeDNS pool when the
  servers mix `fakedns` with real servers.
- Allow FFI callers in a Tokio runtime to change the core's worker count
  before config load without panicking during runtime shutdown.
- Keep TUN Freedom UDP flows and their joined destinations open when the
  socket drops the first datagram with `ENOBUFS`.
- Release QUIC network-change followers and MASQUE HTTP/3 driver tasks when connection setup is cancelled.
- Let TCP opens through WireGuard, MASQUE and Hysteria use their transport
  deadlines when the handshake policy is zero.
- Closing a plain HTTP request through the host connection API now cancels
  a blackhole exchange even while the client is still uploading its request.
- An HTTP proxy exchange now closes when the upstream response is truncated
  or forwarding it fails, even if the client is still uploading its request.
- Preserve the most recent Hysteria UDP activity timestamp when send and receive updates arrive out of order.
- Preserve fractional milliseconds in `leastLoad` baselines when comparing
  weighted RTT deviation, so eligible outbounds can carry traffic.
- Send the required WARP HTTP/2 tunnel headers once when a MASQUE profile also supplies them.
- Flush TCP payload read during SOCKS sniffing so a client waiting for a
  response can make progress on a buffered outbound.
- Drop individual oversized SOCKS5 UDP requests at the relay or chained-hop limit and continue sending later datagrams on the association.
- Accept a header-only Shadowsocks 2022 TCP response without consuming a payload nonce, and reject an empty ordinary record as invalid data.
- Read a complete TLS ClientHello record up to 16 KiB plus its header for SNI routing on SOCKS and TUN connections.
- Match `localIP` and `localPort` against the bound listener for Linux TPROXY
  UDP flows. Destination rules still use the packet's original destination.
- TUN TCP retries a lost FIN at its original retransmission deadline even
  after receiving three duplicate ACKs for the preceding data.
- Point ICMPv6 Parameter Problem replies at the unrecognized Next Header
  field and include any parsed Hop-by-Hop header in the quoted packet.
- Release the connection entry for an idle joined TUN UDP destination in the same pass that removes its flow.
- Apply the TUN UDP queue byte limit to a joined datagram including its encoded destination.
- A stale UDP forget for an old joined TUN destination no longer removes
  the destination that replaced it, including one that rejoined the same
  live full-cone leg. The forget carries the generation recorded with the
  queued datagram. A forget for the generation still registered removes
  that destination and its connection. The generation counts in the joined
  datagram's queue bytes. A flow's own datagrams are unchanged.
- Reject unsupported native UDP hops before resolving chain server names or opening sockets when the hop's UDP path is known. Shadowsocks continues to follow its Mux and UDP/443 settings.
- For chained SOCKS and Shadowsocks UDP, pin a named relay to the source IP of
  its first valid reply from the expected port.
- Shaped TLS for WebSocket and HTTPUpgrade now offers an explicit
  `["h2", "http/1.1"]` ALPN pair even when the fingerprint has no ALPN, as in
  Xray-core v26.11.9.
- Flush WebSocket and HTTPUpgrade handshake requests before reading the response so buffered carriers can complete the upgrade.
- Drop empty VMess XUDP datagrams on a shared TUN session, including its initial datagram, so later traffic to each destination can continue.
- Distinguish a normal WebSocket close from a truncated connection, an abnormal status or a malformed close frame, after delivering all preceding data.
- Continue processing WireGuard TCP and UDP flow commands and timers while a
  network change opens a replacement masked carrier.
- Release earlier UDP resolver sockets and reader tasks when XDNS client construction fails or is cancelled.
- Apply `sockopt.domainStrategy` when XDRIVE resolves an HTTP storage host
  or fronting address.
- Honor positive XHTTP Xmux keepalive periods on HTTP/3 when QUIC parameters
  do not specify an interval. As in quic-go, an HTTP/3 keepalive is at most
  half the idle timeout, so a very large `hKeepAlivePeriod` no longer reaches
  the QUIC connection unbounded.
- `serde`, `serde_core` and `serde_derive` 1.0.229 were yanked and are now
  1.0.230; `heapless` is 0.9.4, which fixes nine unsoundness advisories in
  types this build does not use.
- The GotaTun fork is `xray-gotatun` 0.9.101: it carries upstream's fix for
  RUSTSEC-2026-0663 (commit `891e2137`, GotaTun 0.10.0), under which one
  oversized UDP datagram on Windows stopped all inbound WireGuard traffic.
  The changed code is Windows-only and outside this build, which also brings
  its own UDP transport.
- The `http` crate is updated to 1.6.0. Its string conversions now refuse a
  header value with a byte above 0x7f, so a gRPC `user_agent`, a MASQUE or
  XDRIVE header, an HTTP outbound header over HTTP/2 or a REALITY crawl
  `Referer` that is not ASCII would have been refused where Xray-core sends
  it unchanged. Those values are now built from their bytes, which keeps the
  rule they had before: any byte but a control character other than tab
  goes out as written, and CR, LF, NUL and DEL are still refused.
- The performance gate judges the UDP rows against 0.11.0 alone: the 0.9.0
  build hangs on UDP now and then (in about half of its runs over XHTTP on
  HTTP/2, in one of 26 elsewhere), which ended the first and the third
  campaign. The contract can also take a single row off the 0.9.0 reference
  (`rowOverrides`, `"anchor": "prev"`). The collector no longer ends a
  campaign over a compiler seen beside a run, which ended the second one
  (macOS's `ANECompilerService`): such a run is discarded, kept in the
  manifest, and repeated once no compiler has been seen for 20 s, at most 5
  attempts per run and 60 discarded per campaign; a machine that stays busy
  for 15 minutes, or any other fault, still ends the campaign.
- The performance gate has its first thresholds, from the first complete A/A
  campaign (143 rows on main): instructions per GiB, footprint per held flow,
  the idle footprint and the heap held after a burst now fail a release
  campaign when the candidate is worse than its reference by more than 2 to
  3 % (or twice the campaign's own A/A), and each burst row has an absolute
  ceiling about 10 % above its measured level. Throughput, latency and peak
  footprint stay recorded only: their A/A on the release Mac while in use
  was 6 to 19 %.
- TUN UDP is full cone, as in Xray-core: the destinations one app port sends
  to through one outbound, each at the address it is dialed at, share one
  leg, so they meet one socket at the server, and a reply from an address the
  port never sent to reaches the app from that address. It covers freedom,
  Trojan, Shadowsocks, SOCKS, Hysteria2, and VLESS and VMess over XUDP;
  native VLESS and VMess UDP, Mux, WireGuard, MASQUE and freedom with
  `redirect`, `proxyProtocol`, `noises` or `finalmask.udp` keep a flow per
  destination, and so does a destination dialed at another address than the
  app's (a fake IP or a sniffed name): it behaves as before. Unlike
  Xray-core, each destination is still restored from FakeDNS, sniffed and
  routed on its own. One destination's send error leaves the others of its
  port. The XUDP Global ID is a keyed BLAKE3 of the app port and the
  outbound. A port's destinations count against the profile's UDP flow limit
  as flows did; a joined destination idles out after a quiet period, keeps
  its access line and its connection, and the host can close it alone; a leg
  idles out after 60 seconds, as a flow did. One port talking to 64
  destinations through freedom holds 90 KiB of heap and one socket instead
  of 924 KiB and 64 sockets. A port with one destination holds what a flow
  did, 14.4 KiB.
- A `fakedns` DNS server that Xray-core asks for some names only now starts
  instead of failing parsing: with `domains`, after another server, beside a
  server with `domains` or `localhost`, with `skipFallback`, `finalQuery`,
  `queryStrategy` or `expectIPs`, and several times in one list. Each entry
  stays a server in its place, as in Xray-core v26.11.9: an A query through
  the TUN DNS anchor (UDP or TCP) or a DNS outbound walks the name's plan,
  asks the real servers ahead of `fakedns` first and gets a fake address
  when none of them answers; a name the plan does not send to `fakedns` gets
  a real answer, and the core's own lookups for routing and dialing never
  get a fake one. An AAAA query `fakedns` would answer is answered empty, as
  fake addresses stay IPv4 only. Such a `fakedns` fails beside
  `dns.fakeIp`, with `enableParallelQuery`, without another server or
  without an IPv4 pool. The every-name `fakedns` first in the list still
  maps onto `dns.fakeIp` unchanged, and a config without `fakedns` builds
  the same resolvers as before.
- The release evidence measures memory and CPU in a way that shows slow
  growth. Until 0.11 each release was compared with the one before it, by
  the sampled peak RSS and the speed of one flow, with a budget of 110% that
  only had to be disclosed; most of the memory growth since 0.9.0 was clean
  code pages, which RSS counts and the iOS footprint does not. From 0.12 one
  campaign runs the candidate, a copy of it, builds of 0.9.0 and 0.11.0, and
  the Xray-core v26.11.9 client, and each figure is judged against the
  better of 0.9.0 and the previous release, so no release can drift more
  than one threshold from 0.9.0. It records instructions per GiB, speed and
  peak footprint for every protocol the release comparison covered, plus
  VLESS over WebSocket and gRPC; the idle footprint of a typical client;
  the footprint per idle flow with 1000 flows open; and the peak and the
  memory still held after bursts on freedom, XHTTP packet-up with its real
  1,000,000-byte POST limit, Hysteria2 and WireGuard, also with the mobile
  memory class. Every protocol is compared with the Xray-core client in
  every release. A threshold applies only once an A/A campaign, the
  candidate against its own copy, has measured the noise of its figure; a
  row that fails is cleared by a new campaign in which it passes or by a
  bounded exception for that release (`docs/v012-release-evidence.md`).
- A TUN over a file descriptor no longer drops what the host sends when the
  core's inbound queue is full, by bytes or by packets: the core stops
  reading the descriptor until the queue has room, and the packets wait in
  the kernel's TUN queue. The queue is bounded in bytes, so at an MTU above
  1500 uploads filled it before its packet slots, and on the `Mobile`
  profile 64 uploads on the host harness lost 70 to 125 segments per
  512 MiB and ran at about 475 MiB/s at MTU 4000 and 9000; they now lose
  none and run at 2,300 and 2,790 MiB/s. `xray_tun_push_packet` still
  drops, counts and reports a packet that finds the queue full.
- ABI 1.19: `XrayTunStats` gains five counters of the TUN packet path,
  always on in release builds: `tun_loop_turns` (wakeups of the loop that
  owns the packet stack), `tun_stack_polls` (passes of the stack over its
  sockets), and the file-descriptor pump's `tun_fd_read_calls`,
  `tun_fd_read_would_block` (reads that found no packet) and
  `tun_fd_write_calls`. With the packet counts already there they give
  packets per loop turn and system calls per packet on a phone. They wrap
  modulo 2^64; subtract two snapshots. Each task adds its counts once per
  turn, measured at no cost in instructions. The struct grows from 592 to
  632 bytes on 64-bit targets; older callers keep working. Kotlin
  `XrayTunStats` and Swift `XrayTunStatsSnapshot` carry them as
  `tunLoopTurns`, `tunStackPolls`, `tunFdReadCalls`, `tunFdReadWouldBlock`
  and `tunFdWriteCalls`.
- A Shadowsocks or SOCKS outbound's UDP flow no longer keeps a 64 KiB
  receive buffer for as long as it is open: each datagram is read into an
  uninitialized buffer on the stack of the poll that receives it and decoded
  there. Measured on macOS against Xray-core v26.11.9, 100 idle UDP flows
  through the SOCKS inbound: Shadowsocks 2022 153,539 to 87,843 bytes of heap
  per flow, SOCKS 149,811 to 84,275; an open TUN UDP flow through
  Shadowsocks 78.4 to 14.3 KiB, as much as through freedom. A UDP round trip
  through TUN and Shadowsocks costs what it cost (135,754 against 136,300 and
  136,296 instructions for the same binary twice). The largest datagram
  read is unchanged, and nothing else changes.
- Shadowsocks without Mux and SOCKS now carry UDP through a
  `streamSettings.sockopt.dialerProxy` chain, as in Xray-core: their datagrams
  ride the hop's own UDP to their server over a VLESS, VMess, Trojan,
  Shadowsocks or SOCKS hop, and longer chains in turn, where every such flow
  failed by name. A SOCKS outbound opens its association through the chain.
  No socket of this side carries those datagrams, and nothing changes for an
  outbound without a chain. A datagram is carried whole up to what the hop
  takes (8192 bytes over VLESS and Trojan, a whole IP datagram over SOCKS),
  where Xray-core cuts every datagram at 8192 bytes. A freedom or HTTP hop
  cannot carry them: the flow fails by name before any lookup or socket.
- UDP now goes through a `streamSettings.sockopt.dialerProxy` chain when the
  outbound carries it inside its own stream, as in Xray-core: VLESS, Trojan
  and VMess, and any outbound whose UDP rides Mux or XUDP, over any hop that
  carries TCP, HTTP and freedom included. Before, every UDP flow of a chained
  outbound failed ("outbound chaining does not support UDP"), so QUIC, calls
  and games did not work on a double-hop profile. A UDP name server routed to
  such an outbound is answered through the chain too. A Mux or XUDP pool
  stays with its outbound and always dials through that outbound's chain.
  Where datagrams would leave beside the chain, the flow fails by name and
  opens no socket: Shadowsocks without Mux, SOCKS, and UDP through a freedom
  outbound's `dialerProxy`. Nothing changes for an outbound without a chain.
- A REALITY outbound now works in a `streamSettings.sockopt.dialerProxy`
  chain (or the legacy `proxySettings` form), as in Xray-core, where the
  parser refused "outbound chaining over REALITY" and the core "REALITY over
  a preconnected stream". It can be the outbound that has `dialerProxy`,
  whose handshake now runs over the stream the next hop returns, after that
  carrier's masks and fragment, each applied once; it can be the hop that
  carries another outbound, a freedom target included; and it can sit in
  the middle of a longer chain. The ClientHello, the crawl of a server that
  answers with a real certificate and the verification are the same as over
  a socket, and nothing changes for an outbound without a chain. A
  third-party REALITY engine that can only dial its own socket fails with
  "REALITY cannot use a chained TCP carrier" rather than leave the chain.
  UDP and DNS through a chain are still refused.
- `serde_json` is updated from 1.0.154 to 1.0.157 for an advisory: a
  `RawValue` read from a `Map` could hold content that is not one valid JSON
  value (serde-rs/json#1382). This build does not use `RawValue`, so no
  config or FFI input reached the defect.
- A Shadowsocks connection with a classic AEAD method (`aes-128-gcm`,
  `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305`) costs up to a
  third less CPU in bulk. A write sealed one record of at most 8,158 bytes
  and sent it alone, and a read handed over one record; a write now seals
  up to four records, 32 KiB, for one send, and a read opens every record
  that has arrived, up to 64 KiB, in the caller's buffer, so the plaintext
  needs no buffer of its own. The records on the wire are unchanged, and a
  write of 1 KiB still leaves as one record at once. Measured on macOS
  against Xray-core v26.11.9 by the instructions the CLI retires, against
  the same binary under another name (-2.9 to +3.9%), medians of five runs
  of 256 MiB: with `aes-128-gcm` 34% fewer per GiB downloading, 30% fewer
  both ways at once and downloading on 8 flows, 17% fewer uploading and 21%
  fewer uploading on 8 flows, with 63 to 83% fewer system calls; with
  `chacha20-poly1305` 14% fewer downloading and 9% fewer uploading. A 1 KiB
  request answered with 1 KiB costs what it cost (+0.3%). It costs memory
  while data moves: a batch's 32 KiB is held from the write to the flush
  that sends it, then waits on its thread for the next batch, so a process
  keeps one per thread that has sent one, and a read now fills up to 64 KiB
  of the relay's buffer. In `phys_footprint`, 8 flows peaked 0.2 to 0.4 MiB
  higher uploading or downloading, and 15 seconds after an 8-flow upload,
  with the connections open, the process held 0.2 to 0.3 MiB more; one flow
  and downloads came back to within 0.1 MiB. An idle connection holds no
  batch. Shadowsocks 2022, UDP and other protocols are unchanged.
- A download over TLS or REALITY costs a sixth less CPU. A read of a TLS
  session returned the plaintext of one record (at most 16 KiB) whatever
  room the relay had, so the relay sent each record on by itself; it now also
  takes the records that are already in the socket, up to the room it has or
  64 KiB, and stops as soon as the socket has nothing more, so a small reply
  is not held back. Reads beneath a Vision flow still stop at each record
  until Vision resolves to `End`, so the cleartext after `Direct` is never
  taken by the session. A failure or end of the session met after some
  records is reported by the next read, after their plaintext. Measured on
  macOS against Xray-core v26.11.9, one flow of 1 GiB, instructions of the
  CLI per GiB (an identical copy of the old binary differs by 0.2% or less):
  VLESS+REALITY+Vision download 6,194 -> 5,209 M (-16%) with half the system
  calls (240 k -> 121 k per GiB), the same in both directions at once
  4,823 -> 4,218 M (-13%), Trojan over TLS download 6,210 -> 5,082 M (-18%),
  VLESS over TLS download 6,176 -> 5,201 M (-16%) and with eight flows
  5,632 -> 4,520 M (-20%, 198 k -> 83 k system calls per GiB). Uploads and
  the cost of a 1 KiB request and its reply (about 155 k instructions and
  7.3 system calls) do not change. The relay's lent 128 KiB buffer is filled
  further while a download runs: a REALITY download's peak footprint is
  about 90 KiB higher with one flow (2.60 -> 2.69 MiB) and 0.5 MiB higher
  with eight (3.62 -> 4.10 MiB); without the 64 KiB bound it was 0.2 and
  0.9 MiB, for 0.1 to 1.6% fewer instructions than with it. Idle connections
  hold nothing more. The copy of each record inside the TLS library is
  unchanged.
- A Hysteria2 upload holds about 2 MiB less at its peak. Every byte written
  to a QUIC connection stays in quinn's send buffer until the server
  acknowledges it, up to the connection's send window, and that window never
  went below 2 MiB; on a path whose congestion window is smaller, as on a
  loopback or a slow uplink, the upload kept 2 MiB queued that the path could
  not use. The floor is now 1 MiB. The window still grows to twice the
  congestion window and at most 10 MB, and it now follows the congestion
  window down as well, so a path that slowed does not keep queued what its
  faster stretch allowed. Measured on macOS as `phys_footprint` of the CLI
  against Xray-core v26.11.9 on loopback, peak during a 256 MiB upload, two
  runs on each memory class: one upload 7.0-7.5 MiB before and 4.9-5.4 MiB
  now; eight uploads on one connection 10.6-10.8 MiB before and 7.0-8.3 MiB
  now; an open connection is 2.5-2.8 MiB either way. What the process keeps
  15 s after the upload depends on the allocator from run to run (2.9-7.3 MiB
  before, 2.9-5.2 MiB now) and no gain is claimed there. Uploads cost what
  they cost: the instructions per GiB of one upload differ from main by
  +0.7% (+0.9% on the constrained class, `XRAY_TUN_PROFILE=mobile`) in
  medians of five interleaved runs, where the same binary under another name
  differs by +0.7% (+1.1%). Behind a 100 ms round trip a 4 MiB upload on a
  fresh connection takes 0.82 s and a 64 MiB one 1.84-1.92 s, against
  0.80-0.83 s and 1.84-1.96 s before. Not changed: XHTTP over HTTP/3, whose
  `stream-up` uploads measured 1.7% more instructions at the same floor and
  keep 2 MiB; MASQUE and DNS over QUIC, which keep a fixed 2 MiB send
  window; the 10 MB ceiling; how much one write hands quinn (writes of at
  most 16 KiB lowered the peak by another megabyte but left it allocated
  after the upload). A 512 KiB floor for the constrained memory class was
  measured and not taken: 1.2% more instructions per GiB where the control
  differed by 0.2%.
- A transfer through a WireGuard or MASQUE outbound no longer stays in the
  process's memory after it ends. Each TCP flow of the tunnel had a receive
  and a send buffer of the profile's size (1 MiB each on the desktop
  profiles, 256 KiB on the phone ones) from its first byte until it closed,
  and the pipe between the flow and the task that relays it, bounded at
  64 KiB each way, held a 256 KiB block for a direction that had moved bulk
  and kept it. A flow now has no send buffer until it sends: the buffer
  starts at 2 KiB and doubles while the application has more than it holds,
  up to the flow's share of the stack's 1 MiB of send credit (the whole
  buffer for one flow, 128 KiB each for eight), and every five seconds the
  stack replaces a buffer that held a quarter of its size or less since its
  last look by one that fits, or by none, once the peer has acknowledged what
  is in it. The pipes are the adapter's own: 2 KiB for a short exchange,
  64 KiB each way under a transfer, given back at the same look; a read and
  a write take the task's cooperative budget as those of the pipe before
  did. The receive buffer keeps its size, which fixes the window scale the
  flow offers, as an anonymous mapping of its own, new and zero for each
  flow: only the pages data has reached are memory, and they leave when the
  flow closes. Measured on macOS as `phys_footprint` of the CLI, which is
  2.2 MiB idle and 2.7 MiB with eight idle flows before and now, against
  Xray-core v26.11.9's WireGuard server on a loopback, two or three runs of
  each binary: eight uploads of 16 MiB reached 14.4 MiB and the process held
  13.6 to 13.7 MiB twelve seconds after they ended, the flows still open,
  where it now reaches 6.1 to 6.2 MiB and holds 3.6 to 3.8 MiB; with the
  phone limits 8.2 to 8.6 and 7.5 to 7.8 MiB before, 6.1 to 6.6 and 3.7 to
  3.8 MiB now. Eight downloads: 4.5 MiB at the highest and after before, 3.8
  to 4.0 and 3.4 to 3.5 MiB now; eight downloads whose readers start two
  seconds late: 6.3 to 6.6 and 5.8 to 6.2 MiB before, 5.3 to 5.4 and 4.4 to
  4.5 MiB now. Thirty seconds after its flows closed the process held either
  all of that or 3.0 MiB before, as the allocator did or did not return what
  was freed (13.6 MiB in three upload runs of four), and holds 3.0 to
  3.1 MiB after downloads and 3.5 to 3.7 MiB after uploads now. Through
  MASQUE, one run of each: eight uploads 14.4 MiB and 13.6 MiB before, 7.7
  and 3.7 MiB now. A flow that only stays open costs what it did, since the
  pages of a buffer nothing was written to were not memory before either.
  What a download leaves in its receive buffers still stays until its flows
  close: 0.4 MiB of the 3.4 to 3.5 MiB above, 1.4 to 1.5 MiB of the 4.4 to
  4.5 MiB when the readers were late. The limits, the windows, the window
  scale, the two shared credits and the vendored smoltcp are unchanged. A
  bulk transfer costs what it did: for eight flows over WireGuard,
  instructions per GiB are +0.6% for download and +0.4% for upload against
  main, where the same binary under another name differs by -0.1% and
  +0.0% and main's own four runs span 2.7% and 0.8%; throughput +0.2% and
  -3.5%, against 0.0% and -3.4%. A short flow, one that opens, exchanges
  one message and closes, took 2.19 million instructions against main's
  2.16 million, +1.4% (median +1.0%), in eight interleaved runs of each
  (2.14 to 2.30 million against 2.14 to 2.19 million; the same binary
  under another name 2.10 to 2.19 million, -0.5%), and after 480 of them
  the process held 7.7 to 7.8 MiB where main's held 10.7 to 11.2 MiB. The
  stack visits every flow on every turn, and does nothing there for the
  buffers of one that holds none, such as a flow waiting for its peer's
  FIN; the look gives back what the rings and pipes no longer use in a
  pass of its own. The stack's look is a timer only while a flow holds a
  send buffer or pipe memory: the process had 245 wake-ups in
  an idle 30 seconds against main's 243, 249 against 249 to 250 in the 30
  seconds after a burst of eight downloads, and 241 to 242 against 240 to
  241 in the 30 seconds after those. Covered by a test that fills the send
  buffers of four flows against a far end that does not read and requires
  what the process is charged to come back to within 1.5 MiB of where it
  began while the flows are still open; on main's sources 4.7 MiB is still
  charged 25 seconds later on macOS and 8.9 MiB on Linux. `xray-wireguard`
  now depends on `libc` on unix, for the mappings.
- A connection that is open and carries nothing holds a sixth of the memory
  it held. Through a SOCKS, HTTP, `dokodemo-door` or transparent-proxy
  inbound to a freedom outbound, an idle connection kept 21.1 KiB of heap in
  24 allocations and keeps 3.7 KiB in 17. Three things it kept are gone. The
  task of a connection was as large as what made the connection (the
  client's request, sniffing, routing, the outbound's dial and every
  handshake on its way, 9 KiB as one future) for as long as the connection
  stayed open; that is now two futures of their own, freed when the relay
  starts, and the task is the relay, 1.8 KiB. Each direction of a relay kept
  a 4 KiB read buffer; a direction now has one from a read until what it
  read is written and the next read finds nothing, and the thread that runs
  it keeps the buffer for the direction it runs next, so a direction that
  waits has none and neither asks the allocator for anything. And each relay
  had a channel on which its directions told its idle timer that bytes had
  moved, 0.8 KiB; they now set a mark that the timer reads once it has
  polled them, which also spares the task a wake-up for every burst it
  relays. Measured on macOS as `phys_footprint` of the CLI, which is 1.6 MiB
  idle: 100 idle connections add 0.6 MiB where they added 2.2 MiB, and 1,000
  add 3.7 MiB where they added 21.0 MiB, on the constrained memory class as
  on the standard one. Over VLESS with TLS against Xray-core v26.11.9 an
  idle connection keeps 29.3 KiB of heap where it kept 46.6 KiB, and 1,000 of
  them add 30.4 MiB where they added 47.7 MiB; 20 KiB of what is left is the
  TLS session's record buffer, which this change does not touch. A SOCKS UDP
  association keeps 69.7 KiB where it kept 76.6 KiB, 64 KiB of either its
  datagram buffer.
  A TUN TCP flow's task is its relay as well: 2.3 KiB where it was the
  10.2 KiB of the flow's open (2.5 KiB against 12 KiB in the sizes the
  allocator of macOS and iOS has for them), and, by the size of its type,
  0.8 KiB beside the bridge under an admission callback, where it held the
  bridge twice, 21 KiB. A
  flow that has carried nothing holds 16.1 KiB of heap where it held
  24.1 KiB, one that has been quiet for a few seconds 40.0 KiB against
  48.0 KiB, and one that has just carried data 72.5 KiB against 80.5 KiB;
  the rest is the stack's socket buffers, which are unchanged.
  A relay does less work than it did, by the instructions the CLI retires
  against the same binary under another name as the control, medians of
  five runs. A connection that goes idle between exchanges of 1 KiB each way
  costs 12 to 29% fewer instructions an exchange, on 1 connection and on 64,
  back to back and with 5 ms between them, to freedom and over VLESS with
  TLS, where the control differs by -1 to +3%: the wake-up the channel cost
  is gone, and taking and leaving the thread's buffer costs less than that.
  (One of the eight cases, 64 connections to freedom back to back, shows 7%
  fewer with the control at +6% and runs of one binary 15% apart, which is
  no finding.) A connection that is made, carries a byte each way and is
  closed costs 6 to 9% fewer instructions to freedom and 2 to 6% fewer over
  TLS (control -1.7 to +1.2%). Bulk is unchanged: for 1 and 8 flows,
  download and upload, instructions per GiB differ by -1.0 to -0.1% over TLS
  (control -0.2 to +1.1%), and by -2.1 to +5.9% to freedom, where the
  control differs by +0.4 to +8.8% and runs of one binary are 5 to 23%
  apart. A 256 MiB download through a TUN TCP flow is unchanged as well
  (-7% in the test's process, control -2%, runs of one binary 7 to 20%
  apart).
  Once connections close, the heap is back at its idle size at once, as it
  was. What the footprint then shows is the allocator's doing: macOS marked
  freed memory as reclaimable at once only where more than some 30 MiB of it
  was free together, and otherwise kept it for half a minute or longer. So
  1,000 closed connections to freedom leave a footprint of 5.3 MiB where
  they left 22.6 MiB, but 1,000 closed connections over TLS leave their
  32.4 MiB for at least half a minute, where the 49.8 MiB they used to take
  fell to 10 to 12 MiB within three seconds. The code as it was does the
  same below that size, where 500 such connections leave their 26.3 MiB,
  and the new code crosses it later, where 2,000 fall from 62.0 MiB to
  16.7 MiB.
  UDP flows, the 128 KiB buffers a relay borrows for bulk, the timeouts and
  the bytes on the wire are unchanged. Covered by a test that counts the
  heap of the runtime's own threads for 64 idle SOCKS and HTTP `CONNECT`
  connections and holds it to 5 KiB each, which one kept 4 KiB buffer
  exceeds; by bounds on the two task futures; and by the TUN flow tests,
  whose bounds are now 76, 44 and 20 KiB. Each fails on the code as it was.
  See [Policy](docs/config-compatibility.md#policy) and
  [Architecture](docs/architecture.md).
- A burst of parallel transfers through a SOCKS, HTTP, `dokodemo-door` or
  transparent-proxy inbound, or through a reverse session, no longer stays in
  the process's memory. Each relay direction that moves bulk borrows a 128 KiB
  buffer from the process, and the process kept up to 64 free ones (16 on the
  constrained memory class) for the rest of its life. It now looks at its free
  buffers every five seconds, gives up those no direction took since its last
  look and keeps at most 64 or 16 of the others, so a free buffer nobody takes
  is gone in five to ten seconds. Measured on macOS as `phys_footprint` of the
  CLI, which is 1.7 MiB idle: after 48 parallel downloads whose readers start
  a second late, so that every direction holds a full buffer, the process
  held 8.9 MiB a minute later and holds 3.1 MiB fifteen seconds later now,
  where 48 quiet connections alone take 2.8 MiB; on the constrained class 5.2
  to 8.9 MiB before, as the allocator did or did not return what the process
  freed past its 16, and 3.1 MiB now; after 8 such downloads 3.0 MiB before
  and 2.1 MiB now. The peak is the same 8.9 MiB, and each worker thread still
  keeps one buffer. Giving a buffer back to the allocator was not enough:
  macOS went on counting freed blocks of this size in the footprint, so on
  unix each lent buffer is now an anonymous mapping of its own, unmapped when
  given up. A read does nothing it did not do before: for 1 and 8 flows,
  download and upload, to freedom and over VLESS with TLS against Xray-core
  v26.11.9, instructions per GiB differ from main by -1.2% to +0.3%, where
  the same binary under another name differs by -1.1% to +0.3%. A burst that
  starts after the buffers are gone costs what it cost with them kept: three
  bursts of 8 downloads twelve seconds apart took 957, 953 and 949 million
  instructions per GiB, against 955, 954 and 944 on main, and the same time;
  a new buffer costs about 6 microseconds, a kept one 1. Between two looks
  the process keeps every buffer that comes back, so transfers that stop and
  start together do not have their buffers unmapped and mapped at each turn:
  128 downloads that each receive 1 MiB every 200 ms and are read only
  between those bursts took 829 million instructions per GiB, against 822 and
  830 for two series of main's binary, with a footprint of 20.4 MiB at its
  highest, where main's reached 32.7 MiB because the buffers it frees past
  its 64 stay charged while it allocates new ones. The pool looks at its free
  buffers only while it has any: an idle process had no wake-up in 60 seconds
  before a burst or after one, and the minute in which a burst's buffers go
  has six. TUN flows do not use these buffers and are unchanged. Covered by a
  test that measures the memory its own process is charged for on macOS and
  Linux and fails with the pool as it was. See
  [Policy](docs/config-compatibility.md#policy).
- An XHTTP packet-up flow no longer keeps a buffer of `scMaxEachPostBytes`
  (1,000,000 bytes by default) once it has uploaded. The pipe between a flow
  and the worker that sends its POSTs was `tokio::io::duplex`, whose buffer
  grows to the pipe's capacity under an upload and is freed only when the
  flow closes; over HTTP/1.1 the worker kept its own body buffer of that size
  beside it. The pipe now hands what was written to the worker as the next
  POST's body, as Xray-core's pipe hands over its buffers: between POSTs a
  flow owns no body buffer, and an uplink byte is copied once on its way into
  a request where it was copied twice. A body is allocated at the length of
  the one before it, and HTTP/1.1, which gets a sent body back, carries the
  body after next in its buffer for as long as the flow keeps uploading. The
  worker's task is also 8,800 bytes smaller on every HTTP version, for every
  open flow: it held the HTTP/1.1 send twice. A release client whose 16 flows
  each upload 8 MiB in turn through Xray-core v26.11.9 and then stay open
  measures 7.9 MiB of physical footprint instead of 26.3 MiB over HTTP/2,
  7.0 MiB instead of 52.8 MiB over HTTP/1.1 and 7.7 MiB instead of 38.8 MiB
  over HTTP/3; five seconds later 4.6, 5.1 and 6.6 MiB instead of 25.9, 52.8
  and 36.1 MiB. In the heap a flow whose burst of two full POSTs has been
  answered holds 15 KiB over HTTP/2, 16 KiB over HTTP/1.1 and 27 KiB over
  HTTP/3 instead of 1,001, 1,978 and 1,012 KiB, and an idle one 16, 16 and
  24 KiB instead of 25, 25 and 33 KiB, the test server's share included. One
  uploading flow executes 3 to 5% fewer instructions per GiB over HTTP/2 and
  7 to 9% fewer over HTTP/1.1; over HTTP/3 the 1% it measures fewer is the
  spread of repeated runs. Its speed and the 32 ms round trip of one byte
  are unchanged. Its peak footprint is 5.5 to 5.8 MiB instead of 5.7 to
  6.3 MiB over HTTP/1.1 and 7.9 to 8.8 MiB instead of 11.1 MiB over HTTP/3;
  over HTTP/2 it is 9.2 to 10.7 MiB against 9.0 to 9.5 MiB, inside the 7.3
  to 11.8 MiB that single runs spread over on both sides. The size of the
  POSTs, their number and the interval between them are unchanged.
- `dokodemo-door` (and its alias `tunnel`) without `followRedirect` is now
  Xray-core's fixed-destination forwarder: a TCP and/or UDP listener on one
  port whose every flow is routed to `address`:`port` (or `rewriteAddress`,
  `rewritePort`), with `network`, `userLevel`, sniffing and a `portMap` entry
  for the inbound's own port. Whole configurations with v2rayNG's local DNS
  inbound or v2rayN 6.x's `api` inbound load instead of failing; the `udp`
  and `allowTransparent` fields v2rayN writes there, which Xray-core does not
  read, are ignored with a warning. Flows go through the SOCKS handlers, so
  routing, the `dns` outbound and FakeDNS behave as for SOCKS, and UDP has a
  SOCKS association's bounds: one flow per client, 128 per listener with the
  least recently active evicted, the shared global budgets, a 60-second idle
  timeout. As for SOCKS and HTTP, a listener beyond loopback needs
  `allowUnauthenticatedLan`. `portMap` keys for other ports, REDIRECT mode,
  UNIX sockets and port ranges stay refused. The TPROXY form is unchanged.
  Covered by parser tests and loopback runtime tests, including a DNS query
  over UDP and TCP answered through the `dns` outbound; not run against
  Xray-core.
- A WireGuard outbound takes Xray-core's `reserved`, so Cloudflare WARP
  profiles, which all carry their three-byte client id there, load instead of
  failing. As in Xray-core, the bytes go over bytes 1..3 of every datagram
  sent to every peer, inside any UDP mask, and bytes 1..3 of every datagram
  received are cleared before WireGuard reads it, whether `reserved` is set or
  not. The field takes the JSON Xray-core's Go `[]byte` takes: an array of
  0..255 or base64, of 0 or 3 bytes; `null` now loads too. Profile import
  reads a wg-quick `Reserved` line into it. The bytes are written at
  xray-wireguard's own socket boundary, in place, so the GotaTun fork is
  unchanged; without `reserved` a datagram is sent as before. Covered by a
  relay test against two GotaTun peers that answer with non-zero bytes there
  and by Xray-core's WireGuard inbound, plain and under Salamander; not tested
  against Cloudflare's servers.
- A Hysteria outbound whose `tlsSettings` name a `fingerprint`, as panel
  exports often do, parses with a warning that the fingerprint is ignored,
  as Xray-core v26.11.9 ignores it: its QUIC handshake is not shaped by
  uTLS. The parser refused the profile. An unknown name still fails, as in
  Xray-core.
- An inbound's `port` may be a string naming one port, such as `"1080"`, as
  Xray-core v26.11.9's `PortList` reads it; the parser asked for a number.
  Lists, ranges and `env:` ports, which Xray-core also reads, are still
  refused, now with an error that says so.
- `routing.domainStrategy` ignores case, so `ipifnonmatch` or `IpOnDemand`
  work, and a name it does not know is read as `AsIs` with a warning, as
  Xray-core v26.11.9 reads it, instead of failing the configuration.
- `tlsSettings.alpn` may be one comma-separated string, such as
  `"h2,http/1.1"`, as Xray-core v26.11.9 reads its `StringList` fields; the
  parser asked for an array. A routing balancer's `selector` given as one
  string is split at commas in the same way, where it was read as a single
  prefix.
- A configuration may carry comments, as Xray-core v26.11.9's local
  configuration files may: `//` and `#` to the end of the line and `/* */`
  blocks outside strings are removed before decoding, by a port of
  Xray-core's comment reader, in the CLI, the core and every FFI entry point
  that takes configuration JSON, routing policy replacement included. Such a
  configuration failed with a JSON syntax error. Comments keep their
  newlines, so an error still names the input's line, and a configuration
  without comments is read byte for byte as before.
- A VMess outbound reads `security` as Xray-core v26.11.9 does: ignoring
  case, `aes-128-gcm` and `chacha20-poly1305` pick that cipher and any other
  string, `none` and `zero` included, means `auto`, where the parser refused
  everything but the three names. A nonzero `alterId` is ignored, as
  Xray-core ignores it, instead of failing the configuration: the client
  always speaks AEAD. `vmess://` links with `scy=none` or `aid=64`, which
  older panels still write, import the same way.
- A REALITY outbound reads the server's key from `realitySettings.password`,
  the name Xray-core v26.11.9 documents, as well as from `publicKey`; when
  both are set, a nonempty `password` wins, as in Xray-core. An absent or
  `null` `shortId` is the empty short id, as Xray-core reads it, instead of
  failing the configuration. A `trojan://` link with `security=reality` and
  no `sid` now imports too, as a `vless://` link already did.
- An open TUN UDP flow holds 14 KiB of heap instead of 76 KiB. Its task, and
  that of a SOCKS UDP flow, kept the room for the largest outbound open
  (Trojan's, 16 KiB, held twice under the handshake timeout) for as long as
  the flow relayed, and the TUN task held its whole bridge twice. The open now
  runs in an allocation of its own, freed once the flow is open, and the TUN
  task holds the bridge once: the TUN flow's task is 10.5 KiB instead of
  74 KiB and the SOCKS flow's 9.3 KiB instead of 36 KiB. Nothing changes on
  the datagram path. A test bounds the heap of an open TUN UDP flow at 24 KiB.
- The macOS `xray-rust` binary is linked with chained fixups, so the loader no
  longer dirties its `__DATA_CONST` pages at launch: the idle footprint drops
  from 2208 to 1584 KiB on arm64. An x86_64 build gets them only with
  `MACOSX_DEPLOYMENT_TARGET` 11.0 or later, since macOS 10.15 and earlier
  cannot load them; the libraries the Apple hosts link are unchanged.
- One TCP flow that only downloads through a MASQUE outbound no longer stops
  for seconds after a burst loss. Xray-core's MASQUE server drops the tail of
  its 512-packet tunnel queue once a download outruns it, which leaves
  hundreds of small holes in what arrives. The userspace TCP/IP stack kept
  four out-of-order ranges and dropped the data beyond them; the server then
  resent that data one segment for each acknowledgement, and the stack
  acknowledged each of those segments 10 ms late, because it arrived in order
  and alone. The gap was refilled at about 110 KiB/s, and at one segment per
  round trip plus 10 ms on a real path. The stack now keeps 32 ranges, and it
  remembers how far its peer has sent, so a segment that refills a gap it had
  to forget is acknowledged at once, as one that fills a gap it holds data
  behind always was (RFC 5681, section 4.2). On a loopback one 64 MiB
  download took 3.2 to 3.8 s (17 to 20 MiB/s) and takes 0.3 s (184 to 224
  MiB/s; Xray-core's own client: 95 to 170), and one of 512 MiB ran at 91 to
  108 MiB/s and runs at 241 to 249 (Xray-core: 162 to 184), at the same
  instructions per byte. This was the known limitation "MASQUE's one-flow
  download" of 0.10.0 to 0.11.0. The server's queue holds 640 KiB: one flow
  can overrun it with the 1 MiB receive window of the `Desktop` and
  `Throughput` profiles, and with the 256 KiB of a phone profile three or
  more busy flows can together. Uploads, full duplex, eight parallel
  downloads and latency measure as before. The WireGuard outbound runs the
  same stack and takes both changes: nothing is dropped on a loopback there,
  so its numbers are unchanged, and a download that loses a burst on a real
  network is repaired the same way. TCP that enters through the TUN interface
  is terminated by other sockets, which acknowledge as before; they keep 32
  ranges too, 448 bytes more for each flow. The vendored smoltcp gains
  `Socket::set_quick_ack` for this and becomes `xray-smoltcp` 0.14.2.
- An XHTTP packet-up flow over HTTP/2 or HTTP/3 no longer allocates
  `scMaxEachPostBytes` (1,000,000 bytes by default) when it opens, and a POST
  no longer keeps its body until its response has been read. Every such flow
  held a zero-filled buffer of the POST ceiling for as long as it lived, used
  or not, and each uploaded POST held its body until the server answered: up
  to `scMaxBufferedPosts` (30) of them per flow when the server answers slower
  than the client uploads. Packet-up is the mode `auto` selects without
  REALITY. A flow now takes a body buffer when uplink bytes arrive: it starts
  at 8 KiB and doubles only while more are waiting, and it moves into the
  request instead of being copied twice. In a release build a client holding
  32 idle flows measures 5.9 MiB of physical footprint instead of 36.9 MiB
  over HTTP/2, and 8.3 MiB instead of 39.6 MiB over HTTP/3. In the heap an
  idle flow measures 25 KiB on HTTP/2 and 33 KiB on HTTP/3 instead of about
  1,000 KiB, and an uploaded 1,000,000-byte POST awaiting its response 5 KiB
  and 17 KiB instead of about 990 KiB, the test server's share included. The
  size of the POSTs, their number and the interval between them are
  unchanged, and so is HTTP/1.1, whose buffer has grown with the data since
  0.4.0 (#398).
- XHTTP packet-up over HTTP/2 works with `uplinkDataPlacement` `header` or
  `cookie`. The payload then travels in the request head and the POST has no
  body. Since 0.5.0 the client sent such a request's HEADERS frame and then
  `RST_STREAM(CANCEL)`, so the flow failed on its first uplink POST. The
  request now ends on its HEADERS frame, with `END_STREAM` and no DATA frame,
  as Xray-core's does (#398).
- `xray-core-rs` compiles for Linux musl targets such as
  `aarch64-unknown-linux-musl`. musl declares the control-message lengths that
  the TPROXY UDP path reads from `recvmsg` (`msg_controllen` and `cmsg_len`)
  as `socklen_t` where glibc has `size_t`, and the build failed on the
  mismatch. glibc builds are unchanged (#399).
- Update async-compression to 0.4.54, sha2 to 0.11.3, blake3 to 1.8.8 and zstd
  to 0.14.5, together with their resolved transitive dependencies. zstd now
  builds the zstd 1.6.0 C library (1.5.7 before), which fixes memory-safety
  bugs, CVE-2026-124851 among them; the core uses it to decompress a server's
  zstd-compressed certificate chain in uTLS-shaped TLS handshakes.

## 0.11.0 - 2026-11-29

Published on 2026-12-01 with exact-candidate release evidence and the
owner-accepted limitations in the
[0.11.0 release](https://github.com/aimalygin/xray-rust/releases/tag/v0.11.0).

- A Hysteria2 outbound no longer refuses a new UDP flow once its UDP sessions
  are all taken. UDP has no close, so a flow whose app is done keeps its
  session until the runtime's 60-second idle timeout, and more than 32 new UDP
  flows a minute through one outbound, such as QUIC to many hosts or a burst
  of short exchanges, failed until those timed out: in the 0.11.0 candidate's
  Android resource run, 32 parallel workers got 62 to 64 of 480 UDP exchanges
  through. A new session past the cap now closes the least recently active
  one, whose flow ends as at its idle timeout, and the default cap is 128
  sessions instead of 32, so that flows still waiting on a reply are not the
  ones closed. Xray-core's client keeps no cap. A TCP stream past its cap
  still fails. `xray_core_set_hysteria_stream_limits` and the Swift and Kotlin
  `XrayHysteriaStreamLimits` keep the range 1 to 128 and default to 128.
- A TUN TCP flow gives back its 32 KiB send buffer once its remote has had
  nothing for it for about five seconds and the app has acknowledged every
  byte, and takes a new one with the remote's next bytes. A quiet flow, such as
  a push channel or a keep-alive connection, held it until it closed: an idle
  flow measures 47 KiB of heap instead of 80 KiB in a release build. The
  receive buffer stays, since the window it advertised cannot be taken back.
  The vendored smoltcp gains `Socket::shrink_send_buffer` for this and becomes
  `xray-smoltcp` 0.14.1.
- `XrayPacketTunnelProvider` has a public `activeCore` property: the core of
  the running data path, or `nil` while no start has finished. A subclass
  could reach the core only inside `handleCustomAppMessage(_:core:)`, that is
  only when its app sent a message, so work the tunnel does on its own, such
  as sampling the connection or accounting snapshot on a timer while the app
  is closed, needed a fork of the provider.
- A WireGuard outbound's device is closed once it has had no flow for five
  minutes, and the next flow starts a new one with a fresh handshake. A
  started device runs WireGuard's timers every 250 ms for as long as it
  lives, so a profile that had used a WireGuard outbound once woke an idle
  phone four times a second until the core stopped. A device whose peers set
  `keepAlive` is kept, since that asks for the path to stay open while idle.
- The Android and Apple VPN integrations start profiles whose `dns.servers`
  list Xray-core's `localhost` or `fakedns`, as a string or an object's
  `address`: neither is resolved during DNS bootstrap, where the object form
  failed preparation and the string form was looked up as a host name. A
  `fakedns` entry counts as fake-IP, not as an upstream, in the fake-IP
  routing preflight, and Android accepts up to 32 `dns.servers` entries, as
  the core does, where it stopped at eight. `localhost` is no upstream there
  either: inside a VPN it answers from `dns.hosts` alone, since the platform
  resolver would ask the tunnel itself, so a profile whose only servers are
  `localhost` is refused instead of starting a tunnel in which no name
  resolves.
- `dns.servers` takes up to 32 entries, where more than eight failed to
  parse. Xray-core sets no limit, and full subscriptions list more than
  eight. Destination lookups use every server; the TUN DNS proxy at
  `198.18.0.1` still forwards to the first eight distinct ones, which share
  its five-second budget. With `enableParallelQuery` a lookup asks at most
  eight servers at a time, the next starting as one settles, so one lookup
  over 32 servers stays within the managed resolver's exchange limit. The
  SRV or TXT `addressPortStrategy` lookup of a phone, which asks servers in
  turn before every dial, asks the first eight it can ask.
- RAW's `http` header obfuscation works (`tcpSettings`/`rawSettings`
  `header.type: "http"`), where it was refused: every connection sends a
  request head built as Xray-core builds it (method, a drawn path, headers
  sorted by name with drawn values, or Xray-core's Chrome headers by default)
  before its first bytes, above TLS or REALITY when set, and drops the
  server's response head, at most 8192 bytes, before its first read. Vision
  is refused on it, as in Xray-core. Request text with a carriage return or
  line feed fails, and so does the header on a freedom or DNS outbound,
  which would dial without it.
- Xray-core's FakeDNS works: a `fakedns` entry in `dns.servers`, refused
  until now, turns on `dns.fakeIp` with the first IPv4 pool of root
  `fakeDns` (an object or an array, also spelled `fakedns`) and its
  `poolSize`, or Xray-core's automatic `198.18.0.0/15` without one.
  Destination lookups never ask the entry. IPv6 pools are ignored with a
  warning, as fake addresses are IPv4 only. Every name gets a fake address,
  so the entry is accepted only where Xray-core sends it every name: first,
  without `domains`, while no other server has `domains` or is `localhost`.
  Elsewhere it still fails, since Xray-core would fake only some names. An
  explicit `dns.fakeIp` wins.
- `sockopt.domainStrategy` works on VLESS, VMess, Trojan, Shadowsocks, SOCKS,
  HTTP and Hysteria outbounds and on an XHTTP download leg, where any value
  but `AsIs` was refused. A domain server resolves to the families the
  strategy asks for before it is dialed, as Xray-core's `DialSystem` resolves
  it: `UseIPv4` dials only IPv4 addresses and falls back to all of them when
  there is none, `ForceIPv4` fails instead, and the `v4v6`/`v6v4` forms try
  one family, then the other. The bootstrap resolver answers, as without a
  strategy. A strategy beside `dialerProxy` or `proxySettings` on such an
  outbound is refused, since the chain would carry the server's name.
- `localhost` works as a DNS server, as Xray-core's system-resolver client,
  where it was refused. It asks the resolver the core bootstraps with
  (`dns.hosts`, then the platform resolver) instead of the wire, bypassing
  routing, and its `domains` gain Xray-core's local rules, so dotless names
  and `.local`, `.lan`, `.home.arpa` and the reserved suffixes go to it
  first. Answers carry the platform's TTL or Xray-core's 300 seconds and are
  cached like other servers'. Under the `StaticOnly` bootstrap mode it answers
  only from `dns.hosts`, and the next server takes the other names. The TUN
  DNS proxy asks it locally over UDP and TCP, for A and AAAA questions; any
  other question goes on to the next upstream.
- Full Xray JSON subscriptions with fields Xray-core accepts and that change
  nothing here now start, with a warning for each, where they failed to
  parse: root `stats`, `api`, `metrics`, `version` and `geodata` objects,
  `routing.domainMatcher`, `sockopt.tcpNoDelay`, mKCP `congestion`,
  `readBufferSize` and `writeBufferSize`, and TLS `minVersion`, `maxVersion`,
  `cipherSuites`, `curvePreferences`, `useSystemCA` and `show`. A uTLS
  fingerprint decides the TLS four, as in Xray-core; with `fingerprint:
  "unsafe"`, where Xray-core applies them and the rustls handshake here would
  not, they still fail. A nonempty
  `echConfigList` still fails: ECH is not implemented, and connecting without
  it would send the server name in the clear, where Xray-core fails the
  connection. `disableSystemRoot: true` is accepted only beside
  `pinnedPeerCertSha256` and still fails without one, since ignoring it would
  trust roots the config turned off. Values Go's decoding refuses, and
  unknown keys, still fail.
- A selected geosite entry may hold 250,000 domains, where the limit was
  200,000, and a configuration 500,000 domain matchers, where it was 250,000.
  Loyalsoldier's `category-ads-all`, a common ad-blocking rule, passed 200,000
  (reported at 203,233), so a configuration that named it failed to load, and
  beside `geosite:cn` (110,258) it would not have fitted the 250,000 either.
  A compiled domain takes about 26 bytes and about 70 while its entry is
  compiled, so a configuration at the new budget keeps some 13 MB of domain
  rules, where the old one kept 6.5 MB, and loading its largest entry peaks
  some 17 MB above that; the entry limit stays below the budget to bound that
  peak. The total of 1,000,000 domain and IP matchers is unchanged. An error
  about an entry over a limit now names the entry, as ``entry `CODE`: …``,
  since the file itself is sound.
- Android, iOS and tvOS: an SRV or TXT `addressPortStrategy` works. With no
  `/etc/resolv.conf` on the device, the lookup now asks the servers in
  `dns.servers` directly over protected sockets, never through routing,
  which could send it into the outbound being opened. Each
  dial used to ask loopback nameservers, as Go does, that no phone runs, and
  dial the configured server once they failed. Without a server to ask, the
  configured server is dialled at once and the log says so once. See
  [Socket options](docs/xray-core-differences.md#socket-options).
- A base64 JSON `vmess://` link without TLS (`tls` absent, empty or `none`)
  imports when it carries `sni`, `alpn` or `fp`; those fields are ignored, as
  v2rayN ignores them. Panels such as V2Board write `fp` on every link, so
  such a plain WebSocket link failed with "profile contains an unsupported
  setting". A link with TLS still maps them into `tlsSettings`.
- `XrayPacketTunnelProvider` has an open `handleCustomAppMessage(_:core:)`
  hook. A subclass receives each app message the provider does not handle
  itself, together with the active core, and can answer it, for example with
  the connection, accounting, selection or health snapshot, or apply an
  outbound selector override or a routing policy. The provider kept its
  runtime private, so a host could not reach these core APIs from its app
  without forking the provider. The default returns `nil`, so the built-in
  close-connections and stats requests behave as before.
- The DNS resolver and the system SRV/TXT lookups refuse a name longer than
  255 octets, the limit Xray-core's DNS client applies through Go's
  `dnsmessage`. A name was read for up to 32 labels and pointers, about 2 KB,
  so a forged 64 KB answer over TCP, DoH or DoQ whose 4,000 records all
  pointed at one such name held some 8 MB while it was parsed, a sizeable
  share of an iOS tunnel extension's memory limit. The outcome differs from
  Xray-core's: its client logs the bad record and keeps the answers it read
  before it, while here, as for any other malformed answer, the whole
  response is dropped and the next server is asked. A name now follows at
  most 10 compression pointers, as in `dnsmessage`, and its labels count only
  toward the 255 octets, so a valid name of 32 labels or more is no longer
  refused as a pointer loop.
- The release fuzz campaign also covers the parsers an on-path censor or a
  hostile server can feed and that had no target: DNS responses (A/AAAA and
  SRV/TXT), the HTTP, TLS ClientHello, BitTorrent and uTP sniffers, mKCP
  segments under every mask stack, MASQUE capsules, and the finalmask
  decoders (Salamander with Gecko reassembly, `header-custom` over UDP and
  TCP, sudoku datagrams and streams, xdns, xicmp, realm and xmc). Six targets
  join the campaign and the seed-corpus replay.
- A `Core` started with fake IP adopts the mappings the `Core` stopped last
  left, so an address an app still holds keeps naming its domain across a
  restart. Apps keep fake IPs in caches and connection pools past the DNS TTL,
  and a host that restarts the core to switch servers found those addresses
  unmapped in the new core, so a flow whose name sniffing could not recover
  failed until the apps were restarted. A stopping `Core` leaves at most
  `poolSize` mappings in a `FakeIpStore`, a new public type: the process-wide
  one unless `Core::with_fake_ip_store` gives the core another. The next
  `Core` started with that store adopts them when its `ipv4Pool` and `poolSize` are the same, extending
  running leases to a full `ttl`, and drops them otherwise or without fake IP.
  Allocation of new domains is unchanged. Nothing is written to disk; no FFI
  or ABI change.
- The TUN stack no longer verifies the checksums of the IPv4 headers and TCP
  segments the host writes into it a second time: the host's network stack
  computed them and hands the packets over in memory, and each IPv4 header
  checksum is still checked once before a packet reaches smoltcp. This saves
  a pass over every uploaded byte; a TCP segment with a wrong checksum is now
  taken as it is, as Xray-core's TUN inbound takes it. A host that writes
  packets other devices sent it relies on their links to have checked them
  (see Packet APIs in `docs/ffi.md`). Packets the stack sends keep their
  computed checksums, and UDP checksums are still checked.
- An idle TUN TCP flow holds about 80 KiB of heap instead of 146 KiB, and
  one that has carried nothing about 24 KiB. Its bridge kept a 64 KiB read
  buffer for the flow's whole life; it now reads into a buffer on the stack
  of the poll that reads and hands on a copy at the read's size, as before.
  The smoltcp socket no longer takes its two 32 KiB buffers at the SYN: it
  starts with an 8 KiB receive buffer (two segments at least) and no send
  buffer, and grows them with the client's first data and with the remote's
  first bytes, so SYNs that are never completed, flows whose outbound is
  still connecting and flows that carry nothing cost a few KiB each. A grown
  receive window is announced at once. The vendored smoltcp gains
  `Socket::grow_recv_buffer` and `Socket::grow_send_buffer` for this. The
  upload side gives back its coalescing buffer after a second without a
  chunk, and a freedom UDP flow no longer keeps a 16 KiB receive buffer.
- A TUN UDP flow's queue to its outbound is bounded in bytes as well as in
  datagrams: 384 KiB per flow, the 256 datagrams of a 1500-byte MTU, and
  2 MiB across flows on the `LowMemory` TUN profile, 4 MiB on `Mobile` and
  8 MiB on `MobilePlus`; 512 KiB and 64 MiB on `Desktop`, 1 MiB and 128 MiB
  on `Throughput`. A flow could queue 256 datagrams, and every queued
  datagram was a slice of the 64 KiB buffer the TUN descriptor had been read
  into, so it kept that whole buffer alive: a slow outbound let one flow hold
  up to 16 MiB, and a burst over many flows enough to pass the 50 MB an iOS
  Network Extension may use. Every flow may queue 8 KiB, and an empty queue
  one datagram, beyond the limit across flows, so a few flows that fill it
  do not starve the rest. A datagram over a limit is dropped, as one that
  finds its queue full, and counted in `udp_channel_dropped_packets`; the
  flow stays up. Queued datagrams now have allocations of their own, and so
  do the first packet a UDP flow kept for an ICMP reply for as long as the
  flow lasted (it is now released once the flow is routed), a DNS query the
  TUN answers itself, and a datagram held while a TUN admission callback
  decides.
- A geosite or geoip category is compiled once per process and reused by
  every configuration that names it, so a host that restarts the core with a
  new handle on each server switch no longer decodes and rebuilds the same
  categories each time. The cache key is the file's identity (path, device
  and inode, size, modification and status-change times), the code, the
  attribute filter and, when a name ends with a dot, the name mode: a geodata
  file the host rewrites or replaces is compiled again. A file whose
  timestamps are within two seconds of when it is opened is not cached, as a
  same-size rewrite within one timestamp tick would keep its identity.
  Categories no configuration references are kept up to 4 MiB for the next
  core; loading a configuration, replacing a routing policy and freeing a
  handle release those beyond that. `xray_config` adds `geodata_cache_stats`
  and `trim_geodata_cache`. A geosite category is shared by reference with
  every rule that names it; a GeoIP category only with a rule in which it is
  the only entry of its group, and a rule that merges it with other entries,
  as `"ip": ["geoip:private", "geoip:ru"]` does, holds a copy as before.
  Domain matchers also take less memory: the `full:` and `domain:` names of a
  set are packed into one buffer grouped by a keyed hash
  (`xray_routing::DomainPatternSet`) instead of one heap allocation and
  hash-set slot each, and geodata entries are read in place instead of being
  decoded into a `String` per domain and a `Vec` per CIDR; a body that is not
  plain protobuf is still decoded by prost. Matching is unchanged. On macOS
  with a 73,515-domain `geosite:ru-blocked` and an 88,587-CIDR
  `geoip:ru-blocked`, the first core start went from +23.0 MiB footprint and
  44 ms to +3.7 MiB and 26 ms, a restart from +2.9-4.1 MiB and 42 ms to under
  0.1 MiB and 0.2 ms, and six restarts from +41.9 MiB to +4.1 MiB
  ([benchmarks](docs/benchmarks.md#geodata-restart-memory)).
  `DomainMatcherSet` equality now compares normalized patterns, however they
  are stored, and `DomainMatcherSetError` has a `TooLarge` variant for a
  table beyond 4 GiB.
- A WireGuard device or MASQUE tunnel takes more TCP flows at once, by TUN
  runtime profile, each flow's buffers sized with it: 32 flows of 256 KiB
  each way on `LowMemory` (16 MiB), 64 of 256 KiB on `Mobile` and
  `MobilePlus` (32 MiB, what 16 flows of 1 MiB took), 128 of 1 MiB on
  `Desktop` and `Throughput`; `Default` follows the target. Each tunnel took
  16 TCP flows, idle ones included, and refused the seventeenth, so a phone
  browser, which opens more for one page and keeps them open, broke pages
  over WARP and WireGuard. On the phone profiles one flow's receive window is
  now at most 256 KiB, which bounds a single download to 256 KiB a round
  trip: about 21 Mbit/s at 100 ms, where 1 MiB allowed about 84.
- A TCP flow past that limit no longer fails at once: it waits for an
  earlier flow to close, in arrival order, for up to three seconds, and only
  then tries its addresses, so the wait does not spend an address's attempt.
  This helps a burst of short flows. Nothing closes an idle flow to make
  room, so once idle connections hold every place, a new flow waits its three
  seconds and is then refused as an exhausted flow budget. A waiting TUN flow
  holds one of the TUN's pending-open permits, so a tunnel lets at most half
  of them wait (16 `LowMemory`, 32 `Mobile`, 48 `MobilePlus`, 256 `Desktop`,
  512 `Throughput`) and refuses the next at once. A waiting flow that is
  cancelled leaves the queue at once. `xray-wireguard` adds `FlowLimits`,
  `Client::start_with_limits`, `Netstack::start_with_limits`, `tcp_slot`,
  `connect_with_slot` and `waiting_tcp_flows`; the existing constructors take
  the target's limits.
- DNS over HTTPS and DNS over QUIC keep their connection to the server
  between queries. Every query used to open its own: a TCP, TLS and HTTP/2
  handshake, or a QUIC one, for each name, which cost a round trip or two
  of latency, radio time on a phone, and a recognisable burst of short
  connections. Now a DoH server has one HTTP/2 connection per route that
  carries queries as parallel streams, and a DoQ server has one QUIC
  connection with a stream per query. A connection is dropped when a query
  fails on it, when the server closes it, after Xray-core's idle times (300
  seconds for DoH, 30 for DoQ) and when the host reports a network change
  with `rebind_quic`; a query that a kept connection drops unanswered goes
  once more on a fresh one. A query that a kept connection leaves unanswered
  for 2 seconds goes on a fresh one as well, and the first answer is taken:
  a connection that died without a word, as while a phone slept, costs one
  lookup those 2 seconds instead of failing it at its deadline. A Core keeps
  at most 8 connections of each kind.
  `exchange_dns_quic_candidates` in `xray-transport` takes the
  `DnsConnectionPools` that keep them.
- The rustls fork is now shaped-rustls 0.23.4600, the fork's revision
  `474a31b7`: rustls 0.23.46 with the ClientHello shaping API, where it was a
  vendored rustls 0.23.40 with four security fixes carried by hand. Those
  fixes (RUSTSEC-2026-0285, -0346, -0348 and -0349) are upstream's own commits
  now, and RUSTSEC-2026-0347 never applied to 0.23.40 and is fixed in 0.23.46.
  No ClientHello byte changes.
- TLS and REALITY client sessions are driven by an adapter in `xray-transport`
  over `rustls::ClientConnection` instead of by `tokio-rustls`, which leaves
  the normal dependencies of `xray-transport` and everything built on it; it
  stays a dev-dependency for the server side of tests, and a dependency of
  `xray-bench` for its fixtures. Vision's direct mode needs the session to
  stop reading at the record that produced plaintext, because what follows
  the peer's last record is cleartext for the connection beneath.
  `tokio-rustls` 0.26.5 and later keep reading while the caller's buffer has
  room, which is why the workspace stayed on 0.26.4; the read loop is now this
  crate's own, and the record-boundary reads and REALITY's server read log
  live in it. No ClientHello byte, public API or configuration changes, and
  TLS early data was never enabled. A direct read that would start inside a
  TLS record now fails the flow instead of returning it with bytes missing.
- The workspace takes the rustls fork from crates.io under its own package
  name, `shaped-rustls`, instead of putting a vendored copy in place of
  `rustls` with `[patch.crates-io]`; code still writes `rustls::`, because
  the fork's library keeps that name. An embedder that took these crates by
  git had to copy that patch entry, which replaced rustls for its whole
  build; it has nothing to copy for rustls now, while the entries for the
  other vendored crates remain. `vendor/shaped-rustls` is gone, and
  `Cargo.lock` pins the release by checksum. The vendored quinn and
  quinn-proto name the fork the same way, and the TLS servers of tests and
  benches use a vendored tokio-rustls 0.26.4 built on it, so the build still
  holds one TLS library and the upstream `rustls` package is no longer in
  `Cargo.lock`. Same sources as before: no ClientHello byte, public API or
  behaviour changes. `scripts/check-vendored-advisories.sh` audits the fork
  as the rustls release its version carries (`docs/shaped-rustls.md`).
- BLAKE3 is the unmodified `blake3` crate from crates.io; `vendor/blake3`
  and its `[patch.crates-io]` entry are gone, so an embedder that took these
  crates by git has one entry fewer to copy. The vendored copy added one
  method, key derivation with a byte context: VLESS encryption needs it
  because Xray's Go client passes binary values as the context, which the
  crate's `&str` API cannot take. `xray-vless-encryption` now hashes such a
  context into BLAKE3's context key itself and hands the key to the crate's
  `hazmat` API, which hashes the key material as before. The derived keys
  are the same: the new code equals the crate for text contexts at every
  length through four chunks, equals the pinned Go vectors for binary ones,
  and agreed with the removed copy on 5,012 binary contexts.
- The copies in `vendor/` the workspace builds on are packages of their own:
  `xray-h2` 0.4.2000, `xray-h3` 0.0.800, `xray-h3-quinn` 0.0.1000,
  `xray-quinn-proto` 0.11.1900, `xray-quinn` 0.11.1200, `xray-smoltcp` 0.14.0
  and `xray-gotatun` 0.9.100. The workspace names them by path and version,
  and the root manifest has no `[patch.crates-io]` section left. An embedder
  that took these crates by git and copied that section has to delete it:
  the repository no longer holds packages of those names, and cargo refuses
  a patch that finds none. Each library keeps upstream's name, and
  the workspace's code does not change. The patch number of a version is
  upstream's patch release times 100 plus the fork's release, as for
  `shaped-rustls` (`docs/vendored-forks.md`). All seven are on crates.io,
  uploaded on 2026-11-23 from commit `06ad5e23`.
  - Two upstream features that cannot be built on the forks' dependencies
    are removed with their code: `platform-verifier` from the quinn and
    quinn-proto forks (rustls-platform-verifier is made for upstream's
    rustls, not for `shaped-rustls`) and `datagram` from the h3-quinn fork
    (h3-datagram is built on upstream's h3). The workspace enabled neither.
    Nothing else changes in the copies' sources.
  - `scripts/check-vendored-packages.sh`, new in the supply-chain CI job,
    packages the seven as `cargo publish` would, in dependency order, and
    builds each from its archive. `scripts/check-vendored-advisories.sh`
    audits each as the upstream release its version carries, and
    `scripts/check-vendored-sources.sh` holds that version to the archive it
    verifies.
  - `scripts/check-vendored-published.sh`, also new in that job, holds each
    copy to the crates.io package of its name. The version in the copy's
    manifest must not be yanked, and its archive, checked against the SHA-256
    recorded in the script, has to equal the copy file for file, apart from
    the files cargo writes into a package: the workspace builds the copies by
    path and a crate published from it will take the registry packages, so a
    copy changed without a new fork release fails there. The script's table
    is the list of the fork releases made from this repository, and the
    crates.io index has to list exactly those, so an upload nobody recorded
    fails too. A fork release that waits for its upload is reported, with a
    warning on the CI run, and does not fail.
- Flows that fail to open through an outbound the observatory watches now
  have it probed again within seconds instead of at the next `probeInterval`.
  An open that timed out, or a refused, reset or timed-out connection or a
  failed TLS or REALITY handshake, on a TCP flow from SOCKS, HTTP or TUN or a
  UDP flow from TUN, wakes the observer, which probes that outbound again 10
  seconds after its last probe finished at the earliest. One failed re-probe
  is not recorded, since a local network that is away for a moment fails it
  too: a second one 10 seconds later decides. An outbound re-probes marked
  unhealthy is probed again after 10 seconds, then at doubling intervals up
  to the probe interval. When no observed member of a balancer is healthy, a
  failure through a member or the balancer's fallback has all of them probed
  again, 15 seconds at the earliest after the last such pass finished,
  doubling after each pass in which every probe failed. Freedom outbounds,
  local network errors, target refusals and the message-only errors of XHTTP,
  gRPC and other stream transports are not reported. A dead server behind a
  `leastPing` balancer with `probeInterval: "10m"` was kept for up to ten
  minutes; it is now left after one failed open and two failed probes.
  Re-probes move the health state but add no sample to the window `leastLoad`
  reads, which keeps holding the last 16 scheduled probes. Without failures
  the observatory probes as before.
- `burstObservatory` is read and run as in Xray-core v26.11.9; it used to be
  refused as an unknown root field. `pingConfig` takes `destination`,
  `connectivity`, `interval`, `sampling`, `timeout` and `httpMethod` with
  Xray-core's defaults and lower bounds. Every subject is pinged once at
  start and then `sampling` times at random points of each
  `interval * sampling`. `leastLoad`, `leastPing`, `random` and `roundRobin`
  read Xray's burst statistics: the latest `sampling` pings no older than two
  periods, alive while one of them succeeded, the average as the delay. A
  failed ping is not counted while the `connectivity` URL fails too. With
  `observatory` also present that one drives selection, as in Xray-core, and
  `burstObservatory` is not run. The re-probes that failures of real traffic
  bring belong to `observatory`: beside `burstObservatory` alone nothing
  follows them, and its window stays the scheduled pings. Deliberately
  different, for phones:
  `interval`, `sampling` and `timeout` are capped at 24h, 100 and 60s with a
  warning; at most four pings run at once; while the connectivity check fails
  one ping leaves per backoff of 5s up to `interval` instead of every
  scheduled one; and after a network change reported through `rebind_quic`
  every subject is pinged again within 3 seconds and its first new sample
  replaces the old network's. `CoreConfig` gains `burst_observatory` and
  `NetworkChanges` gains `observe`.
- Update aws-lc-rs to 1.19.0, which builds AWS-LC 5.12 (5.7 before), zstd to
  0.14.4, bytes to 1.12.2 and uuid to 1.29.3, together with their resolved
  transitive dependencies. AWS-LC's portable Ed25519 code now rejects
  non-canonical public keys, as its assembly implementations already did.
- Build the Android adapter with AGP 9.5.3 and Gradle 9.9.2 (9.4.1 and 9.8.1
  before). The dependency verification metadata gains the new plugin's
  artifacts, each checked against its repository's published checksum; the
  minimum API, compile SDK and Kotlin are unchanged.
- Update aes to 0.9.4, rand to 0.8.8 and webpki-roots to 1.0.12, and rcgen,
  which only the benchmark fixtures use, to 0.14.10. The built-in root store
  follows Mozilla in dropping Buypass Class 2 and Class 3, Certigna, DigiCert
  Trusted Root G4 and QuoVadis Root CA 1 G3 and 3 G3, so a server whose chain
  ends at one of them no longer verifies unless `pinnedPeerCertSha256` pins its
  certificate or `allowInsecure` is set.
- Update tokio to 1.54.1, blake3 to 1.8.7, zeroize to 1.9.2 and crc32fast to
  1.5.6, and loom, which only the concurrency tests use, to 0.7.3. blake3 no
  longer depends on arrayref, whose crates.io account was taken over to
  publish a malicious 0.3.10 (RUSTSEC-2026-0260); the 0.3.9 this build used is
  not affected.
- Update ml-dsa to 0.1.2, which verifies REALITY's ML-DSA-65 signatures,
  with module-lattice 0.2.4 and ctutils 0.4.8 under it, and regex to 1.13.2,
  num-bigint to 0.4.8, prost to 0.14.6 and serde_json to 1.0.154. regex
  1.13.2 fixes panics in two of its matching engines, and wrong match
  offsets for alternations whose branches start with the same repetition.
  Neither routing rules, which only test for a match, nor the REALITY
  spider's link pattern had such an alternation.
- The TUN loop no longer wakes every second. It slept at most a second for
  its statistics, so an idle VPN, with no flows or only idle ones, woke the
  process 45 to 50 times a minute where the same core without TUN woke none
  (measured on macOS). It now sleeps until a packet, a flow event, smoltcp's
  next timer or a housekeeping deadline: the close-wait sweep, the expiry of
  a pooled DNS-over-TCP connection, the TCP buffer statistics, recorded a
  second after activity and every second while upload bytes wait for their
  outbound, and the return of a quiet flow's send buffer four to five seconds
  after its last bytes. Retransmissions, delayed ACKs, the 30-second linger,
  the four-minute give-up and UDP idle eviction keep their timing, and the
  statistics are still at most a second behind the last activity.
- ABI 1.18 adds `xray_core_set_runtime_worker_threads`
  (`RUNTIME_WORKER_THREADS`, bit 31, the first capability defined as a 64-bit
  macro since a C enum constant cannot hold it) to set the FFI handle's Tokio
  runtime to 1..=64 worker threads, or 0 for the default, before config load;
  a count that differs replaces the handle's still idle runtime. Swift
  `XrayCore` initializers and Kotlin `XrayCore.create` take an optional
  `runtimeWorkerThreads`. The default stays the available parallelism within
  2..=6 on every TUN runtime profile.
- `XrayPacketTunnelProvider` and `XrayVpnService` take ABI 1.18's runtime
  worker count from an override, `runtimeWorkerThreads()`, as they take
  their other host options. Each start reads it once and gives it to every
  core it creates: on Apple the checks before network settings, the
  startup-probe preflight and the data path; on Android the preflight and
  the data path. A count outside 1 to 64 fails the start before network
  settings are applied or the VPN interface is established; returning nil
  or null keeps the library's default. A host on either integration could
  not set the count before, since only a host that creates `XrayCore`
  itself reaches the initializer's parameter.
- TUN sniffs a TCP flow to an IP address for `destOverride`'s `http` and
  `tls`, as Xray-core's dispatcher sniffs every flow, so an app that connects
  to an address from its own DoH lookup or a cache is routed by the name it
  sends. TUN sniffed TCP only to a fake IP the fake DNS did not know, while
  UDP and the SOCKS and HTTP inbounds already sniffed every flow. `routeOnly`,
  `domainsExcluded`, `ipsExcluded` and the wait for the first bytes apply as
  before, and a fake IP the fake DNS knows keeps its domain. A TCP flow to a
  real address whose server speaks first, such as SSH or SMTP, now waits out
  that wait, 200 ms, before it is dialed, as through the SOCKS and HTTP
  inbounds, with `routeOnly` too.
- The profiles `XrayVlessURLImporter` (Swift) and `XrayVlessUrlImporter`
  (Kotlin) build set `routeOnly` on the TUN inbound's sniffing. They enable
  sniffing so that a flow to a fake IP the fake DNS no longer knows recovers
  its domain, and such a flow dials its sniffed name with `routeOnly` too.
  Without it, now that TUN sniffs TCP flows to real addresses, an imported
  profile would have dialed every such flow by the name it sends: a flow to a
  device on the local network would have missed the profile's private-address
  rule and gone to the server, and an app that connects to an address under a
  name it sends only as a decoy would have been taken to that name. With
  `routeOnly` routing sees the name beside the address, and the flow is
  dialed by the address its app chose, as before this release. A QUIC flow to
  a real address, which these profiles dialed by its sniffed name, is dialed
  by its address as well.
- Profiles those importers saved before this release get `routeOnly` too, at
  every start: `XrayPacketTunnelProvider` adds it to the configuration it
  reads from the keychain, which includes one iOS starts on its own, and
  `XrayVpnService` to the one `startXrayTunnel` takes. Such a profile keeps
  0.10's behaviour. Only the importers' exact sniffing is recognized, on a
  `tun` inbound tagged `tun-in`: `enabled` true, `destOverride` `http`, `tls`
  and `quic`, `metadataOnly` false, and nothing else. A configuration that
  sets `routeOnly` itself is left as it is, so `"routeOnly": false` keeps
  dialing sniffed names. A host that creates its core itself, or keeps saved
  profiles of its own, can apply the same step with
  `XrayVlessURLImporter.configJSONAddingRouteOnlyToImportedSniffing(_:)` or
  `XrayClientProfile.addingRouteOnlyToImportedSniffingIfNeeded()` (Swift) and
  `XrayVlessUrlImporter.configJsonAddingRouteOnlyToImportedSniffing` (Kotlin).
  The reference client rewrites its saved profile when it loads it.
- The SOCKS, HTTP and TUN inbounds wait at most 200 ms for a TCP flow's
  first bytes when they sniff it, where they waited 250 ms. That is the whole
  budget Xray-core gives its sniffer, and UDP already waited that long. A
  flow whose server speaks first, such as SSH or SMTP, is dialed 50 ms
  sooner.

## 0.10.1 - 2026-11-16

Published on 2026-11-18 with exact-candidate release evidence and the
owner-accepted limitations in the
[0.10.1 release](https://github.com/aimalygin/xray-rust/releases/tag/v0.10.1).

- Security: the vendored quinn-proto moves from 0.11.16 to 0.11.19 and quinn
  from 0.11.9 to 0.11.12, keeping the local patches. 0.11.16 let a peer grow
  queues without bound with empty DATAGRAM frames (RUSTSEC-2026-0342) or
  already-retired connection IDs (0339), bypass the stream reassembly cap
  (0341), open 2^40 streams with one MAX_STREAM_DATA frame (0523) and panic
  the connection with empty STREAM frames read unordered (0338); a forged
  Retry with a long token, which anyone who sees the client's first Initial
  can send, made a Hysteria, MASQUE or XHTTP H3 client try to allocate over
  10 GiB and abort (0524). Initial datagrams are now padded to `min_mtu`,
  which XHTTP H3 sets from `initialPacketSize`, rather than 1,200 bytes;
  ChromeParrot handshakes are unchanged.
- Security: rustls is now the vendored shaped-rustls fork at the same commit
  with upstream rustls 0.23.45/0.23.46 fixes. A server, or anyone answering
  in its place, could make a client whose hello offers brotli certificate
  compression (Chrome-shaped ones do) allocate 1 GiB with a five-byte
  header (RUSTSEC-2026-0348); the decompressor now refuses brotli's
  large-window extension. The server's key exchange group is remembered for
  later hellos only after the server is authenticated (0349), handshake
  messages that span a key change are refused (0285), and `Debug` of
  session values no longer prints secrets (0346). No ClientHello byte
  changes.
- `scripts/check-vendored-advisories.sh`, run in the supply-chain CI job,
  audits the upstream release under each vendored crate and every git
  dependency against RustSec, which `cargo audit` does not see.
- A Hysteria connect attempt to the last of the server's addresses, the only
  one for a server with one address, gets what is left of the dial's ten
  seconds, at most eight, where every attempt had three. Quinn's first probe
  timeout is a second against quic-go's 300 ms, so three seconds carried two
  Initials where Xray-core's client sends four or five, and a slow or lossy
  mobile path failed to connect where Xray-core connected. Attempts with
  further addresses waiting keep three seconds each.
- A system DNS lookup no longer holds `xray_core_free`. The lookup ran
  `getaddrinfo`, which cannot be cancelled, on the runtime's blocking pool,
  and freeing a handle waits for the handle's runtime, so a host stopping or
  restarting its tunnel on a network that had gone away could hang until the
  lookup gave up. The lookup now runs on a thread of its own, at most 64 at
  once: one still in flight finishes by itself after the call returns and
  calls no host callback. `xray_core_free` goes on waiting for the runtime's
  threads without a limit, so none of them is inside the socket-protect
  callback once it returns. Only a core that asks the system resolver was
  affected, as under the default `XRAY_DNS_BOOTSTRAP_MODE_SYSTEM`.
- Every TLS and REALITY fingerprint now advertises its profile's whole uTLS
  cipher suite list, in uTLS's order with GREASE where uTLS puts it. The
  suites rustls does not implement, the CBC and RSA key exchange ones, were
  left off the wire, so `chrome` sent nine suites where Chrome sends fifteen
  (without `0xc013`, `0xc014`, `0x009c`, `0x009d`, `0x002f` and `0x0035`),
  `firefox` nine where Firefox sends seventeen (also without `0xc009` and
  `0xc00a`), and `safari` nine of twenty: a JA3/JA4 no browser produces,
  which a DPI can pick out. BoringSSL padding grew to make up the missing
  bytes, so padded hellos had the right length and the wrong layout. The
  suites go out through shaped-rustls' advertise-only cipher suites, so
  negotiation still takes only a suite rustls implements: a server that picks
  one of the others fails the handshake with `SelectedUnofferedCipherSuite`,
  where Xray-core would complete it on that suite; a server that prefers an
  AEAD suite is unaffected. Padding is now uTLS's to the byte, and the oracle
  tests compare against the unfiltered uTLS hellos instead of filtering the
  reference the same way.
- Update async-compression to 0.4.52, with compression-codecs 0.4.47 and
  compression-core 0.4.34, and regex to 1.13.0.

## 0.10.0 - 2026-11-15

Published on 2026-11-15 with exact-candidate release evidence and the
owner-accepted limitations in the
[0.10.0 release](https://github.com/aimalygin/xray-rust/releases/tag/v0.10.0).

- A QUIC connection that takes a fresh socket when the OS network changes
  goes on receiving on the socket it left, for three seconds after the first
  packet on the new one: MASQUE, Hysteria, and XHTTP and XDRIVE's storages
  over HTTP/3. The vendored Quinn closed the old socket on that packet, and
  until then could leave datagrams unread in it until something else woke the
  endpoint. Where the old network is still there and is the slower one, as
  cellular is under Wi-Fi, the server's packets already on their way reach
  the old socket after the first one on the new, and they were dropped. QUIC
  sends a DATAGRAM frame once, so a MASQUE tunnel or a Hysteria UDP flow lost
  the packets of that moment; streams were sent again and lost only time. On
  an iPhone returning to Wi-Fi a MASQUE tunnel lost the answer to a DNS query
  sent 60 to 90 ms before the change: the lookup failed after four seconds,
  and iOS kept the failure for the name for half a minute. Found by the v0.10
  device campaign.
- A DNS query the core's resolver sends through an outbound whose carrier can
  lose a datagram goes out again every second, until its answer comes or its
  server's four seconds are over: SOCKS's UDP relay, Shadowsocks UDP outside
  Mux, Hysteria, WireGuard and MASQUE. The resolver inside a WireGuard or
  MASQUE tunnel, which looks up the destinations of the tunnel's own flows,
  does the same. Lookups of one name share one query, so one lost datagram
  failed all of them after four seconds, and a TUN answers a failed lookup
  with SERVFAIL, which a system resolver keeps for the name. A stream carrier
  is sent the query once, as before. Xray-core sends one query everywhere.
- A lookup past the managed resolver's operation cap, 16 exchanges at a time
  on the mobile profile, waits for a place for as long as its own deadline
  lets it, in a queue of four waiters for every place. Past that queue it is
  refused, as it used to be at the cap itself. A phone asks for a dozen names
  at once when its tunnel starts or its network changes, the moments when the
  exchanges before them are slow, and a TUN answered the refused ones with
  SERVFAIL within milliseconds. The UDP-socket cap that managed Freedom UDP
  shares with the DNS outbound, and the DNS outbound's own operation cap,
  still fail closed without waiting.
- The `xicmp` mask works inside an Apple Network Extension. The client
  connected its ICMP sockets to the server, and XNU leaves a connected ICMP
  socket's local address empty, where connecting a UDP socket fills it in.
  Inside the extension such a flow matches the tunnel's policy, and NECP
  defuncts a connected socket with that result: on an iPhone each socket
  dialed while the tunnel came up, the first connection's among them, failed
  every send after its first echo request with `EPIPE` and read nothing, so
  mKCP over xicmp failed at its first exchange, while the macOS CLI and
  Android worked against the same server. On Apple systems the client's
  sockets are now bound to the wildcard and left unconnected, as Xray-core's
  are, and keep the replies from their server's address; where the bind is
  refused they are connected as before. Each also takes the interface the
  system scopes a UDP socket of the process to on its way to the same
  address, and asks again at most once a second while it sends, so it moves
  between Wi-Fi and cellular; Xray-core's server knows the client by its id
  and answers its latest address. Outside a Network Extension the system
  scopes no UDP socket and the socket stays unbound, and `sockopt.interface`
  still binds it. Android and Linux behave as before. Found on an iPhone by
  the v0.10 device fixtures.
- The Apple and Android adapters start a profile whose VLESS outbound is in
  the simplified form, its server in `settings.address` with no `vnext`, as
  the core and Xray-core read it. Before the tunnel's DNS takes over, both
  adapters collect the carrier addresses to exclude from the tunnel and the
  names to resolve; for VLESS they read only `vnext`, so such a profile failed
  to start (Apple: "A proxy or DNS bootstrap hostname could not be resolved",
  `XrayPacketTunnelProviderError.outboundServerResolutionFailed`; Android: a
  missing `vnext`). VMess already had the simplified form. Found on an iPhone
  by the v0.10 device fixtures, which write mKCP, the masks, XDRIVE and the
  reverse bridge in that form. A VMess outbound whose `address` is null now
  reads `vnext` on Android too, as the core does.
- `xray-rust run` stops gracefully on SIGTERM as well as SIGINT, as
  Xray-core does. SIGTERM, which `systemctl stop`, `docker stop` and launchd
  send, used to end the process at once, without the core's shutdown. Flows
  over TCP closed anyway, because the kernel closes their sockets, but a flow
  over a QUIC carrier such as MASQUE never told the server it had ended, so
  the server held it open until its own timeout. The `bound inbound` lines now
  come after the stop handlers are installed, so a signal sent after them
  always takes the graceful path; a signal during startup still ends the
  process at once, as in Xray-core. Non-unix targets still stop on Ctrl+C.
- VMess and Shadowsocks outbounds send their request header together with
  the first client payload, as Xray-core does and as VLESS and Trojan already
  did. The header used to go out on its own, so over TLS or REALITY the
  first record had a fixed, header-only size. With no payload the header goes
  alone after Xray-core's wait: 100 ms for VMess, on TCP, UDP and Mux/XUDP
  alike, and for the classic AEAD methods; none for Shadowsocks 2022, which
  takes only a payload that is already there. A VMess `chacha20-poly1305`
  flow over plain TCP still sends its header eagerly.
- Routing parity with Xray-core, three corrections:
  - With sniffing `routeOnly`, rules see the original destination IP as well
    as the sniffed domain, as Xray-core keeps `ob.Target` beside
    `ob.RouteTarget`. An `ip` or `geoip` rule, such as `geoip:private` to
    `direct`, used to miss such a flow because routing saw only the domain.
    Under `IPOnDemand`, a failed lookup falls back to that IP. A fake IP
    still routes and dials by its domain. This covers SOCKS, HTTP and
    reverse sessions and TUN UDP; TUN TCP still routes a real IP by the IP
    alone.
    A loopback outbound routes such a flow again by both the domain and the
    IP; it used to see only the IP.
  - A balancer whose strategy picks no member and that has no `fallbackTag`
    sends the connection to the default outbound, as Xray-core's dispatcher
    does, instead of failing it. A `fallbackTag` that names no outbound still
    fails. `random` and `roundRobin` skip unhealthy members only when the
    balancer has a `fallbackTag`, as in Xray-core; without one they keep
    picking among all members and no longer fail when every member is
    unhealthy.
  - In one `ip` list, negated CIDRs and negated GeoIP codes (including
    `geoip:private`) are two matchers ORed together, as in Xray-core's
    `buildOptimizedIPMatcher`. `["!10.0.0.0/8", "!geoip:cn"]` used to match
    only an address outside both.
- A Mux child keeps the data it received before the server's End. An End
  carrying the error flag, or arriving while the child still had uplink data
  to send, used to fail the child at once, dropping up to 64 KiB of the
  response already queued and ending the read with an error. As in
  Xray-core's client, which closes the session's output gracefully whatever
  the flag, a reader that keeps reading now gets every queued byte and then
  EOF: a response followed by the target's reset arrives whole. Writes after
  the End still fail at once, so a relay that is still uploading may end on
  that error before the whole response is handed over, as Xray-core's does.
- A Mux open that fits on an existing parent no longer waits for another
  open's cold connect to a new parent. A slow or unreachable server used to
  hold every new flow of the outbound behind that dial, each spending its own
  handshake timeout there. Xray-core dials a new Mux connection in the
  background.
- A new TUN UDP flow that takes the place of the oldest one at the flow
  limit now takes that flow's task permit over. The evicted bridge task
  released its permit only once the runtime had dropped it, so the datagram
  that caused the eviction found no permit and was dropped, and the app
  waited for its own retransmission. A flow now holds its permit for as long
  as it is in the flow table.
- TUN DNS query tasks and TUN UDP flows no longer take each other's task
  permits: the pool they share now holds a full flow table and every DNS
  query task at once. A full flow table used to leave no permit for a DNS
  query, which was answered with SERVFAIL, and a DNS query in flight took
  the permit of a flow the table still had room for, whose first datagram
  was dropped.
- A TUN UDP bridge that returns when the host closes its connection, or
  that panics, now ends its flow. The flow used to keep its place in the
  table until the next datagram to the same destination found its queue
  closed and was dropped.
- A TUN TCP connection whose remote side has closed is reset once the app
  has kept its own side open for 30 seconds after acknowledging the FIN, as
  Xray-core's `tcpLinger` does. Such a connection used to keep its socket
  buffers and its place under the TCP flow limit until the app closed it.
- A TUN TCP connection whose remote side has closed is reset once the app
  has taken nothing of what is left for it, data or the FIN, for four
  minutes, the time Xray-core gives an unacknowledged segment
  (`tcpGiveUpTicks`). An app that had stopped reading kept such a
  connection, and its place under the TCP flow limit, for as long as it
  stayed that way.
- An mKCP connection on its own UDP socket, plain or introduced by `realm`,
  is put to the test when the host reports that the OS network changed,
  through the same request (`xray_core_rebind_hysteria`, `Core::rebind_quic`)
  that moves the QUIC carriers. Xray-core's mKCP server tells sessions apart
  by the client's address, port and conversation, so the session cannot
  move: the connection fails with `NetworkDown` at once if its datagrams now
  leave from another address than at the dial, and otherwise unless its
  server is heard within three seconds when segments are unacknowledged,
  fourteen when it is idle. Its flows end and the next flow dials a new
  connection; until now it sat out the 30-second dead-link timeout first. A
  connection that keeps its address and whose server still answers stays.
  The request's count includes these connections. mKCP over `xdns` or
  `xicmp` is left alone. Xray-core has no counterpart.

- A VLESS UDP flow and a VLESS Mux connection send their request header
  together with the first XUDP or Mux frame, as a TCP flow already did and
  as Xray-core sends every request. The header used to go out on its
  own, so over TLS or REALITY the first record had a fixed, header-only
  size. With no frame within 500 ms the header goes alone, Vision padding
  it with an empty frame, as for TCP.
- QUIC loss and congestion accounting for Hysteria and XHTTP H3, four
  corrections. A ChromeParrot client's lone Handshake ACK no longer counts as
  a packet in flight that awaits an acknowledgement: it took room in the
  congestion window and armed the loss timer, though an ACK elicits none.
  `congestion: reno` starts at quic-go's window of 32 datagrams instead of
  Quinn's 10, so it starts as fast as Xray-core and a ChromeParrot handshake
  under it picks Xray-core's packet number lengths. With `bbrProfile`
  `conservative` or `aggressive`, the sender no longer confuses packets of
  different packet number spaces: the acknowledgement of the client's
  Finished used to close the delivery sample of the 1-RTT packet with the
  same number. And a lost MTU probe no longer puts that sender into
  recovery: a probe larger than the path carries is lost by design. Xray-core
  does the last two itself; both are listed as deliberate differences.
- A TCP flow through a MASQUE or WireGuard outbound recovers from a burst
  loss without waiting for its retransmission timer. The userspace TCP/IP
  stack resent one segment when the peer had repeated an ACK three times and
  left every other segment of the same burst to the timer, which waited at
  least a second. It now resends the next missing segment with each ACK that
  stops short of what was sent (NewReno, RFC 6582), reads the peer's
  selective ACKs for a loss that repeated ACKs do not show, a retransmission
  lost in its turn among them, and halves its window once for a burst
  instead of once for each segment found missing. Where the peer has nothing
  to say, a flight lost whole or at its end, the timer still decides. Over
  MASQUE it now fires 200 ms past the round trip, as Linux's does, instead
  of the second of RFC 6298; over WireGuard it keeps the second. TCP that
  enters through the TUN interface is terminated by other sockets, which
  take neither change. Xray-core's MASQUE server drops what a burst leaves
  beyond 32 queued packets, so an upload through it paid that second over
  and over. On a loopback one 64 MiB upload took 5 to 8 s and takes 0.25 s
  (Xray-core's own client: 0.4 s); eight parallel 256 KiB uploads took
  1.0 s and take 0.02 s, or about 0.2 s in the runs where a flow loses a
  whole flight (Xray-core: 0.03 s). WireGuard times on a loopback are
  unchanged: nothing is dropped on that path.
- A SOCKS inbound gives a client its `handshake` timeout once, from the
  moment it connects. A client that sent its first byte just before the
  timeout used to get a second full timeout for the rest of the handshake,
  so a slow or stalled client could hold the connection for nearly twice as
  long; SOCKS 4 and HTTP on the SOCKS port had the same gap. Xray-core waits
  for the first byte without any limit; see
  [the differences](docs/xray-core-differences.md#socks-inbound-handshake-deadline).
- `UDP ASSOCIATE` on a SOCKS inbound that listens on `::` with
  `allowUnauthenticatedLan` now works for IPv4 clients. The relay was bound
  to `::1` for them and the reply sent them there, where an IPv4 client
  cannot reach it. Like Xray-core, the relay now binds the IP the client
  connected to, in its IPv4 form for an IPv4 client, and a LAN client of a
  `0.0.0.0` listener gets a relay on the LAN address instead of on
  `127.0.0.1`. A password-protected association also admits such a client's
  datagrams, which come from its IPv4 address.
- Another local process can no longer push a SOCKS client's UDP flows out
  of its association. Without a password, any sender's datagrams opened
  flows in it, and 128 targets were enough to evict the client's own. The
  association is now pinned as in Xray-core: to the endpoint the client
  declared, or to its TCP connection's IP and the port of its first
  datagram, and datagrams from anyone else are dropped.
- The SOCKS inbound's `ip` setting takes effect: the `UDP ASSOCIATE` relay
  binds that address and the reply names it, as in Xray-core. It was
  accepted and ignored before. A domain is refused, since Xray-core fails on
  it, and so is an address outside loopback unless `allowUnauthenticatedLan`
  is set; see
  [the differences](docs/xray-core-differences.md#socks-inbound-ip).
- iOS and macOS: the packet tunnel provider cancels the tunnel with
  `XrayPacketTunnelProviderError.tunFileDescriptorStopped` when the core's read
  or write loop gives up on the borrowed utun descriptor. Nothing watched
  those loops, so the system went on showing a connected VPN that moved no
  packets. Android has done the same since its file-descriptor watch; the
  provider reads the loop counters every two seconds on that backend only,
  and a stop or newer start that comes first wins. A start that arrives while
  an earlier DNS bootstrap lookup still holds the bootstrap worker now runs as
  soon as that lookup returns, if its own five-second deadline allows. It used
  to wait out the deadline without running and fail with
  `dnsBootstrapTimedOut`.
- Android: `startXrayTunnel` while a session is stopping, after
  `stopXrayTunnel` or a packet-pump or descriptor failure, starts once the stop
  has finished. It was dropped without any callback, so a host that restarted
  the tunnel at that moment waited forever. `stopXrayTunnel` now waits for an
  `onXrayTunnelStarted` already running, and that callback no longer arrives
  after the stop returned.
- A TCP flow through a MASQUE or WireGuard outbound no longer stops for good
  while it uploads. Two faults in the userspace TCP/IP stack could strand it.
  The stack went to sleep when its queue of outgoing packets was full, and
  only WireGuard's engine told it when the queue had drained: over MASQUE it
  slept on with the queue empty and packets waiting to be read. And a fast
  retransmit that met a full queue was forgotten instead of sent with the
  next free slot, which left a flow with unacknowledged data and no timer;
  this one could strand a WireGuard flow as well. Against Xray-core's MASQUE
  server on a loopback, eight parallel uploads used to hang in a large share
  of runs. They complete now.
- Linux: the download of a connection from a SOCKS, HTTP or transparent
  inbound is moved in the kernel with `splice(2)` once the outbound reads a
  bare TCP socket: a freedom outbound from its first byte, and VLESS Vision
  after its download switches to direct mode, as Xray-core moves them. On a
  saturated loopback this doubled download throughput and halved the
  client's CPU per byte; upload, encrypted streams, TUN flows and every
  other platform copy as before. A pipe the kernel will not grow to 64 KiB,
  or a `splice` it refuses, falls back to copying. Xray-core's
  `xray.buf.splice` environment flag (`XRAY_BUF_SPLICE`) turns it off, here
  for Vision as well as freedom. See
  [Linux splice](docs/xray-core-differences.md#linux-splice).
- A TCP connection relayed from a SOCKS, HTTP or transparent-proxy inbound,
  or for a reverse session, no longer keeps the memory a transfer needed for
  as long as it stays open. Each direction used to grow a buffer of its own up
  to `bufferSize` (128 KiB by default) and keep it until the connection
  closed. It now keeps 4 KiB and reads past that into a buffer the process
  lends, which it gives back whenever no data is waiting. Read sizes are
  unchanged. On macOS, 512 connections held open after each moved 4 MiB in
  both directions take 16 MiB instead of 150 MiB, and 13 MiB instead of 21 MiB
  after an 8 KiB exchange; throughput and latency measured the same. A
  `bufferSize` above 128 KiB still gives each direction its own buffer. TUN
  flows use other buffers and are unchanged. See
  [Policy](docs/config-compatibility.md#policy).
- The crawl a REALITY client runs when its server answers with a real
  certificate is now limited across the process: four at once, two on a
  phone. A connection answered that way while that many are running is closed
  instead of crawled and fails with the same error. Until now every such dial
  left a connection held for up to 120 s, so a network that redirected the
  server's address to the real site, or a profile its server no longer
  matched, could exhaust a VPN extension's memory and descriptors. See
  [REALITY real-certificate crawl](docs/xray-core-differences.md#reality-real-certificate-crawl).
- Compatibility reference moved to Xray-core v26.11.9
  (`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`, Go 1.27.3): CI, interop
  guards, oracle modules, fixtures and the benchmark harness pin it. See the
  [migration record](docs/xray-core-v26.11.9-migration.md).
- Freedom `finalRules` read `delay` and `logLevel` as Xray-core v26.11.9
  does. `blockDelay` still works with a deprecation warning and wins over
  `delay`; `logLevel` is `none`, `debug`, `info`, `warning` or `error`, is
  checked, and writes nothing here, since xray-rust logs no blocked
  connection. An allow rule with a delay or a level is refused, as upstream
  now refuses it. See [Freedom outbound](docs/config-compatibility.md#freedom-outbound).
- `chrome`, `hellochrome_auto` and an empty `fingerprint` send Chrome 155,
  Xray-core v26.11.9's default: Chrome 133's hello with GREASE and ML-DSA
  44/65/87 signature algorithms and a `trust_anchors` extension carrying 28
  Chrome Root Store trust anchor IDs. `hellochrome_155` is a new name and joins
  `random`'s draw; `hellochrome_133` keeps Chrome 133. See
  [TLS ClientHello shaping](docs/config-compatibility.md#tls-clienthello-shaping).
- Every uTLS-shaped hello, on TLS and REALITY, draws its GREASE values per
  connection as uTLS does, one per slot, and the Chrome profiles whose uTLS
  spec shuffles its extensions (`hellochrome_106_shuffle` through
  `hellochrome_155`, and so `chrome`) draw their extension order per
  connection too, GREASE, padding and pre_shared_key staying in place. Until
  now each profile sent `0x0a0a` in every GREASE slot and one fixed order.
  See [uTLS per-connection draws](docs/xray-core-differences.md#utls-per-connection-draws).
- The Chrome profiles with ECH GREASE (`chrome`, `hellochrome_120`,
  `hellochrome_120_pq`, `hellochrome_131`, `hellochrome_133` and
  `hellochrome_155`) draw its payload length per connection as uTLS does, 128,
  160, 192 or 224 bytes, instead of always 128. Padded profiles now pad as
  BoringSSL does: a hello past 511 bytes before padding goes out without the
  padding extension instead of with an empty one, and one of 508 to 511 bytes
  gets a single byte. Chrome 120's hello now goes unpadded with the three
  longer ECH lengths, as does any padded profile's behind a long server name.
  See [ECH GREASE](docs/config-compatibility.md#ech-grease).
- A uTLS-shaped hello answers a HelloRetryRequest as uTLS does. The second
  ClientHello carries the requested group's key share alone, where it kept
  the GREASE share beside it and was refused with `illegal_parameter` by
  OpenSSL and Go servers; a cookie goes anywhere but the last two places,
  where the second ClientHello could not be built at all; and the padding
  follows the second ClientHello's own length. It takes a server sharing no
  key share group with the profile, or one sending a cookie, to ask for a
  retry. See [TLS ClientHello shaping](docs/config-compatibility.md#tls-clienthello-shaping).
- XDRIVE on Google Drive follows Xray-core v26.11.9: rings as deep as
  `concurrency` (64 by default, at most 256) with spare rings made ahead,
  sessions announced after their first segment with that segment inline,
  read-ahead and hedged reads, and on the Drive side a shared token fetch
  with background refresh and backoff, a stop on refused OAuth credentials,
  a cooldown after throttling, a reserved lane for watermarks and the head,
  per-try timeouts that retire stalled connections and a 32 MiB answer cap.
  It still meets v26.10.31's server. See [XDRIVE](docs/config-compatibility.md#xdrive).
- Mux runs every TCP `concurrency` from zero up to 128 as 128 children per
  parent, keeps a larger one, and lets a parent hand out 1024 children over
  its life, as Xray-core v26.11.9 does; both concurrencies take any 16-bit
  value instead of at most 64.
- Hardening of the transports and parsers added since 0.9.0 against a
  hostile or broken peer:
  - mKCP: a datagram too short for the masks inside an `mkcp-legacy` AES
    mask is dropped; it used to panic the connection's driver, which left
    the stream hanging. A repeated data segment is acknowledged again in its
    place instead of growing the ack list, and every ack flush, without
    bound as Xray-core's does.
  - xmc: reading stops while more than 64 KiB of keep-alive answers wait for
    the carrier, so a server that sends keep-alives and reads nothing no
    longer grows the client's memory.
  - realm: one attempt punches at most 64 addresses. Xray-core punches every
    address the rendezvous lists, ten times a second for ten seconds.
  - MASQUE: the control capsules waiting for the request stream are bounded
    at 256 KiB as well as at Xray-core's 128 capsules, and the error for a
    `user` with a colon no longer quotes the value. Over HTTP/2, a DATAGRAM
    capsule longer than the 8,192-byte packets the tunnel reads is skipped
    as it arrives instead of being queued whole and dropped on read. A
    tunnel the proxy closes within five seconds of establishing it counts as
    a failed dial, so flows wait a second before the next handshake instead
    of each paying for one.
  - HTTP inbound: a header block of a request, or of a response it forwards,
    stops at 1 MiB (Go's `http.DefaultMaxHeaderBytes`) instead of being read
    for as long as the peer sends headers. A header whose name is not a
    token, such as `Transfer-Encoding : chunked`, is no longer forwarded;
    Go's `Header.writeSubset` leaves it out too.
  - xdns: a UDP resolver's socket reads answers from that resolver's address
    alone. Xray-core reads them from any source.
  - VLESS reverse: a tunnel whose portal lets more than 2,048 session Ends
    wait unread fails instead of queueing them without bound.
- Socket options: `sockopt.interface` is bound before every other option.
  In Xray-core's order an option that fails first stops the rest, the
  binding among them: `tcpFastOpen` on Apple platforms, where the kernel
  refuses it on a dialing socket, and a `mark` the process may not set, as
  on Android, left the socket unbound and the dial went on over whatever
  interface the system chose. The connection to a `realm` rendezvous and
  the `addressPortStrategy` lookups now take the outbound's `sockopt` as
  well as the platform's protection, and so does the raw socket of an
  `xicmp` mask without `dgram`.
- DNS: a server's `queryStrategy: "UseSystem"` while the system routes
  neither family, the gap between two networks, leaves the lookup unanswered
  instead of answering it empty. The empty answer stayed in the DNS cache for
  30 seconds after the routes were back.
- The FinalMask `filter` mask is accepted in `finalmask.tcp` and
  `finalmask.udp` of any outbound, any number of times and anywhere, as
  Xray-core v26.11.9's client accepts it. Its `blockedSourceIPs` and
  `allowedSourceIPs` are validated as `Filter.Build` validates them,
  `geoip:` and `ext:` rules against the geodata files, and the mask is then
  ignored: Xray-core filters only a server's incoming connections, and its
  client passes every connection through. Profiles carrying a filter, which
  failed to parse, now load, and a carrier with filters sends what it sends
  without them. A filter after udphop or xicmp is refused, where Xray-core
  fails every dial. See [filter mask](docs/config-compatibility.md#filter-mask).
- Freedom and WireGuard take FinalMask's UDP masks, as Xray-core v26.10.31's
  `FinalMask.DialUDP` wraps their sockets: noise, `header-custom`, Salamander
  with Gecko, sudoku, xdns and xicmp, with the code and order of the QUIC
  carriers' masks. Freedom puts every UDP flow under them, from SOCKS and
  TUN, the PROXY header, its `noises` and the DNS queries routed through it
  included; a masked flow takes replies only from its destination. WireGuard
  puts its one socket under them, which takes one peer and opens anew with
  the masks' state at every rebind. udphop and realm are refused on both for
  now. See [UDP masks on freedom and WireGuard](docs/config-compatibility.md#udp-masks-on-freedom-and-wireguard).
- A ChromeParrot connection that closes before its handshake is confirmed
  sends its CONNECTION_CLOSE once. One packet per datagram stopped the close
  at the first packet space with keys, the connection never counted it as
  sent, and it made a new close packet on every poll, as fast as the socket
  took them, until the close timer: after a certificate the client refused,
  or a dial given up after the Finished. Found in XHTTP over HTTP/3 and
  Hysteria, which parrot Chrome by default.
- Xray's BBR (`conservative` and `aggressive`): the bytes a bandwidth should
  have delivered over an interval no longer wrap past 2^63, which 100 Mbit/s
  reaches after 92 idle seconds. The wrapped, negative count kept the
  ack-aggregation epoch open on the first ACK after the idle and took the
  cap off the congestion window. Xray-core's product wraps.
- A TUN session over a file descriptor no longer dies without the host
  hearing of it:
  - A packet the device refuses stops holding the write queue. A raw-IP
    packet that is neither IPv4 nor IPv6, or any write that fails with
    `EINVAL` or `EMSGSIZE`, was retried with backoff for ever while every
    packet behind it waited; it is now dropped and counted in
    `outbound_dropped_packets`.
  - Android: `XrayVpnService` on the default file-descriptor backend calls
    `onXrayTunnelFatalError` when the core's read or write loop gives up on
    the descriptor. Only the packet-pump backend reported a dead tunnel
    until now, so the app kept showing a tunnel that moved no packets.
    `XrayTunStats` gains `tunFdReadLoopExits` and `tunFdWriteLoopExits`.
    A shutdown step that throws during that teardown no longer swallows the
    callback.
  - A TUN TCP flow whose client sends a few bytes and closes while the
    sniffer still waits for more keeps those bytes for the destination. The
    flow was closed and the bytes dropped without an error.
- XHTTP, MASQUE and XDRIVE's storages over HTTP/3 move to a fresh protected
  socket when the host reports that the OS network changed, and keep their
  streams and tunnels, as Hysteria and WireGuard already did. Until now such a
  connection sat out its idle timeout on a socket whose network was gone
  before the next flow dialed again. `xray_core_rebind_hysteria` carries the
  request, so hosts need no change: the mobile wrappers already call it on
  every network change. `Core::rebind_quic` is the Rust entry. Connections
  behind a `realm`, `xdns` or `xicmp` mask, and mKCP, do not move. Xray-core
  has no counterpart.
- Hysteria, XHTTP over HTTP/3 and XDRIVE's storages over HTTP/3 shape their
  QUIC handshake like Chrome's, as Xray-core v26.10.31's default ChromeParrot
  does, unless
  `finalmask.quicParams.disableChromeParrot` is true. Until now the flag had
  to be true: without it parsing warned, `false` failed, and profile imports
  set it. It is now read as Xray reads it, a Go `bool` with `null` for false,
  on every transport, and imports no longer add it. See
  [ChromeParrot](docs/config-compatibility.md#chromeparrot).
  - The ClientHello is uTLS's Chrome QUIC one: no GREASE, TLS 1.3,
    X25519MLKEM768 and X25519 key shares, brotli certificate compression,
    ALPS, a GREASE ECH extension, and its extensions in a new random order
    on every connection, drawn as uTLS draws it.
  - The vendored `quinn-proto` gains `TransportConfig::chrome_parrot`:
    transport parameters encoded as Chrome encodes them, Initial packet
    numbers from 1 with Chrome's lengths, 1,250-byte chaos-protected Initial
    datagrams (a large ClientHello's head and tail first), and one packet per
    datagram until the handshake is confirmed, the Handshake ACK apart from
    the Finished.
  - quic-go's pinned values apply with it: a 30-second idle timeout, 6 MiB
    stream and 15 MiB connection windows, 100 and 103 streams, zero-length
    source connection IDs and an 8-byte first destination ID; Hysteria
    advertises 65,536-byte DATAGRAM frames, as Xray's client then does.
  - The congestion controller that runs before Xray's switch starts at
    quic-go's 32-packet window instead of 12,000 bytes.
  - MASQUE never parrots Chrome, as in Xray-core.
  - `H3QuicConfig::chrome_parrot` turns it on for any HTTP/3 client, with the
    TLS configuration `TlsConnector::h3_client_config_for` builds for it.
- A VLESS outbound with `reverse` is the bridge of Xray-core v26.10.31's
  VLESS reverse proxy: it keeps tunnels open to its server, and the server,
  the portal, opens TCP and UDP connections back through them to what the
  bridge's routing lets it reach. See
  [VLESS reverse proxy](docs/config-compatibility.md#vless-reverse-proxy).
  - Each connection is routed as if an inbound tagged `reverse.tag` had
    accepted it, with the portal's client as its source, the outbound's
    `email` as its user and `reverse.sniffing` as its sniffing. A freedom
    outbound refuses these connections unless its `finalRules` allow them,
    as Xray-core's freedom does, so each service the portal may reach needs
    an `allow` rule. So does the freedom a `dialerProxy` chain ends on, for
    the hop before it, and for the tunnel when the outbound dials through
    one; under a shared Mux, `testpre` or gRPC connection the chain is left
    as it is. Under an XHTTP link, and through a dedicated freedom fragment
    outbound that `dialerProxy` names, sessions and the tunnel are refused
    before dialing unless that freedom's `finalRules` allow the server.
  - Tunnels are kept as Xray-core keeps them: every two seconds the bridge
    opens one when none is active or each holds more than 16 sessions, and
    another when the portal drains one after more than 256 sessions. A
    tunnel lost to a network change is replaced once the carrier fails or
    nothing crossed it for the `connIdle` of the outbound user's level, 300
    seconds by default.
  - A tunnel is a VLESS request with the reverse command over the outbound's
    whole carrier: every transport and security, VLESS encryption, Vision,
    the TCP masks, `sockopt` and `dialerProxy`. A core with only a bridge
    starts without an inbound.
  - The legacy `reverse` at the root, with bridges and portals, fails parsing
    with Xray-core's message: upstream removed it in v26.4.25. The portal's
    side, VLESS inbound users with `reverse`, is not supported.
  - Deliberate differences: a tunnel holds at most 512 sessions and a bridge
    16 tunnels; each destination of a UDP session is routed on its own, as a
    SOCKS association's are; a bridge whose outbound cannot be built, such as
    Vision without TLS or REALITY, fails the core's start; XHTTP links and
    folded freedom fragments refuse always, where Xray-core refuses only the
    dials that carry the session.
- quinn-udp 0.5.16. On macOS and iOS, a datagram longer than the 1,472-byte
  receive buffer no longer makes a QUIC carrier spin at full CPU:
  - The carriers are Hysteria, XHTTP over HTTP/3, MASQUE over HTTP/3 and DoQ.
    Salamander reads into its own buffer and was not affected.
  - quinn-udp 0.5.15 retried recvmsg after the cut datagram until a datagram
    that fits arrived.
  - On macOS the socket is connected, so only the server or a host on the path
    could cause it. On iOS anyone who could reach the client's port could.
  - Linux and Android were not affected. 0.9.0 was.
- The FinalMask `fragment` mask selects whole writes with `packets`, as
  Xray-core v26.10.31 does: empty or absent cuts every write, a number or a
  `from-to` range the writes so numbered, each into raw pieces, every piece
  its own write followed by its delay. Raw pieces need no TLS, so they run
  on any TCP carrier of a proxy and on a raw freedom outbound; the deprecated
  freedom `fragment` reads the same selectors. `tlshello` keeps its record
  split. A write stages at most 64 KiB, 4096 pieces or ten seconds of delays
  at once and continues in its next call. See
  [TLS ClientHello fragmentation](docs/config-compatibility.md#v08-tls-clienthello-fragmentation).
- The FinalMask noise mask builds `type: "exp"` packets as Xray-core does:
  `<b hex>`, random `<r>` bytes, `<rc>` letters and `<rd>` digits, `<t>` Unix
  seconds, the connection's `<c>` counter and an eight-byte `<n>`, built anew
  for every send. A corpus of expressions read by Xray-core's own
  configuration, and the packets its mask sends, are checked against
  `tools/noise-exp-oracle`. A nonempty `script` (Lua) is refused for now. A
  `hex` noise packet no longer accepts a sign, as Go's decoder refuses it.
- Salamander, Gecko with it, runs on XHTTP over HTTP/3 and MASQUE over
  HTTP/3 as on Hysteria, and Salamander on mKCP as a header mask grouped with
  `mkcp-legacy`'s, as Xray-core applies it to any UDP dial. Gecko on mKCP is
  refused for now. See [Hysteria carrier additions](docs/config-compatibility.md#v08-hysteria-carrier-additions).
- The `xdrive` transport carries VLESS through a storage both ends reach, as
  Xray-core v26.10.31's client does: each connection announces a session
  under `sessions/`, writes its direction as numbered segments under
  `streams/<session>/c2s` and reads the server's under `s2c`, with `.end`
  and `.err` marks, the writer's coalescing of a growing buffer for up to
  eight flush ticks and the reader's polling, hole timeout and deletes. The
  `local` service keeps the objects as files in `remoteFolder`, so a client
  and Xray-core's server meet in a shared folder; `s3` keeps them in a
  bucket and `template` in any HTTP storage a JSON template describes. See
  [XDRIVE](docs/config-compatibility.md#xdrive).
  - `xdriveSettings` is read as Xray-core reads it, all four services and
    every field; the outbound must be VLESS with `encryption`, without
    `flow` or `testpre`, with Mux on for TCP and UDP. The server address is
    never looked up.
  - The HTTP storages are reached as Xray-core's Go client reaches them:
    the stream's TLS, or a Chrome hello without it, HTTP/2 or HTTP/1.1 by
    ALPN with Go's settings, flow-control windows, pseudo-header order and
    headers, Chrome's `fetch` headers, transparent gzip, a 60-second stall
    timeout, one connection a host until it answers over HTTP/1.1, XMUX
    reuse with the HTTP/2 keepalive of `hKeepAlivePeriod`, and
    `streamSettings.address` and `port`, now read for XDRIVE, as the place
    every connection goes.
  - `s3`: path-style or virtual-hosted requests signed with SigV4 and a
    session token, listings with delimiter and continuation, deletes of an
    object and what lies under it, eight tries with backoff and
    `Retry-After`, redirects taken as answers.
  - `template`: put, get, delete and list requests from the template with
    `{folder}`, `{name}`, `{prefix}`, `{data}`, `{secretN}` and `{token}`,
    auth `none`, `static`, `oauth2` (a cached token, fetched again on 401)
    or `basic`, two-step operations through `hrefPath`, flat names,
    listings read with Go's `regexp`, retries by status or by a 403's
    reason, and redirects followed as Go's `http.Client` follows them.
  - `google-drive`: files in a Drive folder by id over Drive's v3 API, an
    access token from the refresh token, small objects in descriptions and
    larger ones as media, ids remembered by name for every session, and
    retries after Drive's rate limits; a session goes in rings of two to
    eight slots each way with a watermark, frames of `XDRVSL01` with the
    segment inline up to 14 KiB or in the body, segments growing from 14 KiB
    after eight full ones, a burst at once, and slots reused only once the
    reader took what they held.
  - Over `alpn` exactly `["h3"]` a storage is reached over HTTP/3, its QUIC
    connections set up as XHTTP's are, with the stream's `quicParams` and
    UDP masks, Salamander among them, and ChromeParrot unless
    `disableChromeParrot` is true, as in Xray-core.
  - Deliberate differences: a writer waits once twice `concurrency`
    segments are not yet stored, where Xray-core keeps cutting; no
    `xdriveSettings` and an empty `local` folder fail when the core starts,
    where Xray-core fails every dial; a stream dropped without shutdown
    stores its end mark in the background for up to two minutes; one
    outbound's storage is shared by its sessions only, not with other
    outbounds that name the same one; a template's or Drive's answer is
    read up to 64 MiB; `{name}` and the like are replaced in a fixed order,
    HTTP/2 headers written in one and Drive listings taken in name order,
    where Go's map order varies; HTTP/3 request headers come in the vendored
    `h3`'s order and a storage over HTTP/3 cannot go through another
    outbound.
  - The vendored `h2` gains `go_request_pseudo_order`, the request
    pseudo-header order of Go's `net/http`.
- The `masque` outbound and `masque` transport connect to a MASQUE proxy as
  Xray-core v26.10.31's client does: one CONNECT-IP tunnel (RFC 9484) over
  HTTP/3 or HTTP/2, with Basic authorization from `user` and `pass`, the addresses the
  proxy assigns, and every TCP and UDP flow from SOCKS, HTTP and TUN carried
  through a userspace TCP/IP stack over the tunnel. Destination names
  resolve through the tunnel with `remoteDNS`. See
  [MASQUE](docs/config-compatibility.md#masque).
  - Tunnels are reused as Xray-core's `xmux` reuses them: by default one,
    retired after 1800 to 3000 seconds. `finalmask.quicParams` and the UDP
    masks apply; congestion `brutal` runs BBR, as in Xray-core, and the BBR
    profiles take over after the handshake, as on XHTTP over HTTP/3.
  - Over HTTP/3 every UDP mask rides the tunnel's QUIC socket as on XHTTP
    over HTTP/3, `realm` and `xicmp` included, since Xray-core's dial opens it
    through the same `finalmask` path. A realm introduction counts toward the
    tunnel's ten seconds, as it runs under Xray-core's dial context.
  - Over HTTP/2 (`tlsSettings.alpn` naming `h2` and not `h3`) the client
    dials TCP and TLS as the stream settings ask, uTLS fingerprint, `sockopt`
    and TCP masks included, and runs Xray-core's own HTTP/2 client: its
    SETTINGS, windows and keepalive, and its request header block byte for
    byte. Packets travel in DATAGRAM capsules on the request stream.
  - `warp` reaches Cloudflare WARP as Xray-core's client does: the device's
    P-256 key authenticates with a certificate made at each dial, the
    endpoint is known by its key, `cf-connect-ip` over HTTP/3 with draft or
    RFC 9297 datagrams, or a plain CONNECT with bare capsules over HTTP/2,
    and the configured addresses. It is tested against a local stand-in
    built from Xray-core's own warp tests, not against Cloudflare.
  - Deliberate differences: a tunnel takes 16 TCP and 512 UDP flows, the
    bounds of the WireGuard outbound's stack, which it shares; `remoteDNS`
    takes at most 8 servers and no scoped address; an empty `address`,
    chaining and Mux fail the configuration, and so do the TCP fragment
    mask over HTTP/3, and UDP masks and a `TE` header other than `trailers`
    over HTTP/2; the other TCP masks fail over HTTP/3 when the core starts.
- The WireGuard outbound's userspace TCP/IP stack now takes IP packets from
  any source, as MASQUE needs; WireGuard itself is unchanged.
- The `xicmp` UDP mask carries mKCP, Hysteria, XHTTP over HTTP/3 and
  MASQUE over HTTP/3 in ICMP, as Xray-core's client does: every datagram
  rides in an echo request to the server after the client's 8-byte id, and
  the server's come back in its echo replies. See
  [xicmp mask](docs/config-compatibility.md#xicmp-mask).
  - `dgram` takes datagram ICMP sockets, which macOS, iOS, Android and Linux
    within `net.ipv4.ping_group_range` grant without privilege; raw sockets
    need root or `CAP_NET_RAW`.
  - Each server address gets its own socket, never bound and connected to
    it, which a Network Extension needs; the families the addresses do not
    use need no socket.
  - It must be the last UDP mask and runs neither with udphop, xdns, realm
    nor header-custom, nor with sudoku on QUIC. An outbound address that is
    a name, with no `ips`, is refused when the core starts, where Xray-core
    fails every dial.
- The `realm` UDP mask reaches a server behind NAT, as Xray-core's client
  does: mKCP, Hysteria, XHTTP over HTTP/3 and MASQUE over HTTP/3 learn their
  public addresses from STUN servers over the carrier's own socket, a
  Hysteria realm rendezvous introduces them to the server registered under
  the realm's name, both sides punch, and the carrier's datagrams go to the
  address that answered. See
  [realm mask](docs/config-compatibility.md#realm-mask).
  - `portMapping` is read but not acted on yet: no UPnP or NAT-PMP mapping
    is made, as when Xray-core finds no gateway.
  - It must be the last UDP mask and runs neither with udphop, xdns nor
    header-custom. A URL port of 0 or above 65535, a host with a colon that
    is no IPv6 address, a token with control characters and a STUN server
    whose port Xray-core cannot use fail the configuration, where Xray-core
    fails every dial or skips the server.
  - The rendezvous is spoken over HTTP/1.1 and its name and the STUN
    servers' are resolved like the outbound's server address. A Hysteria
    connection whose network changes closes, and the next dial is introduced
    again.
- `quicParams.bbrProfile` `conservative` and `aggressive` work on Hysteria and
  XHTTP over HTTP/3: they run a port of Xray-core's own BBR sender with the
  profile's gains, startup rounds and options, where they failed to parse
  before. See [BBR profiles](docs/config-compatibility.md#bbr-profiles).
  - As in Xray-core, the controller takes over from quic-go's default Reno,
    here Quinn's NewReno, once the connection is up: right after the
    handshake on XHTTP, after the authentication reply on Hysteria. Brutal,
    `force-brutal` and the profile's BBR when a Hysteria server announces no
    rate now switch at the same points. Before, Hysteria's Brutal and its BBR
    fallback ran Quinn's BBR until the reply, and `force-brutal` ran Brutal
    from the first packet.
  - `standard`, the default, still runs Quinn's BBR. The port runs it too,
    but switching the default is left for a separate decision.
  - A profile is read with Go's lowercasing, so `AGGRESSİVE` is accepted as
    Xray-core accepts it.
- The `xdns` UDP mask carries mKCP, Hysteria and XHTTP over HTTP/3 in DNS,
  as Xray-core's client does: every datagram rides in base32 in the names of
  queries to recursive resolvers, which reach the server's domain, and comes
  back in TXT, A, AAAA or CNAME answers; polls keep queries waiting at the
  server for what it sends. See
  [xdns mask](docs/config-compatibility.md#xdns-mask).
  - Resolvers are DNS over UDP or TCP at an IP address. Names and DNS over
    HTTPS are not supported yet and fail the configuration.
  - DNS over TCP sends each message after its two-byte length. Xray-core's
    client fails to write it, so its TCP resolvers reach no real resolver.
  - It must be the last UDP mask, and runs neither with udphop nor, on QUIC,
    with sudoku. A domain with an empty label or one longer than 63 bytes
    fails the configuration, where Xray-core's client panics at its first
    query, and so does an unknown record type, which Xray-core refuses at
    every dial.
- The `xmc` TCP mask makes every TCP carrier a Minecraft 26.1.2 login, as
  Xray-core's does: a handshake and Login Start as one of the profiles, the
  server's RSA key checked against the one the password derives, AES-128-CFB8,
  about a second of padding that copies a real login, then the proxied bytes
  in custom payload packets. See
  [xmc mask](docs/config-compatibility.md#xmc-mask).
  - It must be the last TCP mask, and REALITY cannot run over it:
    Xray-core's REALITY server panics on every connection through xmc.
  - A password over 113 bytes fails the configuration, where Xray-core fails
    every login.
- VLESS UDP through SOCKS or TUN no longer stops for good when a response
  arrives in pieces. The relay dropped a response read that had already taken
  a frame's head whenever an outgoing datagram or a flush came first, and
  then read the rest of the stream out of step. Transports that deliver one
  write in several reads (WebSocket, gRPC, XHTTP and now `xmc`) made it
  likely; the reader now keeps what it took.
- The `sudoku` mask hides every byte as sudoku clues, with Xray-core's
  tables: as a TCP mask on every TCP carrier, REALITY included, and as a UDP
  mask on mKCP, Hysteria and XHTTP over HTTP/3. Entropy, ASCII and custom
  layouts, rotating tables and padding are read as Xray-core reads them. See
  [sudoku mask](docs/config-compatibility.md#sudoku-mask).
  - The TCP mask must be the last TCP mask.
  - On Hysteria and XHTTP over HTTP/3 every QUIC packet goes out at least
    four times its size. The carrier lets the system fragment such datagrams
    and turns path MTU discovery off, as quic-go is on Xray-core's masked
    conn. Xray-core's server drops every reply when Salamander comes after
    sudoku, so list Salamander first.
  - An unknown `ascii` mode or a malformed custom table fails the
    configuration, where Xray-core fails every dial.
- `udphop` is now the last UDP mask, where Xray-core dials it: Xray-core
  reverses the list and dials only an outermost `udphop`, so a mask after it
  fails every dial with `incorrect index`. The first place used to be
  required here, which refused working Xray-core configurations and took ones
  it cannot dial. Hysteria links with port hopping and Salamander now import
  with the hop last.
- The `header-custom` TCP mask runs Xray-core's handshake on every TCP
  carrier before anything else: raw, WebSocket, HTTPUpgrade, gRPC and XHTTP,
  under none, TLS or REALITY. Every item kind and transform op is read, with
  the carrier's addresses as metadata. See
  [header-custom TCP mask](docs/config-compatibility.md#header-custom-tcp-mask).
  - A `fragment` mask may come before it, not after.
  - `rand` is at most 65536 bytes, and an item sent or read and a `pad` at
    most 1 MiB.
- The `header-custom` UDP mask works on mKCP, Hysteria and XHTTP over HTTP/3,
  at its place among the noise, Salamander and `mkcp-legacy` masks. `prefix`
  mode puts the client's items before every datagram and checks and takes
  the server's off every reply; `standalone` exchanges them as separate
  datagrams before the first datagram to a peer, and again once five seconds
  have passed since the last reply. See
  [header-custom UDP mask](docs/config-compatibility.md#header-custom-udp-mask).
  - A standalone request unanswered for a second goes out again, where
    Xray-core waits for good.
  - It is refused with `udphop` and on other UDP carriers, and a header is
    at most 4096 bytes.
  - A null item reads as an empty one, in the TCP mask too, as in Xray-core.
- mKCP: `network: "kcp"` and `"mkcp"` carry VLESS, VMess, Trojan,
  Shadowsocks, SOCKS and HTTP over Xray-core's reliable stream over UDP, plain
  or under TLS, Vision included. Profiles with it used to fail to parse. See
  [mKCP](docs/config-compatibility.md#mkcp).
  - `kcpSettings` takes Xray's fields and defaults. `header` and `seed` are
    ignored, as by Xray-core v26, with a warning.
  - `mkcp-legacy` masks, the original obfuscation, AES-128-GCM from a seed and
    the old headers, and a noise mask apply in array order.
  - `mtu` is at most 8192, where Xray-core panics on a full segment.
    Salamander, `udphop`, TCP masks and chaining are refused on mKCP.
- VLESS `testpre` keeps that many carrier connections opened ahead of the
  requests that take them, as Xray-core does, up to 64. Profiles with it used
  to fail to parse.
  - A dialer holds one connection until a request takes it, then waits 200 ms
    and opens the next; one held two minutes is closed instead of used.
  - A failed dial waits before the next, up to ten seconds, and a request
    waits sixteen seconds for a connection. Xray-core does neither.
- Profile import reads `vless://` share links as format `vless` (ABI 1.17,
  `VLESS_PROFILE_IMPORT`, bit 30): raw, WebSocket, HTTPUpgrade, gRPC and XHTTP
  with none, TLS or REALITY, VLESS encryption, Vision flows and Remnawave's
  `fm`, and IDs read as Xray-core reads them, as in VMess links. See
  [VLESS share-link import](docs/vless-profile-import.md). The Swift and
  Kotlin SDKs expose it as `XrayProfileFormat.vless` and
  `XrayProfileFormat.Vless`, with the `vlessProfileImport` /
  `VlessProfileImport` capability; their own VLESS importers stay as separate
  parsers.
- Trojan and URI-form VMess imports refuse an empty `alpn`, an empty ALPN
  entry or one with spaces, which TLS cannot send, and keep an HTTPUpgrade
  path with `?ed=` that the parser only warns about.
- Android `XrayVpnService` can rebind Hysteria2 and WireGuard carriers on
  network changes. A subclass opts in with `networkChangeRebindEnabled()` and
  `ACCESS_NETWORK_STATE`; each session then runs `XrayNetworkChangeCoordinator`
  on a private control worker and closes it before the core and TUN fd. The
  carrier policy is `selectUnderlyingNetwork()`, by default the system default
  network, and `onXrayNetworkRebind()` / `onXrayNetworkChangeError()` report
  the outcome.
- Android `startXrayTunnel` with different arguments while an earlier start is
  in flight replaces it instead of being ignored; a call with the same
  arguments is still ignored. The new `onXrayTunnelStartCancelled()` reports a
  start that a stop or a replacing start cancelled, so every accepted start
  ends in exactly one started, failed or cancelled callback.

- Every `streamSettings.sockopt` field of Xray-core v26.10.31 is read and set
  on each socket an outbound opens, in Xray-core's order on Linux and
  Android and on Apple platforms. Profiles with fields other than
  `happyEyeballs`, `dialerProxy` and `domainStrategy` used to fail to parse.
  - Every outbound TCP socket now keeps alive after 45 seconds idle and every
    45 seconds, as Xray-core's do, unless `tcpKeepAliveIdle` or
    `tcpKeepAliveInterval` says otherwise.
  - The first option that fails stops the rest and is logged, while an
    `interface` that cannot be bound fails the dial. On Apple platforms a
    configured `tcpFastOpen` always fails, as there.
  - `penetrate` gives an XHTTP `downloadSettings` leg the outbound's own
    socket options and chain. Without it the download leg dials with its own
    socket options and no longer goes through the outbound's `dialerProxy`.
  - Hysteria takes socket options for its QUIC socket, and a `dialerProxy`
    inside `downloadSettings` is refused.

- WireGuard outbounds read `streamSettings.sockopt`, as Xray-core's do.
  Profiles with it used to fail to parse.
  - Its options go on the device's UDP sockets, and its `domainStrategy`
    picks which address of a domain peer endpoint is dialed.
  - `settings.domainStrategy` is no longer read, of any value, since
    Xray-core v26.10.31 has none. Destination lookups ask for the families
    of the local addresses, with IPv6 answers first when there is an IPv6
    one, as there; the setting used to narrow or order them.
  - Other stream settings and a `dialerProxy` are still refused.
- `sockopt.addressPortStrategy` replaces a domain server's address, port or
  both with its first usable SRV or TXT record before each dial, as
  Xray-core does. Its six values used to fail to parse.
  - The records are looked up as Go's resolver does for Xray-core, from the
    nameservers of `/etc/resolv.conf`, and a failed lookup dials the
    configured server.
  - Every proxy outbound reads it, over every transport and UDP, and so does
    an XHTTP download leg with the `sockopt` it dials with. Freedom refuses
    it, as there, and so does an outbound chained through `dialerProxy`.
- The `udphop` UDP mask reads every Xray-core mode: `intervalLocal`,
  `intervalRemote` and `perConnRemote`, alone or together, and `remoteIPs`
  of IPs and prefixes. Only `intervalLocal,intervalRemote` with ports used to
  parse.
  - `intervalLocal` alone keeps the configured server address, and
    `perConnRemote` draws the first address without hopping.
  - A remote hop also takes a fresh local socket, and `remoteIPs` of the
    other family than the server's are not drawn.
- VLESS and VMess outbound settings are read as Xray-core v26.10.31 reads
  them. Profiles in either shape below used to fail to parse.
  - A non-null `address` is the simplified form, with the server and its user
    in `settings`, and `vnext` is not read. VLESS refused it, and VMess
    refused it next to `vnext`.
  - An `id` of 1 to 30 bytes of text names the UUID Xray-core's
    `uuid.ParseString` makes of it, so a server with the same text accepts
    it.
  - VLESS `testseed` sets Vision's padding parameters. `reverse` and a
    nonzero `testpre` are refused.
- `dns.enableParallelQuery` asks every selected DNS server at once and takes
  the first answer of the earliest group of servers sharing a policy, as
  Xray-core does. Profiles with it used to fail to parse.
- `dns.clientIp` and a DNS server's own `clientIp` are sent as the EDNS
  client subnet of every query, as Xray-core sends them. Profiles with them
  used to fail to parse. DoH queries now carry Xray-core's EDNS padding.
- `dns.queryStrategy: "UseSystem"`, globally or for one server, is `UseIP`
  narrowed on each lookup to the address families the system has a route
  for, as Xray-core's `checkSystem` narrows them. Profiles with it used to
  fail to parse.
  - The probe connects a UDP socket toward a root DNS server of each family
    without sending anything. On mobile and desktop platforms its result
    stands for 100 ms.
  - Its sockets go through the socket protector, so inside the mobile VPN it
    sees the network the core dials over, where Xray-core's sees the VPN's
    own routes on Android.
  - Cached entries, hijacked answers and fake IP answers follow the routes.
- The `socks` outbound runs over every transport, as Xray-core's does:
  WebSocket, HTTPUpgrade, gRPC and XHTTP, with TLS, and REALITY over raw,
  gRPC and XHTTP. Such profiles used to fail to parse.
  - `UDP ASSOCIATE` sends its control connection through the transport. The
    datagrams still travel over plain UDP, as there.
  - A relay of the other address family moves on to the server's next
    family instead of failing the flow.
  - Over a transport other than raw, and under REALITY, a relay address of
    `0.0.0.0` or `::` names the server's first address of the socket's
    family, as Xray-core names the configured server.
  - A plaintext XHTTP `downloadSettings` leg to a public server is accepted,
    as a plaintext public SOCKS server is.
- The `http` outbound runs over every transport too, with TLS, and REALITY
  over raw, gRPC and XHTTP. Only the raw transport's TLS can make a tunnel
  HTTP/2; every other transport, and REALITY, carries HTTP/1.1, as in
  Xray-core. A plaintext XHTTP `downloadSettings` leg to a public server is
  accepted, as a plaintext public HTTP proxy is.
- The SOCKS inbound reads its handshake as Xray-core v26.10.31 does.
  - A domain that is an IP literal, such as `127.0.0.1` or `[::1]`, is that
    IP, so `ip` rules match it. An IPv4-mapped address is IPv4.
  - A domain with characters other than letters, digits, `-`, `.` and `_`
    closes the connection without a reply, as any request that does not
    parse now does. Such requests used to get a general failure reply.
  - Tor's `RESOLVE` commands connect. `BIND` and unknown commands get
    `REP = 0x07` before the address is read.
  - The request's version and reserved bytes, and the login's version byte,
    are not checked. A failed login gets status `0xFF`.
  - The whole handshake shares one `handshake` timeout.
  - UDP datagrams without a payload are dropped, and their reserved bytes
    are not checked.
- The SOCKS inbound reads `users` as another name for `accounts`, keeps the
  last account of a name, and accepts empty or missing credentials and
  `null` settings, as Xray-core does.
- The HTTP outbound speaks HTTP/2 when the proxy's TLS picks `h2`, as
  Xray-core does: its TLS now offers the protocols Xray-core offers, `h2`
  included, instead of `http/1.1` alone, and later tunnels share the HTTP/2
  connection. A proxy that offers only HTTP/1.1 is unaffected, as are imported
  `https://` links. An Xray-core HTTP inbound behind TLS needs
  `alpn: ["http/1.1"]`, for Xray-core's client and this one alike.
- The HTTP outbound sends its `headers` as Xray-core does, Go templates
  naming the connection's source and target included. Profiles with them
  used to fail to parse.
- The `loopback` outbound routes a connection again, as if it came from the
  inbound tag it names, as Xray-core's does. Its own `sniffing` cannot be
  enabled yet. A chain of more than 8 loopbacks fails the connection, where
  Xray-core would crash.
- A Mux pool no longer refuses new connections once its parent connections
  have each opened 128 children while a few long-lived children keep them
  open. Such parents now finish their remaining children while new
  connections go to a new parent, with at most 16 parents per pool.

- SOCKS and HTTP proxy connections honor `uplinkOnly` and `downlinkOnly` from
  policy levels, as in Xray-core. After one side finished sending, the
  connection now closes once the other side has been quiet for that time,
  instead of waiting for `connIdle` (300 s by default). `downlinkOnly` now
  defaults to 1 s like Xray-core, also for TUN; it used to be 2 s.
- A REALITY server that answers with a real certificate no longer gets an
  aborted handshake. As in Xray-core, a certificate valid for the server name
  completes TLS, the client crawls `spiderX` over HTTP/2 like a browser
  (honouring its `p`, `c`, `t`, `i` and `r` parameters, within limits), and
  the connection then fails without sending any user data. An invalid
  certificate still aborts the handshake. A `spiderX` that is neither empty
  nor starts with `/` is now a configuration error, as in Xray-core, and
  share links with such an `spx` are refused at import.
- VLESS (with or without Vision) and Trojan outbounds no longer send the
  request header on its own. As in Xray-core, the header waits for the first
  payload and leaves in the same write, so over TLS or REALITY the first
  record is no longer a header-only record of a predictable size. When the
  app sends nothing first, the header goes out after the same wait as
  Xray-core: 500 ms for VLESS, 100 ms for Trojan. With Vision, the empty
  padding frame is now sent only in that case, behind the header, instead of
  on every connection.
- Outbound URL probes no longer announce themselves. The observatory, startup
  and on-demand probes used to send `User-Agent: xray-rust-…-probe`; they now
  send Xray-core's Chrome navigation headers in Go's order. As in Xray-core,
  the observatory counts any HTTP response as alive, so a probe URL answering
  `503` no longer marks working outbounds unhealthy. The startup and
  on-demand probes keep their 2xx/3xx rule.
- The XHTTP HTTP/2 client opens with the SETTINGS frame Xray-core's Go
  client sends: push disabled, a 1 MiB maximum frame and a 10 MiB header
  list limit next to the stream window, in Go's order. It used to announce
  the stream window alone.
- The XHTTP HTTP/3 client announces Xray-core's 10 MiB header limit instead
  of 2^62-1 and no longer lists datagram, extended CONNECT and WebTransport
  settings that are off.

- The release fuzz campaign also covers the decoders that read server data:
  gRPC and WebSocket framing, Shadowsocks TCP responses, VLESS responses with
  Vision, and the REALITY ServerHello capture. Reads are split at arbitrary
  boundaries.
- The Android and Apple VLESS link importers accept more common links. They
  used to reject them with an unsupported `type` or `security` error.
  - Raw TCP with TLS, with or without `flow=xtls-rprx-vision`.
  - WebSocket and HTTPUpgrade with TLS, keeping `host` and `path`.
  - gRPC with TLS or REALITY, keeping `serviceName`, `authority` and
    `mode=gun` or `mode=multi`.
  - As in Xray-core, Vision over WebSocket, HTTPUpgrade or gRPC needs VLESS
    encryption, and REALITY works only over raw TCP, XHTTP and gRPC. Links
    that turn off certificate checks with `allowInsecure` on these transports,
    or carry another transport's fields, are still rejected.
- The Android and Apple VLESS link importers read `fm`, the percent-encoded
  JSON of Xray's `streamSettings.finalmask` that Remnawave puts in links. It
  used to be dropped silently. The object is copied unchanged into the
  profile, and the core checks the masks when the profile loads. An empty
  `fm` is ignored; a value that is not a JSON object, or a repeated `fm`,
  fails the import.
- On Android, the TUN admission callback and socket protection no longer
  attach the calling native thread to the JVM and detach it again on every
  call. Each native thread is attached once, as a daemon thread, and detached
  when it exits. Threads the JVM already owns are left as they are.
- Remnawave XRAY_JSON profiles no longer fail on the fields the panel adds to
  them. Every profile in such a subscription used to fail to parse.
  - The root `remarks` label and `meta` object are type-checked and ignored.
  - `tlsSettings.enableSessionResumption` takes a boolean. As in Xray-core, a
    uTLS-shaped handshake never resumes, whatever its value.
  - Shadowsocks `uot` and `UoTVersion`, which 3x-ui also writes, are ignored
    as in Xray-core. UDP stays native, and `uot: true` raises a warning.
- `trojan://` and `vmess://` links from Remnawave and similar panels import.
  Every Remnawave Trojan gRPC link used to fail, because it always carries
  `mode=gun`.
  - gRPC `mode=multi` turns on `multiMode`; WebSocket `heartbeatPeriod`, XHTTP
    `extra` and the TLS certificate checks `pcs` (`pinnedPeerCertSha256`) and
    `vcn` (`verifyPeerCertByName`) are carried into the profile.
  - `headerType=none` imports. `headerType=http`, other gRPC modes and TLS
    `cs` (cipher suites) are still refused, and the error now names the
    parameter.
  - `fm`, the percent-encoded JSON of the host's `finalmask`, becomes
    `streamSettings.finalmask` and is checked as canonical JSON is. A mask the
    core does not implement fails with an error naming `fm` instead of failing
    the whole link as unsupported.
- `hy2://` links with a certificate pin (`pinSHA256`) import, so Hysteria
  servers with a self-signed certificate can be added from a link. The pin
  maps to `pinnedPeerCertSha256` and is checked as Xray-core checks it.
  `insecure=1` (or `true`) is accepted next to a pin and still refused without
  one; `insecure=false` now imports. Remnawave's `fm` (the host's
  `finalmask`) imports too; its Salamander entry must match `obfs` and
  `obfs-password`, which the panel derives from it, and appears once.
- `dns.hosts` supports Xray-core's `"#N"` values, such as
  `"ads.example.com": "#3"` to answer NXDOMAIN and block a domain. Such a value
  used to be read as an alias to the name `#3`, so the domain was still
  resolved.
  - DNS hijacked through TUN or a DNS outbound answers A and AAAA queries for
    the name with that RCODE and no records; routing, `domainStrategy` and
    freedom treat the name as having no addresses. `"#0"` gives an empty
    answer, as in Xray-core.
  - `N` must be from 0 to 15, the range the DNS header holds; other values,
    which Xray-core accepts and writes over the header flags, are rejected.
- Freedom's `noises` send their datagrams before each UDP flow's first, as
  Xray-core's do, with Xray-core's deprecation warning. Profiles with them
  used to fail to parse. The removed `noise` object fails, as in Xray-core.
- The HTTP inbound, and HTTP on a SOCKS port, forward plain HTTP requests
  such as `GET http://example.com/`, as Xray-core does; they used to answer
  them with a `400`.
  - Each request is routed on its own, as `http/1.1`, with the request's
    method, path and headers as its `attrs`.
  - It goes on as Go's `Request.Write` writes it, with `Connection: close`
    and without hop-by-hop headers. The response comes back as Go's
    `Response.Write` writes it.
  - A response of known length keeps the connection for another request
    when the client sent `Proxy-Connection: keep-alive`. A response that
    does not come gets a `503`.
- A blackhole's `http` reply is the one Xray-core v26.10.31 writes, with CRLF
  line endings and its headers in Go's order, instead of the older one with
  LF line endings.
- The HTTP inbound answers as Xray-core's HTTP server does. HTTP on a SOCKS
  port answers the same way.
  - It sniffs its tunnels, so `destOverride`, `protocol` and `attrs` apply.
    Its `sniffing` used to be ignored.
  - `accounts` (or `users`) require `Proxy-Authorization: Basic`, and name
    the user for routing's `user`. Profiles with them used to fail to parse.
  - `CONNECT` is answered with `200 Connection established` before routing,
    as Xray-core answers it, instead of `200 Connection Established` once the
    outbound opened, or a `502` when it did not.
  - A `CONNECT` target without a port goes to port 80, and a request that
    does not parse is closed without a reply. Only the first
    `Proxy-Authorization` counts, as in Xray-core; the last one used to.
- Routing rules can match an HTTP request's attributes with Xray-core's
  `attrs`, such as `{"attrs": {":method": "GET", "user-agent": "^curl/"}}`.
  Profiles with it used to fail to parse.
  - As in Xray-core, sniffing records the request line's `:method` and
    `:path` and each header under its lowercased name. Each pattern must
    match its attribute's value anywhere, case-sensitively.
  - With an `attrs` rule, TCP flows are sniffed for their attributes even
    where `destOverride` would not read them, as for `protocol`.
- Routing rules can match the sniffed protocol with Xray-core's `protocol`,
  such as the common `{"protocol": ["bittorrent"], "outboundTag": "block"}`.
  Profiles with it used to fail to parse.
  - The names are Xray-core's: `http1`, `tls`, `quic`, `bittorrent` and
    `fakedns`, matched by prefix. BitTorrent is recognized by its TCP
    handshake and by a uTP `ST_SYN` over UDP.
  - HTTP is read as Xray-core's sniffer reads it: a request is named only by
    a `Host` header it can parse, the last one counting, and that header's
    host, without a port in any form Go accepts, is the sniffed domain.
  - With a `protocol` rule, flows are sniffed for their protocol even where
    `destOverride` would not read them; `destOverride` still alone decides
    whether a sniffed domain replaces the destination. On TUN such a TCP flow
    is opened before routing.
  - Sniffing stops reading once every sniffer has ruled a flow out, as in
    Xray-core, instead of waiting up to 250 ms for more bytes.
  - `protocol` holds under `domainStrategy` `IPOnDemand` too, checked before
    the destination IP as in Xray-core.
- Routing rules can check where a connection comes from, with Xray-core's
  `sourceIP` (or `source`), `sourcePort`, `localIP`, `localPort` and `user`.
  Profiles with them used to fail to parse.
  - The source is the SOCKS or HTTP client, or for TUN the app; the local
    address is where the connection arrived. On a SOCKS UDP flow they are the
    client's UDP endpoint and the association's relay socket, as in
    Xray-core.
  - `user` matches the account a SOCKS client logged in with, by exact name or
    `regexp:` pattern, also for HTTP `CONNECT` on a SOCKS port and for the
    flows of its UDP association.
  - As in Xray-core, any `sourcePort` or `localPort` given sets a condition,
    an unknown port reads as 0, and an unknown address matches no IP rule.
- Inbound sniffing reads as Xray-core v26.10.31 reads it. Profiles it accepts
  no longer fail to parse.
  - `domainsExcluded` and `ipsExcluded` are supported. Profiles with a
    nonempty `domainsExcluded`, such as the common
    `["courier.push.apple.com"]`, used to fail to parse. A sniffed domain in
    `domainsExcluded`, or a destination IP in `ipsExcluded`, keeps the
    connection on its original destination.
  - `destOverride` names are case-insensitive, `https` and `ssl` spell `tls`,
    and `fakedns` and `fakedns+others` are accepted. A fake IP is still turned
    back into its domain whenever `dns.fakeIp` is enabled.
  - `destOverride` and both exclusion lists also take a comma-separated
    string.
  - As in Xray-core, every field is checked even when sniffing is off, so a
    disabled block with an unknown `destOverride` name is now rejected. A
    `null` sniffing object means no sniffing.
- DNS domain rules read as Xray-core v26.10.31 reads them: a server's
  `domains`, `dns.hosts` keys and the DNS outbound's rules. Profiles it accepts
  no longer fail to parse.
  - A server's `domains` and a DNS outbound rule's `domain` take `null`
    entries, which read as empty strings, and `domains` itself may be `null`.
  - Domain rules take Xray-core's syntax there too: text with an unknown
    prefix is a substring in `domains` and `domain`, and an exact name as a
    `dns.hosts` key; `ext-site:` spells `ext:`; and a prefix may have an empty
    value, so `"keyword:"` as a hosts key maps every name.
  - A geosite selection with no domains is accepted. It puts no name first,
    maps nothing as a hosts key, and keeps a DNS outbound rule from applying.
  - A DNS outbound rule's `qType` reads as Xray-core's `PortList`. A reversed
    range such as `"24-23"` adds no type, so a rule left with no type answers
    every type, where it used to fail parsing. A single type with a sign or a
    leading zero, such as `"053"`, is now rejected, as there.
- Routing rules read as Xray-core v26.10.31 reads them. Profiles it accepts
  no longer fail to parse, and a few rules now apply as they do there.
  - `type` is no longer required or checked, so rules without
    `"type": "field"` parse.
  - `inboundTag`, `domain`, `domains` and `ip` also take a comma-separated
    string. `network` keeps a name other than `tcp` and `udp` as one no
    connection uses, and `outboundTag` wins over `balancerTag`.
  - Domain rules take Xray-core's syntax: text with an unknown prefix is a
    substring, `ext-site:` spells `ext:`, and a prefix may have an empty value.
  - Behavior changes, all matching Xray-core: `"port": 0` or `""` now keeps
    the rule from applying, where it used to match every port, and so does a
    reversed range, which used to fail parsing. `domains` replaces `domain`
    rather than adding to it. A rule with no condition is refused instead of
    taking every connection, and a geosite selection with no domains matches
    nothing instead of failing to parse.
  - A final rule's reversed port range is accepted too, and covers no port.
- Freedom: `proxyProtocol` and `finalRules`, which used to fail parsing.
  - `proxyProtocol` 1 or 2 writes that PROXY protocol header first, naming the
    inbound's client (for TUN, the app) and the address freedom connected to,
    byte for byte as Xray-core's go-proxyproto writes it. A UDP flow sends it
    as its own first datagram, and a freedom `dialerProxy` hop sends it to the
    next server, so a client can reach a server behind a PROXY-protocol load
    balancer.
  - `finalRules` allow or block addresses by network, port and IP, the first
    matching rule deciding. A domain is checked by every address it resolves
    to. A blocked TCP connection is held and discarded until the client gives
    up or `blockDelay` passes; a blocked UDP flow drops its datagrams, and an
    open one drops replies from blocked sources.
  - The removed `ipsBlocked` is accepted with a warning and ignored, as in
    Xray-core, and `finalRules` on a freedom that itself dials through
    `dialerProxy` are dropped with a warning.
- Freedom: `redirect` and `userLevel`, which used to fail parsing.
  - `redirect` sends every connection and UDP flow to another address, port or
    both, read with Xray-core's rules: an empty host, `0.0.0.0` or `::` keeps
    the address, and port 0 keeps the port.
  - Replies of a redirected UDP flow come from the destination the client
    addressed, and a freedom `dialerProxy` hop redirects the next server.
  - `userLevel` gives freedom its own idle timer at that level, beside the
    inbound's, so the shorter `connIdle` wins.
  - As in Xray-core, freedom without `userLevel` now runs at level 0. An
    inbound level with a longer `connIdle` therefore no longer keeps freedom
    connections open longer.
- Freedom: `streamSettings.sockopt.domainStrategy`, with Xray-core's eleven
  strategies, together with the deprecated spellings that Xray-core migrates
  into it: freedom's `settings.domainStrategy` and `settings.targetStrategy`,
  and an outbound `targetStrategy`. Profiles with any of them used to fail to
  parse, including the common `"domainStrategy": "UseIPv4"` on a direct
  outbound. `IPv4` and `IPv6` strategies dial only that family, and `IPv4v6`
  and `IPv6v4` fall back to the other one. If nothing is found, `Use` retries
  both families and `Force` fails. A UDP flow named by sniffing or a fake IP
  prefers its original family, and a freedom `dialerProxy` hop resolves the
  next server with its own strategy. Other outbounds accept only `AsIs` for
  now.
- Hysteria: Gecko, the shape layer that a Salamander `packetSize` selects in
  Xray-core and that Hysteria 2.9.2 added. Such profiles no longer fail to
  import. Handshake datagrams travel as two to eight randomly padded
  fragments, and replies are reassembled; later traffic stays plain
  Salamander. Padding stops at 1,452 bytes so fragments fit the path MTU;
  Xray-core pads up to 2,048 and relies on IP fragmentation. `hy2://` links
  with `obfs=gecko` import with Hysteria's default sizes, 512 to 1,200 bytes.
- QUIC: Brutal congestion control and Hysteria's bandwidth exchange.
  Hysteria now reads all of `finalmask.quicParams`, as Xray-core's Hysteria
  dialer does, instead of only `udpHop` and `disableChromeParrot`, so profiles
  with `brutalUp`/`brutalDown` import. The client announces `brutalDown` to the
  server and sends with Brutal at the lower of `brutalUp` and the server's
  announced rate, or with BBR when either is zero. `force-brutal` now works on
  Hysteria and XHTTP H3. `disableGSO` and `brutalDisableLossCompensation` take
  effect, and `disableStatelessReset`, which only Xray servers read, is
  accepted. Conservative and aggressive BBR profiles, and plain `brutal` over
  XHTTP H3, which crashes Xray-core's dialer, are rejected when parsing. The
  vendored `quinn-proto` gains a lost-packet callback for Brutal's loss
  compensation.
- Freedom and proxy carriers no longer dial only the first resolved address
  when `sockopt.happyEyeballs` is off. As with Go's `net.Dialer`, which
  Xray-core uses, the first address family is tried address by address
  within a 16-second budget, and the other family joins after 300 ms or as
  soon as the first fails. A host whose first address is unreachable, such as
  `localhost` served only on IPv4 or a server behind broken IPv6, now
  connects through the next one, as it does with Xray-core.
- SOCKS inbound: like Xray-core's, it now also serves SOCKS 4/4a `CONNECT`
  and HTTP `CONNECT` on the same port, choosing by the first byte, and
  `mixed` is accepted as its alias. Under `password`, SOCKS 4 is refused as
  Xray refuses it, and HTTP needs the same accounts as
  `Proxy-Authorization: Basic` credentials, or gets Xray's
  `407 Proxy Authentication Required`. Plain HTTP forwarding (non-`CONNECT`
  methods) is still answered with `400`, as on the HTTP inbound.
- Xray-core configs with these options now parse instead of failing:
  - routing rules take `localOS`, an array or comma-separated string of Go
    `runtime.GOOS` names (`darwin`, `ios`, `android`, `linux`, `windows`),
    so a shared profile can route differently per platform. Apple platforms
    other than macOS report `ios`, as Go has no tvOS or visionOS value;
  - blackhole `response.type: "custom"` replies with the bytes of
    `customResponseData` (padded standard base64, at most 65,535 bytes), over
    TCP and as one datagram to a UDP flow;
  - Xray's protocol aliases `direct` (freedom), `block` (blackhole) and
    `tunnel` (`dokodemo-door`).
- Sniffing: QUIC reassembles a ClientHello spread over several Initial packets
  and datagrams, as Xray-core does. A Chrome-shaped ClientHello with a
  post-quantum key share fills two datagrams (the fixture is captured from
  Xray-core's ChromeParrot stack), so its server name was not sniffed before
  and such flows ignored domain routing rules. While the ClientHello is
  incomplete, a flow waits at most 200 ms and 32,767 bytes for the rest, then
  forwards every datagram it read, in order. Only the gap-free part of the
  CRYPTO stream is parsed, so a missing piece is never read as part of a name.
  QUIC draft-29 Initials and CONNECTION_CLOSE frames are recognized as well.
- Compatibility reference moved to Xray-core v26.10.31
  (`a4a3dff5b20c2faae567b742c172c7b95e75c083`, Go 1.27.3): CI, interop
  guards, oracle modules, fixtures and the benchmark harness pin it. See the
  [migration record](docs/xray-core-v26.10.31-migration.md).
- VLESS without TLS or VLESS encryption, and Trojan without TLS, now accept
  a server IP address only when it is private (10/8, 172.16/12, 192.168/16,
  fc00::/7), loopback or link-local, as Xray-core v26.10.31 does. Addresses in
  the shared (100.64.0.0/10), benchmarking (198.18.0.0/15), documentation,
  reserved, multicast and unspecified ranges, which v26.10.21 also exempted,
  are now a configuration error, and an imported link to one is refused.
  `geoip:private` routing is unchanged.
- XHTTP: `xhttpSettings.h2Params`, a server option added in v26.10.31, is
  accepted and ignored, like `serverMaxHeaderBytes`. A v26.10.31 server
  accepts `uplinkHTTPMethod: "OPTIONS"`, which the client already sent; a live
  interop test now covers it.
- Freedom `settings.fragment` parses with a deprecation warning pointing at
  `streamSettings.finalmask.tcp`, as Xray-core v26.10.31 prints. Profile
  imports never produce it.
- Xray-core v26.10.31 turns MPTCP off on its listeners because of a Linux
  kernel MPTCP vulnerability. xray-rust never enables MPTCP on its SOCKS,
  HTTP or TPROXY listeners and does not accept `tcpMptcp`.
- Shadowsocks: `xchacha20-poly1305` (AEAD-2017) and the UDP packets of
  `2022-blake3-chacha20-poly1305` now run XChaCha20-Poly1305 as an HChaCha20
  subkey over AWS-LC's ChaCha20-Poly1305 instead of the portable RustCrypto
  AEAD. The wire bytes are unchanged (the draft-irtf-cfrg-xchacha-03 vector,
  the pinned Go fixtures and a differential test against RustCrypto pass),
  and on Apple M6 one 8 KiB record seals and opens at 2,241 instead of
  1,167 MiB/s. Through a SOCKS inbound and a common Xray-core v26.10.21
  server (single-flow full duplex, five rotated runs), `xchacha20-poly1305`
  rose from 644 to 987 MiB/s, from 60% to 92% of the Xray-core client and
  level with `chacha20-poly1305` (1,042 MiB/s); the 0.9.0 measurements had
  recorded 59%.
- TUN: configurable MTU (ABI 1.16, `TUN_MTU`, bit 29). `xray_core_set_tun_mtu`
  takes 1280..=9000 before config load and rejects other values instead of
  clamping; the default stays 1500 on every profile. The Kotlin and Swift
  adapters pass one value to the interface and the core
  (`XrayCore.supportedTunMtu`, `create(..., tunMtu)`, `XrayCore(..., tunMtu:)`,
  `XrayVpnService.startXrayTunnel(..., tunMtu)`, the provider's `tunMtu()`) and
  keep 1500 on a library without the capability. A tun inbound's JSON
  `settings.mtu` now gets a warning: the host, not the config, owns the MTU.
  Previously a host interface above 1500 lost every longer packet silently.
  See [TUN MTU](docs/ffi.md#tun-mtu).
- Android: `XrayVpnService` now sets the interface MTU after `buildTunnel()`,
  so an override's own `setMtu` is replaced by the `tunMtu` of
  `startXrayTunnel` (1500 by default). A host that lowered the MTU in
  `buildTunnel()`, for example to 1400, passes that value as `tunMtu` instead.
- TUN: each TCP socket's receive buffer is `max(32 KiB, 4 × MSS)`, so kernel
  senders, which only send whole segments into the window, do not stall on a
  jumbo MTU. Unchanged up to MTU 8232; at 9000 it adds at most 768 KiB on
  `Mobile`. The TUN packet queues also hold at most `depth × 1500` bytes, so
  a jumbo MTU does not multiply their memory.
- UDP: a datagram larger than its outbound path carries (VLESS UDP, Mux/XUDP
  and Trojan 8192 bytes, native VMess 8094, WireGuard its tunnel MTU less
  28/48, so 1392 at the default 1420) no longer ends the whole flow or, over
  length-prefixed VLESS, reaches the target split in two. It is dropped alone and
  counted in the new `udp_oversize_datagrams` stat (appended to
  `XrayTunStats`, now 592 bytes on 64-bit targets, and to the Kotlin and Swift
  stats), and a TUN host gets an ICMP fragmentation-needed or packet-too-big
  with the path MTU, which senders that set DF (QUIC, PMTU discovery) follow. This already
  affected WireGuard outbounds at the default 1500-byte TUN.
- TUN UDP: when a flow's 256-datagram queue is full, only the new datagram is
  dropped (counted in `udp_channel_dropped_packets`, as before) and the flow
  keeps its outbound, as in Xray-core. A burst used to end the flow, so the
  next datagram opened a new outbound with a fresh handshake.
- Shadowsocks UDP (either family): a datagram too large for Xray's 8192-byte
  UDP buffer once framed (8153 bytes of payload for `aes-128-gcm` and 8142 for
  `2022-blake3-aes-128-gcm` to an IPv4 address), or for one Mux frame over
  Mux, is now dropped alone like on the other UDP paths, counted in
  `udp_oversize_datagrams`, and answered with an ICMP fragmentation-needed or
  packet-too-big on TUN. It used to end the whole UDP flow, so the next
  datagram opened a new association.
- Fake IP: each `Core` starts allocating at a random address of
  `dns.fakeIp.ipv4Pool` and continues sequentially from there, as Xray-core
  starts from the current time within the pool. It always started at the
  pool's first free address, so after a tunnel restart an app still holding an
  old fake IP was routed and dialed as whichever new domain got that address.
- Hysteria UDP: an empty datagram is skipped and the flow stays up. Every
  Hysteria parser, Xray-core's included, drops a message without data. It
  used to end the whole UDP flow, so the next datagram opened a new session.
- Hysteria UDP reassembly follows Xray-core: an unfragmented datagram that
  arrives between the fragments of a larger one is delivered without dropping
  the larger one, and a fragment with a new fragment count starts a new
  packet. Both used to discard the incomplete datagram, and the second one its
  own fragment too.
- WireGuard: opening a TCP connection or UDP flow waits for room in the
  32-command queue it shares with UDP sends, within the 10-second open
  deadline. With more than 32 busy UDP flows a new connection used to fail as
  if the flow limits (16 TCP, 512 UDP) were reached; only those limits fail an
  open now.
- DNS: a bare `"localhost"` or `"fakedns"` string in `dns.servers` (any case)
  is now a configuration error, as the object form already was. Xray's
  system-resolver and FakeDNS clients are not implemented, and these strings
  used to parse as an ordinary UDP resolver on port 53. Explicit URLs such as
  `tcp://localhost` and domains such as `localhost.example` still parse.

## 0.9.0 - 2026-11-01

Published on 2026-11-03 with exact-candidate release evidence and the
owner-accepted limitations in the
[0.9.0 release](https://github.com/aimalygin/xray-rust/releases/tag/v0.9.0).

- Require versioned exact-candidate Apple/Android evidence for 0.9 publication.
  SOCKS, HTTP and classic Shadowsocks AEAD each need every device transition on
  Apple and both Android adapter paths, plus throughput, latency and memory
  comparisons. HTTP relays no UDP, so it must show its UDP probes refused
  rather than carried. Their links join profile import, and Trojan, SS2022 and VMess
  join the legacy regression. Android Wi-Fi/cellular and lock/wake remain not
  tested. v0.8 evidence does not satisfy the gate. See
  [0.9.0 release preparation](docs/v090-release.md).

- Mux (Trojan, Shadowsocks 2022, VMess): a child that reads slower than the
  server sends no longer loses its session. When a child's receive queue was
  full, the shared runtime reset it, so bulk downloads through a slow local
  consumer such as the TUN stack ended after a few hundred KiB while the server
  logged `read/write on closed pipe`. The parent's reader now waits for that
  child to drain, end or be dropped, as Xray-core's Mux client blocks on the
  session pipe. Queues stay bounded; like Xray-core, a stalled child delays its
  siblings' downloads on the same parent until it drains or closes.

- TUN TCP acknowledges client data after handing it to the outbound, so the
  ACK advertises the drained receive window. The stack ran smoltcp's ingress
  and egress in one `Interface::poll` and read the sockets only afterwards:
  the ACK for a full-window burst offered what was left of the 32 KiB window,
  and the reopened window followed on a later loop turn, up to 1 ms later
  (tokio timer resolution). Kernel TCP senders (Android `VpnService`, Linux
  tun, Darwin utun) do not send a partial segment into a window below one MSS,
  so a window-limited upload stalled on every burst. In an emulation of such a
  sender, a single upload through a 1500-byte TUN rose from 94 to 636 MiB/s.

- Add classic Shadowsocks AEAD client support (`aes-128-gcm`, `aes-256-gcm`,
  `chacha20-poly1305`, `xchacha20-poly1305` and Xray's aliases such as
  `chacha20-ietf-poly1305`) to the `shadowsocks` outbound, its TCP and native
  UDP paths, Mux/XUDP and SIP002 `ss://` import. Real subscriptions still carry
  these servers, which were previously rejected. Key derivation, framing,
  chunk sizes and accepted method names follow Xray-core v26.10.21 and are
  checked against vectors generated from it and live against its server;
  `none` and stream ciphers stay rejected, as upstream. Method names are now
  case-insensitive for both Shadowsocks families, as in Xray-core, and an
  unsupported method is reported at `settings.method`. No ABI change: the
  `shadowsocks2022` import format and capability bit cover both families, and
  older libraries reject the new methods with a configuration error.

- XHTTP over HTTP/3 (exact `h3` ALPN) now hops its UDP carrier, accepting the
  `finalmask.udp` udphop mask and the legacy `quicParams.udpHop`, as Xray-core
  does for any UDP transport. Previously the mask failed to parse and the
  legacy form failed when the transport was built. The first Initial already
  uses a hop port; each interval moves the connection to a fresh protected
  socket while QUIC migrates the path, the timer starts with the connection and
  stops with it, and a failed hop keeps the current path. Scheduled hops, for
  Hysteria as well, now always change the port: Xray draws with replacement,
  so with two ports half of its hops stay put. `H3Error::UnsupportedUdpHop` is
  replaced by `InvalidUdpHop` for out-of-range policies. The legacy `udpHop`
  warning points only QUIC carriers at the mask and tells others it has no
  effect.

- Support `mux` on VLESS outbounds, matching Xray-core v26.10.21. VLESS joins
  the bounded shared Mux/XUDP pools of Trojan, Shadowsocks 2022 and VMess on
  raw, WebSocket, HTTPUpgrade, gRPC and XHTTP with TLS or REALITY, with VLESS
  encryption too. UDP follows Xray's outbound handler: `xudpProxyUDP443`, then
  the XUDP pool, then the TCP pool, then VLESS's own UDP command. Profiles that
  enabled Mux on VLESS previously failed to parse. With `xtls-rprx-vision`, as
  on XHTTP, `mux.concurrency` must be negative, because the Xray inbound drops
  a Vision account's Mux connection on its first TCP child; XUDP pooling stays
  available.

- Mobile: cancel in-flight on-demand outbound probes without stopping the core
  (ABI 1.15, `OUTBOUND_PROBE_CANCEL`, bit 28). The existing
  `xray_core_cancel_outbound_probes` is a teardown latch: after it every later
  probe on that core fails, so a host whose user dismissed a health check had
  no way to abort it and probe again later. The new
  `xray_core_cancel_inflight_outbound_probes`, Kotlin
  `XrayCore.cancelOutboundProbes()` and Swift `XrayCore.cancelOutboundProbes()`
  end only the probes already running; they return `RUNTIME_ERROR` with
  `outbound probe cancelled by the host`, and later probes run normally.
  Startup-probe preflights and the teardown latch keep their behaviour (#81).

- Android: expose the live `tcpRemoteWrittenBytes` and `tcpRemoteReadBytes` TUN
  counters that the C ABI and Swift adapter already report, and add
  `XrayTunStats.uplinkBytes` / `downlinkBytes` (TCP plus UDP remote payload).
  Hosts sampling `outboundAccountingSnapshot()` for a traffic meter only saw
  bytes of closed connections. The new constructor parameters default to zero
  and come last, so source callers keep compiling (#81).

- Android: publish the TUN interface contract as `XrayTunInterface` (IPv4
  `10.7.0.1/32`, IPv6 `fd00:7872::1/128`, DNS anchor `198.18.0.1`, MTU 1500)
  and add `VpnService.Builder.applyXrayTunInterface(dnsAnchor)`, so hosts with
  their own `VpnService` stop copying SDK internals. `XrayVpnService` uses the
  same helper; the established interface is unchanged (#81).

- Report live bytes in per-outbound accounting. The accounting snapshot added a
  connection's payload bytes to `uplinkBytes`/`downlinkBytes` only when it
  completed, so a host polling it as a traffic meter saw nothing during a long
  download and then a jump at close. Each outbound now also carries
  `activeUplinkBytes`/`activeDownlinkBytes`: the bytes relayed so far by its
  opening and active connections, read under the same registry lock that moves
  them into the completed totals, so the sum never decreases. The existing
  fields keep their completed-only meaning, `revision` still advances only on
  inventory changes, and schema version 1 gains the fields additively. Swift
  and Kotlin expose them as optional values that are absent with an older
  native library.

- WireGuard resolves destinations with the caller's resolver when no
  `remoteDNS` server is routable through the tunnel. A split `allowedIPs` that
  excluded the configured servers (as in an imported wg-quick profile with
  `DNS` outside `AllowedIPs`) made every domain destination fail with no route,
  reported only as "all configured DNS servers are unavailable". A failed
  tunnel query still never falls back to host DNS. The parser warns at
  `remoteDNS` when no server is routable, and profile import accepts that
  warning, since the profile is what the wg-quick file asked for.

- Shape `fingerprint: "randomizednoalpn"` on the weights Xray-core's preset
  uses: TLS 1.3 with an X25519 key share and no ALPN. It had shared the TLS 1.2
  snapshot of the bare uTLS `hellorandomizednoalpn`, so plain TLS failed against
  TLS-1.3-only servers, and REALITY configs and share links with
  `fp=randomizednoalpn` were rejected although Xray-core dials them. The new
  snapshot leads with the X25519MLKEM768 share, so REALITY v26.10.21 servers
  accept it. `hellorandomizednoalpn` keeps its TLS 1.2 shape.

- Android: `XrayNetworkChangeCoordinator` no longer mistakes a partial initial
  callback burst for a migration. Until the network passed to `start` reports
  or is lost, the control worker reads its current state and offers it as a
  candidate, so another network reporting first neither requests rebind nor
  moves a policy that keeps the previous carrier (#89).
- Android: `XrayNetworkChangeCoordinator` works on API 24-25. Before Android O
  `onAvailable` is not followed by capability or link-property callbacks, so
  networks never became candidates and migrations were silently missed; the
  coordinator now reads a network's current state once in `onAvailable` there.

- Match the routing `geoip:private` set to Xray-core's built-in private set
  (`common/geodata/consts.go`), which the plaintext-server exemption already
  used. The previous nine networks left out `0.0.0.0/8`, `198.18.0.0/15`, the
  TEST-NETs, multicast and broadcast (`224.0.0.0/3`), `::` and `ff00::/8`, so a
  `geoip:private` -> direct rule sent mDNS, SSDP and broadcast traffic through
  the proxy; Xray-core, reading `geoip:private` from any common `geoip.dat`,
  keeps it direct. DNS `expectedIPs`/`unexpectedIPs` still load
  `geoip:private` from `geoip.dat`.

- HTTP profile import refuses a legacy Base64 whole-authority link such as
  `http://<Base64 of user:pass@host:port>` with `Unsupported`. With the default
  port it was imported as a one-label host, so the profile reached no server
  and DNS bootstrap sent the encoded credentials to the carrier resolver.

- Profile import rejects display names containing bidi embeddings, overrides
  or isolates (U+202A..U+202E, U+2066..U+2069), from the link fragment or the
  `name` option. They reorder surrounding text, so a name could display as a
  different profile in system VPN UI (CVE-2021-42574). LRM, RLM and ALM stay
  allowed for right-to-left names.

- Treat an outbound `"proxySettings": null` as absent, as Xray-core does.
  Next to `sockopt.dialerProxy` it was rejected as a combination, and alone it
  was rejected as a non-object, so panel output with explicit null fields
  failed to load.

- `sockopt.dialerProxy` chains no longer depend on outbound order. An outbound
  that chains to a freedom fragment handler gains its mask; listed before an
  outbound that chains through it, it was then mistaken for a fragment handler
  itself and rejected. Xray-core resolves the tags at dial time, so both orders
  now parse to the same configuration.

- Grow gRPC stream receive windows with the link, as grpc-go's BDP estimator
  does under Xray's default `grpcSettings`. Every stream kept HTTP/2's
  65,535-byte window, which capped a flow's download at one window per round
  trip. Windows now start there and double while a sample fills two thirds of
  them, up to 16 MiB, or 1 MiB with the mobile and low-memory profiles; any
  configured `initialWindowsSize` still pins them, as in grpc-go, and the
  opening burst is unchanged. Samples start as DATA arrives, as grpc-go's
  do, so grpc-go's server never counts a BDP ping toward its
  `too_many_pings` limit. At an added 113 ms, gRPC downloads rose from 4.4 to
  124.9 Mbit/s under a 150 Mbit/s limit (Go 124.6) and from 4.4 to 187.6
  without one (Go 183.8). On loopback one download runs 2.2 times as fast and
  its larger window raises its peak footprint from 3.1 to 6.9 MiB.
- Return XHTTP H2 stream credit once a sixteenth of the window has been
  read, instead of after about a third of it, through a vendored h2 option.
  Without a rate limit at an added 113 ms, XHTTP H2 downloads rose from 181.5
  to 261.9 Mbit/s (Go 253.0). Go's client returns credit every 4 KiB; a
  WINDOW_UPDATE for every read cost a fast local download 16% of its speed.
  On loopback a single download now runs about 2% below the previous policy,
  and a duplex transfer peaks at 7.6 MiB instead of 6.0.
- Let a new XHTTP H2 connection carry 100 streams before the server's
  SETTINGS arrive, as Go's client assumes, instead of one. A packet-up flow's
  first upload found the connection full while its download held the only
  stream and dialed a second connection: a TLS round trip before the first
  byte, and twice the connections per flow. At an added 113 ms such a flow now
  reaches its first byte in 239 ms instead of 362 (Go 241) on two connections
  per warmup and download instead of four, as Go does.
- With the mobile and low-memory profiles, open XHTTP H2 streams at 1 MiB and
  grow them to Go's 4 MiB only for a reader that keeps up, so a stalled
  download pins a quarter of the memory. A configured window stays fixed.
  With the mobile profile, eight XHTTP H2 downloads whose readers stall
  through TUN fell from a 61.5 MiB to a 19.2 MiB peak footprint at the same
  speed, for about 3% more CPU.
- Auto-tune XHTTP H3 receive windows as Xray's quic-go does, from 2 MiB per
  stream and 3 MiB per connection up to 6 MiB and 15 MiB or the configured
  maxima, which were rejected before. The mobile profiles keep the initial
  windows fixed.
- Send XHTTP H3 datagrams on a connected UDP socket on macOS, as Hysteria
  already did: an unconnected socket looks up the route for every datagram.
  In one profiled run of eight SOCKS uploads, throughput rose from 281 to
  372 MiB/s and client CPU per MiB fell from 6.3 to 3.4 ms. Eight uploads
  through TUN, which the client now feeds faster than a local server drains,
  hold more in their QUIC buffers: a 31.9 MiB peak footprint instead of 9.6,
  for 37% more throughput.
- Share one QUIC send budget between XHTTP H3 uploads. Each XHTTP H3 request
  owns a QUIC connection, and every connection kept a send window of at
  least 2 MiB, so 32 uploads to a local Xray-core server that drained slower
  than they wrote held 71 MiB of a 95 MiB heap in quinn's send buffers.
  While several connections upload, each now keeps its share of 16 MiB,
  between 128 KiB and 2 MiB, and grows with its congestion window only to
  its share of 10 MB; up to eight uploads keep the 2 MiB they had. With the
  mobile and low-memory profiles they share 4 MiB and never grow past it.
  Against Xray-core v26.10.21, 32 uploads now peak at 87.7 instead of
  162.1 MiB RSS and 32 duplex transfers at 78.2 instead of 140.6, at the
  same throughput and CPU per byte; a single upload peaks 0.2 MiB higher.
  An 8 MiB budget took 32 uploads to 53 MiB but cost eight uploads 2–4% more
  CPU per byte; see the [2026-10-30 report](docs/benchmarks/results/2026-10-30-xhttp-h3-send-budget/README.md).
- Give each XHTTP H3 and DoQ endpoint a receive buffer for four datagrams,
  two with the mobile and low-memory profiles, through a vendored quinn
  option. On Linux and Android quinn reserved room for 32 datagrams of 64 GRO
  segments, 2.9 MiB, in every endpoint, and every XHTTP H3 request owns one:
  32 downloads from Xray-core v26.10.21 kept 43 MiB of these buffers
  resident, and glibc's `calloc` zeroes a reused one in full. In a Linux
  container 32 downloads, duplex transfers and uploads now peak at 114.6,
  131.9 and 42.3 MiB RSS instead of 154.3, 183.9 and 73.4, at the same
  throughput and CPU per byte. GRO stays on: without it downloads lost a
  quarter of their throughput. macOS and Hysteria are unchanged; see the
  [2026-10-30 receive-buffer report](docs/benchmarks/results/2026-10-30-xhttp-h3-receive-batch/README.md).
- Stop h3 from buffering XHTTP H3 downloads outside QUIC flow control,
  through a vendored h3 0.0.8. While a download's stream stayed full, h3 read
  one more QUIC chunk than it handed out for every DATA frame, and those
  chunks no longer counted against the receive window: in 32 downloads from
  Xray-core v26.10.21 in a Linux container they reached about 20 MiB in six
  seconds and 46 MiB in 28, and a server of 700-byte frames got 4.1 MiB ahead
  of a reader that had taken 1 MiB. h3 now decodes buffered frames before
  reading, as upstream's unreleased fix does, and reads during a DATA frame
  only while part of it is missing. 32 downloads now peak at 95.8 MiB RSS
  instead of 112.5, and four times as long a transfer at 103.9 instead of
  140.7, with 4–7% more throughput and less CPU per byte. Most of the rest is
  data waiting in the 32 full 2 MiB stream windows; see the
  [2026-10-31 report](docs/benchmarks/results/2026-10-31-xhttp-h3-download-memory/README.md).
  On macOS, where readers keep up, the XHTTP H3 cases are unchanged
  ([macOS re-check](docs/benchmarks/results/2026-10-31-xhttp-h3-macos-recheck/README.md)).
- Share one QUIC receive budget between concurrent XHTTP H3 downloads, and
  hold a download to it only while its reader falls behind. Every XHTTP H3
  request owns a QUIC connection, and a reader slower than its server keeps
  the whole 2 MiB stream window full: 32 downloads from Xray-core v26.10.21
  in a Linux container held 57 MiB that way. A download whose reader has not
  found its stream empty for four 64 KiB samples and two round trips now
  grants at most its share of 16 MiB, or 4 MiB with the mobile and
  low-memory profiles, split between the connections that downloaded in the
  last one to two seconds. It never grants less than 128 KiB or than its
  reader took in those round trips. A lone download keeps its full auto-tuned
  window, and the 2 MiB handshake windows are unchanged. 32 downloads now
  peak at 50.0 instead of 96.7 MiB RSS, 32 duplex transfers at 63.6 instead
  of 110.6, and with the mobile profile 32 downloads at 43.5 instead of 96.3,
  at equal or higher throughput. One- and eight-flow cases, the macOS
  collector's `xhttp-h3` cases and eight downloads over 54 and 114 ms round
  trips stay within run-to-run spread; holding every download to its share
  would have cut those eight downloads at 54 ms from 3.5 to 1.4 Gbit/s.
  Vendored quinn-proto's `set_stream_receive_window` now also lowers a
  window, without withdrawing credit already sent; see the
  [2026-10-31 receive-budget report](docs/benchmarks/results/2026-10-31-xhttp-h3-receive-budget/README.md).
- Benchmarks: the issue #28 runner compares gRPC and the time to first byte,
  and the migration collector can pin a Go-verified reference by SHA-256.
  `scripts/run-migration-campaign.py` runs a whole before/after campaign: it
  waits for a quiet machine before every attempt, retries blocks that only
  external load rejected, and resumes after the last attempt. The publisher
  takes `--pin` and `--label` for comparisons other than the migration; the
  [2026-10-30 report](docs/benchmarks/results/2026-10-30-perf-branch/README.md)
  compares this branch with `main`, and the
  [2026-10-30 three-engine group](docs/benchmarks/results/2026-10-30-v26.10.21-three-engine/README.md)
  compares it with Xray-core v26.10.21 and sing-box v1.14.4. `xray-bench
  chart --omit-sing-box-1000-flows` leaves out a sing-box 1,000-flow series
  that did not complete, as `--omit-sing-box-reality` does for REALITY.

- Bound the bytes each TUN TCP flow can queue toward its outbound: 512 KiB on
  desktop, 256 KiB with the mobile profiles and 128 KiB with `low-memory`. The
  queue was bounded only by message count, which allowed up to 8 MiB per flow
  (4 MiB on mobile), and its copy buffer grew past its cap. With a slow
  outbound, eight XHTTP packet-up uploads through TUN reached a 92 MiB
  footprint on desktop and 63 MiB on mobile; they now stay near 35 and 33 MiB
  at the same speed, and duplex transfers fall from 111 to 42 MiB. Data beyond
  the limit waits in the TCP window, so applications see ordinary
  backpressure. Such paced uploads cost 7–9% more client CPU on desktop and
  about 4.5% with the mobile profile; faster outbounds measured no change.
- Mask WebSocket client frames without a system call per frame: mask keys come
  from the thread-local ChaCha CSPRNG instead of `getentropy` for every 4 KiB
  frame, and masking runs eight bytes at a time. Keys stay fresh and
  unpredictable per frame, and the wire shape is unchanged. Client CPU for
  WebSocket uploads fell by 53–59% and for duplex transfers by 24%.
- Copy XHTTP H2 response frames that wait for a slow reader out of h2's shared
  read buffer, which each queued frame otherwise pinned at roughly twice its
  size. Eight stalled XHTTP H2 downloads through TUN fell from a 65 MiB to a
  44 MiB footprint, at about 4% more CPU for the copies. Flow control is
  unchanged: credit still returns only as the reader consumes data. Readers
  also take several frames per read, which lowered CPU on fast SOCKS
  transfers.
- Start XHTTP H3 connections with a 2 MiB QUIC send window that grows with the
  congestion window up to 10 MB, as Hysteria already did, instead of quinn's
  fixed 10 MB. Each XHTTP H3 request has its own connection, so a slow uplink
  could otherwise buffer 10 MB per upload.
- Benchmarks: build comparison binaries with `scripts/build-isolated-release.py`
  (the collector now requires its provenance record), report the exact peak
  physical footprint, and drive TUN TCP echo by readiness instead of 1 ms
  sleeps. The v26.10.21 migration report gains an erratum: its "before" client
  was a mixed build, and the flagged regressions did not reproduce.

- Bound outbound UDP opens by the outbound level's `handshake` policy (10 s by
  default) on the SOCKS, TPROXY and TUN inbounds, as TCP opens already were.
  Through a `socks` outbound, or Trojan, VMess or VLESS over TLS or REALITY, a
  server that accepted the connection and then stayed silent kept the UDP flow
  opening indefinitely; on SOCKS and TPROXY each such flow also held one of the
  64 shared pending-open permits, so a stalled upstream could block new UDP
  flows. The open now fails at the deadline and the next datagram retries.
  Hysteria and WireGuard are bounded by the policy as well as by their fixed
  10 s client deadline; DNS upstream exchanges keep their attempt deadlines.
  Xray-core sets the same deadline on its SOCKS client handshake. A `handshake`
  of 0 leaves UDP opens unbounded, as Xray-core's WireGuard client treats it,
  instead of failing every open on its first poll.

- Update the development compatibility reference to Xray-core v26.10.21 / Go 1.27.3.
- Restrict the REALITY `random` and `randomized` pools to the four profiles
  with the X25519MLKEM768 key share that v26.10.21 servers require. REALITY
  fingerprints without that share, such as `ios`, `edge` and `qq`, still parse
  and dial, since older servers accept them, but now produce a warning. Verify
  ML-DSA65 and Vision against the new reference.
- Add `sockopt.dialerProxy` chaining and the bounded Finalmask UDP-hop form;
  retain legacy spellings with migration diagnostics and update profile import.
- Resolve WireGuard destination names through tunnel-owned `remoteDNS` with TTL
  caching and TCP fallback, keeping peer bootstrap separate.
- Add HTTPUpgrade WebSocket key/version headers and QUIC v2 Initial sniffing.
  QUIC transport remains v1, with an explicit native-TLS/ChromeParrot limitation.

- Update webpki-roots to 1.0.11, removing the emSign C1 and C3 trust anchors
  whose issuing chains include compromised intermediate certificates.

- Update the zstd dependency family to patched releases, fixing the
  abandoned-stream data leak and decompression memory-safety advisories
  reported by RustSec without changing TLS certificate-compression settings.

- Honour `"udp": false` on the SOCKS inbound. Previously the flag was only
  type-checked and `UDP ASSOCIATE` was relayed anyway. Like Xray-core, the
  request now gets `REP = 0x07` (command not supported) with a `0.0.0.0:0`
  bind address, after login under `password`; no relay socket is created,
  nothing is dialed and the control connection is closed. `CONNECT` is
  unaffected. An absent `udp` still enables `UDP ASSOCIATE`, unlike Xray-core,
  which treats it as `false`; this is an open compatibility question. In the
  Rust model, `InboundProtocol::Socks` now carries `SocksInboundSettings`
  (`auth` and `udp`), whose default keeps UDP enabled.

- Android: share snapshot/enum decoding and VLESS parameter validation without
  changing their accepted values or errors. VPN session shutdown retains later
  cleanup failures as suppressed exceptions on the original error; descriptor
  ownership, shutdown order, and public SDK/FFI contracts are unchanged (#81).

- Mobile: prepare SOCKS outbound server addresses before installing Android VPN
  or Apple Network Extension settings, in both flat and legacy `servers` forms.
  Pin all resolved A/AAAA candidates in `dns.hosts`, preserve credentials and TLS
  metadata, and reject tunnel-owned carrier addresses. Apple also excludes every
  SOCKS carrier candidate from tunnel routes; destination domains still resolve
  at the SOCKS proxy.

- Android: run the reference `XrayVpnService` startup probe after DNS
  bootstrap and before `Builder.establish()`, on a separate unstarted core
  without a TUN fd. A failed, timed-out or cancelled probe leaves routes and
  DNS untouched, and a successful one is not repeated by the data-path core.
  Kotlin adds `XrayCore.preflightStartupProbe()` and the
  `StartupProbePreflight` capability over the existing ABI 1.12 entry point;
  `stopXrayTunnel()` and `XrayCore.stop()`/`close()` cancel a pending
  preflight. This ports the Apple fix for #69 from #70.

- Android: the reference `XrayVpnService` marks its VPN as not metered on
  Android 10+, `XrayCore.ffiInfo()` reads the native version and capabilities
  once per process, and `XrayCore.stats()` checks the native value count.

- Expose the geodata search directory in the Android adapter:
  `XrayCore.create(geodataSearchDirectory = …, geodataSearchPolicy = …)` and an
  overridable `XrayVpnService.geodataSearchDirectory()`. The policy defaults to
  `Exclusive` because the core's process-default directories are meaningless in
  an Android app. Routing replacement reuses the same directory, and the
  reference service passes it to both the startup-probe preflight core and the
  data-path core. Document how
  to install geodata under `noBackupFilesDir` and correct the claim that
  `geoip:private` never needs `geoip.dat`: DNS IP rules read it from the file.

- Add RFC 1929 username/password authentication to the SOCKS inbound
  (`"auth": "password"` with `accounts`). Password-protected UDP associations
  accept datagrams only from the declared client endpoint and refuse requests
  that leave the port unset, such as `0.0.0.0:0`, and
  `accounts` under `noauth` are now rejected instead of ignored (#78).
- Parse the Xray `socks` outbound in its flat and legacy `servers` forms, with
  optional RFC 1929 `user`/`pass` credentials over raw/tcp with none or TLS
  security. Mixed forms, more than one server or user, a lone `user` or `pass`,
  empty credentials, a zero port, enabled Mux, other networks and REALITY fail
  closed. Without TLS the credentials travel in cleartext.
- Carry UDP through the `socks` outbound with `UDP ASSOCIATE`. Unlike Xray,
  which always declares `0.0.0.0:0`, the request declares the relay socket's
  real port, so servers that admit only the declared client endpoint, such as
  a password-protected xray-rust SOCKS inbound, accept it. The association
  ends when the server closes the control connection, malformed or fragmented
  relay datagrams are dropped instead of ending it, and an oversized datagram
  is an error rather than an empty datagram. The datagrams use a protected
  plain UDP socket; TLS covers only the control connection.
  Unspecified relay addresses use the actual TCP peer after Happy Eyeballs,
  and IPv4-mapped proxy literals select IPv4 for both sockets. Pinned Xray-core
  interop covers UDP, TLS control, IPv4/IPv6/domain targets, and TUN UDP/DNS;
  the password-inbound restriction on undeclared UDP ports remains in force.

- Add the Xray `http` outbound: HTTP/1.1 `CONNECT` with optional Basic
  credentials, in the flat and legacy `servers` forms, over raw/tcp with none
  or TLS security. TLS offers only `http/1.1`, also under a uTLS fingerprint,
  and only status 200 opens the tunnel, as in Xray. The request matches the
  Go client's, masquerade headers included. The response head is limited to
  16 KiB and tunnel bytes that arrive with it are kept, where Xray loses them.
  Custom `headers`, HTTP/2, UDP, Mux, a lone `pass`, an empty `user` or one
  containing `:`, other networks and REALITY fail closed; without TLS the
  credentials travel in cleartext. Android and Apple prepare the proxy host
  before VPN setup like a SOCKS server's (#79).

- Fix false checksum failures in Gradle provenance verification after a partial
  download is retried. Verify completed temporary files against both canonical
  sidecars and the existing SHA-256 locks.

- Update Tokio to 1.53.3, ctutils to 0.4.4, rustls-webpki to 0.103.16 and
  webpki-roots to 1.0.10 to resolve the RustSec advisories tracked in #83;
  replace the yanked der 0.8.0 with 0.8.1.
- Register TUN and benchmark descriptors with Tokio's new API using private
  close-on-exec duplicates. Async readiness owns its descriptor for its entire
  lifetime, while the caller's original BORROWED/OWNED close policy is preserved.

## 0.8.1 - 2026-10-18

Release candidate preparation; publication and exact-candidate release
qualification are pending.

- Run the Apple startup probe after DNS bootstrap and before installing tunnel
  routes and DNS. A failed, timed-out or cancelled probe leaves network settings
  untouched; a successful preflight is not repeated when the data-path core
  starts. This fixes application connectivity failures during VPN startup (#70).
- Add C ABI 1.12, `STARTUP_PROBE_PREFLIGHT` and
  `xray_core_preflight_startup_probe`, with the matching Swift adapter. Existing
  `xray_core_start` probe behavior and protocol/configuration formats are
  unchanged. The updated Apple provider requires the matching native library
  when startup probes are enabled.
- Update Tokio to 1.53.2, aws-lc-rs to 1.18.1, zeroize to 1.9.1, uuid to 1.28.0,
  zstd to 0.14.2, async-trait to 0.1.92, aho-corasick to 1.1.5 and thiserror to
  2.0.21, together with their resolved transitive dependencies.
- Update the core Android build to AGP 9.4.1, Gradle 9.8.1 and built-in Kotlin
  2.4.21, with verified dependency metadata and unchanged minimum API/compile SDK.
- Fix UDP loopback port collisions in the device-test fixtures (#60) and add
  direct-target WireGuard fixture coverage (#61). These are test-environment
  changes, not client runtime fixes. Restore scheduled interoperability checks
  and update CI artifact actions.
- Preserve the published 0.8.0 evidence and the subsequent Android, iPhone and
  Apple TV reports with their original source/binary identities. They do not
  establish a fresh full-device or calibrated performance pass for 0.8.1.

## 0.8.0 - 2026-10-11

Stable release preparation; publication status is tracked in [the promotion record](docs/v08-stable-promotion.md).

- Fix `xtls-rprx-vision` direct mode over plain TLS on the raw transport.
  Direct reads and writes now use the connection beneath the TLS session, as
  they already did beneath REALITY and as Xray-core does, instead of staying
  inside the session. Previously an inner TLS session carried through
  VLESS + TLS + Vision to Xray-core failed with EOF right after its handshake.
  Local Xray-core interop now carries a real inner TLS session through TLS
  Vision as well as REALITY Vision, including a bulk round in each direction.
- Add an Xray-compatible `blackhole` outbound so profiles that route ads, QUIC
  or other denied traffic to `block` load and keep blocking it. `none` closes
  TCP after the inbound acknowledgement and `http` first sends Xray's fixed
  403 reply. A UDP flow is dispatched once, gets the `http` reply once, and
  then discards its datagrams until it is idle. Nothing is dialed and no
  socket is opened. Unknown response types and blackhole proxy chains fail
  closed.
- Close TUN TCP flows whose remote closes before the client's handshake ACK
  without waiting for another client segment.
- Added a capability-gated on-demand outbound probe in C ABI 1.9 and the
  Swift/Kotlin adapters. A host heartbeat can send one bounded HTTP(S) probe
  through a leaf outbound of a running core, selected by tag or the default
  outbound, and receive its delay or a typed failure matching the health
  snapshot categories. Invalid URLs, timeouts outside 1 to 60000 ms, and
  unknown tags are rejected before any network activity; results do not change
  health snapshots or selector state, and diagnostics stay redacted. Lifecycle
  calls cancel probes before draining shared calls, so stop/close do not wait
  for a 60-second probe timeout. Swift rejects embedded NUL before the C bridge.
  The probe uses bit 22, reserving ABI 1.8 and bits 19–21 for v0.8 clients.

- Add Trojan, Shadowsocks 2022 and VMess AEAD client outbounds for SOCKS,
  HTTP, TUN and routed DNS, with shared protected carriers and bounded Mux/XUDP.
  SS2022 supports all three methods and AES identity chains; VMess supports
  AES/ChaCha/auto and authenticated-length/termination options. Legacy
  Shadowsocks AEAD-2017 and nonzero VMess alterId remain excluded.
- Add shared profile imports, capability bits and Swift/Kotlin integration
  through additive C ABI 1.11. Retain Xray-core v26.7.28 as the compatibility
  reference and document transport, nonce, session and recovery limits.
- Add independent-server and carrier matrices, wire oracles, fuzz coverage
  and a separate v0.8 release-evidence gate. Historical physical results keep their original build identities; current
  release decisions and limitations are recorded separately.
- Reduce VMess record I/O and crypto overhead with bounded batching and
  read-ahead, preserving authenticated delivery, plaintext erasure and UDP
  boundaries. Admit at most two sustained raw-TCP ChaCha duplex relays to an
  additional task per core; AES retains the combined relay. Record the CPU,
  throughput, memory and latency tradeoffs against pinned Xray and sing-box.
- Wait for inbound owners and admitted VMess relay children during Core.stop.
- Expose existing Hysteria/WireGuard rebind through Android adapters and add
  configurable Hysteria stream budgets through C ABI 1.10. Defaults remain 64 TCP/32 UDP streams
  per session; host-selected limits remain bounded and do not add QUIC sessions.
- Add opt-in TUN flow admission through C ABI 1.11 and Swift/Kotlin callbacks,
  including an Android 10+ UID allowlist helper. Admission runs before upstream
  TCP/UDP/DNS handling with bounded workers/queues and an explicit timeout
  policy. Unknown Android owners are denied by the strict helper.
- Support bounded Hysteria Salamander and automatic port hopping with protected
  socket replacement, retaining the authenticated session and stream leases.
- Support first-ClientHello fragmentation for TCP TLS/REALITY in FinalMask and
  dedicated freedom `dialerProxy` profiles. Preserve handshake authentication
  and Vision direct mode; delay/count/memory bounds and unsupported combinations
  fail explicitly. UDP noise supports bounded FinalMask preludes on Hysteria2 and XHTTP H3, including Salamander ordering and idle reset. Linux TPROXY adds transparent IPv4/IPv6 TCP/UDP via dokodemo-door with shared routing and bounded flows.

- Avoid an unnecessary Apple initial-path rebind while preserving real network
  changes and recovery. Absorb Hysteria UDP receive bursts with a bounded
  16-packet queue; the shared 1 MiB payload budget is unchanged.
- Preserve the owner's release-specific deferral of further iPhone Hysteria
  startup-failure investigation and the unconfirmed 5% performance gate.
  Failures remain recorded; no zero-regression or reliability guarantee is made.

## 0.7.0 - 2026-09-27

Stable source release. Canonical SDK packages and their publication status are
listed in [xray-rust-mobile releases](https://github.com/aimalygin/xray-rust-mobile/releases).

- Add Hysteria 2 and standard WireGuard client outbounds for SOCKS, HTTP,
  TUN and routed DNS, with bounded TCP/UDP resources and independent native
  server interoperability checks. WireGuard supports up to eight peers,
  IPv4/IPv6, PSKs and authenticated peer isolation.
- Add protected carrier rebinding and bounded mobile network-change recovery.
  Preserve active WireGuard sessions and keep TUN download/cancellation
  responsive while an upload is blocked.
- Forward client TCP FIN through TUN after draining buffered upload, preserving
  server replies after half-close and releasing naturally closed connections.
- Allow up to 512 WireGuard UDP sessions, allocated on demand, so short requests
  using fresh source ports do not exhaust the old 16-session budget before
  TUN idle cleanup. Retain bounded queues and verify budget reclamation.
- Reduce shared async setup allocations, bound packet-protocol TUN upload
  queues, reuse WireGuard TCP receive storage and improve QUIC ACK handling.
  The CLI defaults to two Tokio workers and preserves the explicit override.
  Improve XHTTP/H3 receive batching without waiting for future data.
- Expose capability discovery, shared profile import and network-change
  notifications through the additive C ABI 1.7 and matching Swift/Kotlin APIs.
- Retain the pinned Xray-core v26.7.28 compatibility target. Supported options
  and bounds are documented; this release does not claim full upstream parity.
- Defer the higher XHTTP/H2 TUN RSS to a future version by owner decision.
  Separate Hysteria2 latency/short WAN duplex gaps remain documented; complete
  performance parity has not been established. See [performance evidence](docs/v07-performance.md).
- Preserve device/performance measurements of clean candidate `3533166` and
  validate stable promotion as version/documentation/evidence tooling only.
  Runtime, dependencies, ABI and build inputs must remain unchanged.
- Record two explicit owner decisions: Android cellular handover was not tested;
  the investigated rare Android WireGuard timeout case is accepted for 0.7.
  Original failures remain visible; no root-cause fix or general reliability
  allowance is claimed. See [stable evidence](docs/v07-stable-promotion.md).
- Require versioned exact-candidate Apple/Android evidence for 0.7 publication.
  New checks include both protocols, both Android adapter paths, recovery and
  legacy regression coverage; old v0.6 evidence remains independently validated.

- Add shared Rust import for Hysteria2 links and WireGuard configuration files,
  exposed through C ABI 1.5 and equivalent Swift/Kotlin SDK APIs. Advertise
  protocol/import capabilities and validate bounded input with redacted errors.
  Preserve WireGuard peers, PSKs and split routes; require explicit real DNS.
- Prepare Hysteria 2 and all WireGuard peer endpoint DNS before mobile tunnel
  setup on Apple and Android, preserving profile addresses and credentials.
  Apple adds outer-carrier route exclusions; Android keeps socket protection.
- Reject FakeDNS-only mobile routes that require real destination DNS through
  WireGuard or Freedom, including balancer candidates and fallbacks. Preserve
  VLESS/Hysteria remote resolution and IP-only split routes.

## 0.6.1 - 2026-09-09

- Promotes the tested `0.6.1-rc.1` implementation to stable, including the
  4 MiB XHTTP/H2 stream receive window and bounded TUN download prefetch.
- Runtime code, Swift/Kotlin adapters, public C ABI, compiler settings and
  external dependency versions and source identities are unchanged from RC1.
  Only workspace version metadata, the generated contract's `coreVersion`
  and release documentation change.
- Retains the original RC1 device and performance evidence with its measured
  commit/tree identity. Stable builds and automated release gates run in
  GitHub Actions; no new local tests, benchmarks or device campaigns are
  claimed. See [stable promotion](docs/v061-stable-promotion.md).

## 0.6.1-rc.1 - 2026-09-09

- Add optional `xhttpSettings.h2StreamReceiveWindow` (integer bytes,
  65,535–16,777,216). Absent/null keeps the 4 MiB default; connection credit
  remains 16 MiB. Support aliases, `extra` and independently configured
  download carriers. Other transports and POST pacing retain their defaults.

- Raise XHTTP/H2 stream receive credit to 4 MiB to remove the 64 KiB
  single-download bottleneck on high-RTT paths (issue #28), retaining the
  16 MiB connection window. Add delayed-path, partial-read, stalled-stream
  and cancellation regressions; document the increased per-stream buffering
  allowance and related transport limits in the
  [window audit](docs/transport-window-audit.md).
- Prevent a stalled TUN TCP download from blocking neighboring TCP, UDP and
  control events. Bound remote prefetch to 256 KiB per flow, preserve DNS frame
  and FIN ordering, and keep upload and host cancellation responsive while
  waiting for download space. Batch immediately ready reads without waiting
  for more data. Add deterministic and runtime regressions;
  record the repeated [iPhone validation](docs/issue28-tun-validation.md).

## 0.6.0 - 2026-09-08

- Promotes the completed v0.6 RC scope: bounded VLESS 1-RTT/0-RTT encryption,
  lazy `IPOnDemand` routing, independent XHTTP downloads, mobile projection,
  and supported-configuration schema and CLI tooling.
- Preserves the RC runtime, dependencies, adapters and C ABI. Only version
  metadata, release verification tooling and documentation change; a blocking
  promotion check verifies that boundary against the published RC commit.
- The owner confirmed RC profile import, connect, disconnect and reconnect in
  a real application on 2026-09-08. This is an owner report, separate from CI
  and the archived bounded iPhone 13 / Samsung device campaigns.
- Accepts the published RC device and performance evidence with its original
  commit/tree identity. Long device soak campaigns are removed from the
  current release checklist at the owner's request and are not claimed.
  Final automated builds and release gates run on the stable source revision.
- See [stable promotion](docs/v06-stable-promotion.md) for provenance,
  publication steps and the exact verification boundary.

## 0.6.0-rc.1 - 2026-09-05

- Published the frozen source candidate and matching mobile SDK after the
  exact-commit CI, performance and bounded physical-device gates passed.
  [Release evidence](docs/v06-release-evidence.md#published-v060-rc1) records
  source provenance, published artifacts and coverage limits. The date above
  identifies the candidate freeze; publication completed on 2026-09-08 UTC.
  Long soak tests were omitted by owner decision and are not claimed.
- Added the generated supported-configuration contract, exact parser-backed
  `config check` with JSON reports/stdin/resource directories, and canonical
  `config example` exports. Parser and tooling share recognized field sets;
  CI guards fixture parity, contract freshness and CLI behavior.
- Extracted DNS and stream/security parsing along existing ownership boundaries
  without changing config acceptance or the C ABI.

- Added bounded XHTTP `downloadSettings` for packet-up/stream-up: independently
  addressed and protected HTTP/1.1, HTTP/2, HTTP/3 or REALITY download carriers,
  separate pools, shared session identity and cancellation. Recursive stacks,
  security downgrades, stream-one and chaining combinations fail closed.
- Extracted XHTTP config normalization and core carrier compilation, added a
  pinned configuration/application oracle and download lifecycle regressions.

- Started `0.6.0-dev.0` development against the retained, exact Xray-core
  `v26.7.28` contract. Published `v0.5.0` core/mobile artifacts remain pinned.
- Added canonical routing `IPOnDemand` with ordered lazy DNS, all-address
  matching, a fail-closed 256-candidate work limit, shared managed cache and
  cancellation, and one atomic policy revision per selection. A common
  23-case Go/Rust oracle checks compatibility with the pinned reference.
- Added `ipOnDemand` to schema-1 routing snapshots and both Swift/Kotlin
  decoders without changing C ABI symbols or layouts. Extracted routing
  parsing and evaluation from the larger config/outbound modules.
- Added bounded VLESS `mlkem768x25519plus` 1-RTT/0-RTT,
  `native`/`xorpub`/`random`, one-to-eight mixed X25519/ML-KEM-768 relay keys,
  configurable padding, raw/WS/HTTPUpgrade/gRPC/XHTTP carriers, and optional
  Vision. Vision Direct retains outer security/carriers and random header
  masking. TCP, UDP, and XUDP use the shared encryption boundary.
- Replaced the Rust `VlessUser.encryption` string with typed
  `VlessEncryption`, extracted VLESS parsing, and redacted crypto config/wire
  diagnostics. The public plaintext-server guard follows the first selected
  user. Added pinned Go primitive/live interop checks, cancellation/replay/
  corruption coverage, and a narrowly patched BLAKE3 byte-context API. Swift
  and Kotlin import errors redact key-bearing encryption values.
- Added equivalent Swift/Kotlin bounded share-link import with common Rust
  validation/projection fixtures. Reject malformed ML-KEM coefficients before
  dialing. Added dedicated handshake/record fuzz drivers and full pinned Xray
  none/TLS/REALITY interoperability with a local cover origin.
- Added a memory-only 0-RTT ticket cache that publishes after authenticated
  padding, invalidates on failed/cancelled resumption, and never automatically
  retries early data. The exact Go oracle distinguishes real resumed handshakes
  and covers mixed relay chains, configured padding, expiry, and cold recovery.
- Expanded encrypted full-Xray interop to 540 application flows across 204
  profiles, including inner TLS/Vision Direct, both gRPC encodings, XHTTP H1/H2/H3,
  mixed keys, session reuse, UDP and UDP/443. Swift/Kotlin encrypted raw/XHTTP
  share links preserve both Vision flows, with shared projection fixtures.

## 0.5.0 - 2026-09-03

- Promoted `v0.5.0-rc.1` to the stable channel after the complete automated
  release matrix passed, including pinned Xray-core interoperability,
  ASan/Miri/Loom hardening, bounded fuzzing, controlled-loss transport tests,
  exact-revision performance budgets, Apple builds, and the four-ABI Android
  AAR.
- Accepted the completed physical Apple H2/REALITY and memory rehearsals plus
  the Android H2/H3/REALITY, transition, recovery, memory, and cancellation
  rehearsals as the device evidence for this release. The previously planned
  clean six-hour Apple and Android campaigns were not run and are not claimed
  by this release.
- Ships the RC1 implementation unchanged apart from stable version and
  documentation metadata: managed encrypted DNS and caching, health-aware
  selectors, validated TCP chaining, connection management, structured TUN
  diagnostics, and atomic routing-policy replacement remain the supported
  `v0.5` scope.

## 0.5.0-rc.1 - 2026-09-02

- Added blocking v0.5 host-hardening release gates: eight one-minute ASan fuzz
  campaigns now include SOCKS/HTTP inbound parsing, QUIC Initial sniffing,
  XHTTP framing, and TUN queues; selected library/FFI tests run under ASan and
  Miri; and Loom exhaustively models atomic routing-policy publication.
- Added a pinned-Xray Linux `tc netem` RC gate covering full-duplex WebSocket,
  HTTPUpgrade, gRPC, and XHTTP H1/H2/H3 plus two-minute held-open H2/H3
  `stream-one` sessions under controlled delay, jitter, and packet loss.
- Completed the focused v0.5 credential-boundary review. Config and wire debug
  output now redact VLESS UUIDs and REALITY short IDs, FFI error allocations
  are cleared before release, and QUIC Initial derived secrets and keys have
  bounded zeroizing lifetimes. The documented residual lifetime of credentials
  required by active VLESS/JSON state is not presented as an independent
  security audit.
- Added capability-gated routing-policy hot replacement in C ABI 1.4 and the
  Swift/Kotlin adapters. Hosts can compile a scoped `routing` JSON document,
  including `geosite`/`geoip` matchers from the handle's configured geodata
  generation, and atomically publish it for new flows while existing flows,
  outbound topology, and shared transport pools remain untouched. Invalid
  outbound/balancer references or topology changes retain the previous
  revision; a redacted schema-versioned snapshot reports the active revision,
  rule count, and domain strategy.
- Added a clean five-run v0.5 pre-device performance gate. A new
  `phase2-probe` measures production selector/chaining, atomic switching,
  health/selection snapshots, DNS caching, live connection inventory,
  accounting/close, structured TUN diagnostics, and TUN statistics. The macOS
  runner also replays v0.4.0 routing, DNS-selector, process-RSS, TCP, and
  inherited-fd TUN anchors under explicit budgets and rejects dirty or
  mixed-revision evidence before the physical Apple/Android campaign. The
  first clean candidate gate passed and records the remaining 1,000-flow RSS
  headroom as an explicit device-profiling risk.
- Restored small-rule routing performance lost before v0.5 when the shared
  domain and IP indexes replaced linear matchers. Domain sets of at most eight
  entries now retain a linear fast path while geosite-sized sets keep their
  compiled hash/automaton indexes; single IP ranges and empty inverse sets also
  avoid the generic range search. On the same release probe, 4096-rule DNS
  selector last-hit latency fell from 91.5 to 26.4 microseconds without
  regressing the 4096-matcher indexed path, and the 64-rule IP route probe fell
  from 472 to 367 nanoseconds.
- Started the `v0.5` development line with additive C ABI minor-version and
  capability discovery. The canonical Swift and Kotlin adapters expose the
  loaded ABI version and capability mask and reject incompatible major or
  insufficient minor revisions before allocating a core handle.
- Split outbound topology, lazy handler construction, and routing policy into
  an immutable `OutboundGraph`, a shared `OutboundFactory`, and
  `OutboundRouter`. Each `Core` now owns one graph/factory before start, so
  future selector and health state can reuse transport pools without rebuilding
  the core.
- Added Xray-compatible selector groups: `routing.balancers` expands tag
  prefixes into sorted graph nodes, `balancerTag` rules support random,
  round-robin, and fallback selection, and a shared atomic override/snapshot
  API switches new flows without rebuilding handlers or their transport pools.
- Added the bounded Xray-compatible `observatory` subset and health-backed
  selection. Lifecycle-owned HTTP(S) URL probes publish typed, redacted health
  snapshots; random and round-robin skip known-dead candidates, while
  `leastPing` deterministically selects the lowest healthy delay and falls back
  when no healthy candidate remains. Explicit overrides remain authoritative.
  `leastLoad` uses a 16-result rolling health window, Xray-compatible
  deviation/average/failure ordering, bounded top-N distribution, RTT and
  failure-rate filters, duration baselines, and literal tag costs. Regex costs
  fail closed; non-TCP chaining shapes remain.
- Extended C ABI 1.2 with capability-gated atomic selector override/clear and
  two-pass, schema-versioned JSON snapshots for selection and redacted health
  state. The Swift and Kotlin adapters expose equivalent typed APIs; SwiftPM
  tests and the four-ABI Android JNI/AAR build cover the shared wire contract.
- Added validated transport-layer TCP outbound chaining through Xray
  `proxySettings`. The immutable graph resolves tag edges and rejects missing
  targets or cycles before core start; Freedom/VLESS carriers retain shared
  handler pools and apply TLS/WebSocket/HTTPUpgrade/gRPC/TCP-backed XHTTP over
  the nested protected stream. Protocol-layer/UDP/DNS, REALITY, and XHTTP
  HTTP/3 chain shapes fail closed while those lifecycle boundaries remain
  unsupported.
- Added core-owned connection management for routed SOCKS TCP/UDP, HTTP TCP,
  and TUN TCP/UDP flows. ABI 1.3 plus equivalent Swift/Kotlin models expose
  revisioned opening/active inventory, addressable close, and cumulative
  per-outbound accounting. Swift and Kotlin also expose the seven typed TUN
  diagnostic queues under the existing diagnostic capability bit.
- Added managed encrypted DNS transports for strict routed `tls://` DoT,
  routed/provider-local HTTP/2 DoH (`https://` / `https+local://`), and
  provider-local `quic+local://` DoQ. All use
  non-recursive bootstrap resolution, certificate/name verification, bounded
  operations, and mobile preflight pinning; the TUN anchor supports both UDP
  and length-prefixed TCP clients. DoH and DoQ currently open one connection
  per exchange; DoQ uses exact ALPN `doq` and one bidirectional stream.
- Added a typed 30-second NXDOMAIN/NODATA cache and optional bounded
  stale-while-revalidate for positive destination answers. Global Xray
  `disableCache`, `serveStale`, and `serveExpiredTTL` fields are supported;
  transport failures are never cached, refreshes remain single-flight, and an
  explicit 1-through-86400-second stale window is required.
- Added managed platform-resolver injection for Rust embeddings. The new
  constructors retain `dns.hosts`, configured servers, routed query transport,
  and cache ownership; `System` uses the dependency only for no-server
  destination fallback and non-recursive endpoint bootstrap, while
  `StaticOnly` ignores it and remains fail-closed. Runtime startup preserves
  the same dependency instead of silently restoring `getaddrinfo`.
- Expanded the blocking pinned-Xray oracle matrix for v0.5. The live suite now
  proves round-robin traffic reaches both Xray VLESS members and a two-hop
  transport-layer chain reaches its final echo target without local domain
  resolution. The RC gate also submits one shared Phase 2 balancer/chaining/
  observatory/encrypted-DNS/cache config to `xray run -test`, then explicitly
  runs DoT/DoH/DoQ framing and failover, configured-DNS policy/bootstrap, and
  cache/singleflight/stale-refresh oracle filters.
- Added Android VLESS share-link import parity for the portable Apple subset:
  raw/TCP REALITY and XHTTP/SplitHTTP with none, TLS, or REALITY security. The
  Kotlin API emits the same mobile TUN topology, rejects duplicate or
  unsupported security-critical fields, bounds XHTTP `extra` to 64 KiB and one
  compatibility decode, and keeps unsupported secret values out of errors.
- Extended the test-only Android physical-device harness with owner-controlled
  canonical JSON import through an overwrite-and-delete private pending file
  and per-protocol bounded stress counts. A physical Android 15 rehearsal
  passed a pinned-certificate VLESS XHTTP `stream-one` endpoint over exact H3,
  including a Mac preflight oracle, 660/660 device HTTP attempts, stable
  repeated-cycle recovery memory, and disconnect/reconnect recovery. The
  short dirty-revision run remains diagnostic and does not replace the clean
  six-hour Android release report.

## 0.4.1-rc.4 - 2026-08-31

- Fixed an XHTTP/2 `stream-up` deadlock where a concurrent downlink poll could
  cancel the uplink's pending flow-control reservation and strand a sustained
  upload. Added deterministic split read/write coverage and an 8 MiB live
  Xray-core interoperability regression.
- Added safe pre-commit HTTP/2 GOAWAY retry handling plus regression coverage
  for non-replay after commitment and request/buffer ownership across
  cancellation.
- Accepted an HTTP/3 `H3_NO_ERROR` request reset only after every declared
  fixed-length request byte was delivered, while preserving failure for
  unknown-length or premature resets; added transport and full-load interop
  regressions.
- Added weekly broad pinned Xray-core interoperability and resource gates plus
  a warning-only upstream-main compatibility smoke check.
- Scoped the RC4 REALITY/Vision comparator omission to the measured stable
  sing-box v1.13.20 evidence: Xray-core v26.7.28's default `minClientVer`
  26.3.27 rejects that build's REALITY `ClientVer` 1.8.1. RC4 records
  `--skip-sing-box` and publishes xray-rust/Xray-core results only for those
  two workloads, while the generic harness retains sing-box REALITY support
  for compatible or patched binaries. The fixture and timeout remain
  unchanged.
- Published fresh five-run RC4 evidence against exact Xray-core v26.7.28 and
  stable sing-box v1.13.20: 139 validated series and 695 embedded results with
  exact revisions, binary hashes, a deterministic raw-archive digest, and new
  dated charts/tables. The publication records the reviewed sing-box
  gRPC/full-duplex/32 nondeterministic timeout and Xray-core H3 pressure/32
  reset/timeout boundaries without substituting isolated diagnostics.
- Made the benchmark publication depth-limit policy test portable across
  Python JSON decoders, and constrained JFrog-token secret-scan exemptions to
  the two reviewed dated benchmark replay records containing binary SHA-256s.
- Corrected roadmap, implementation-status, verification, configuration,
  migration, benchmark, and release documentation for RC4.
- Routing `ip` matchers are compiled once at load time into a shared sorted
  range index (`xray-routing::IpRangeSet`/`IpMatcherSet`), also used by DNS
  `expectedIPs`/`unexpectedIPs` filters. Outbound selection cost no longer
  grows with the size of a `geoip:` list (route-probe, 16 rules x 5000 CIDRs:
  ~152 us -> ~0.5 us per selection).
- Routing IP matching now follows Xray-core `HeuristicIPMatcher` exactly, as
  the DNS filters already did: IPv4-mapped IPv6 targets (`::ffff:a.b.c.d`) are
  matched as IPv4; an inverse matcher only applies to targets of an address
  family it has networks for, so `!10.0.0.0/8` no longer matches an IPv6
  target; a doubly negated matcher is treated as positive (not expressible in
  configuration, so parsed configs are unaffected).
- CIDR prefixes longer than the address family width are rejected with an
  error at every construction site instead of being clamped.
- `xray-bench route-probe --cidrs-per-rule N` generates N distinct
  non-merging CIDRs per rule to expose per-matcher routing cost; `0` is
  rejected.

## 0.4.1-rc.3 - 2026-08-28

- Made the blocking RC interoperability gate self-contained on a clean runner:
  it now builds the `xray-rust` CLI in the release profile and passes that
  exact binary to the benchmark harness while keeping implicit builds disabled.
  A hermetic clean-target regression test prevents stale `target/debug`
  artifacts from masking this release-gate failure again.

## 0.4.1-rc.2 - 2026-08-28

- Declared the fuzz workspace package under the repository's MPL-2.0 license
  and allowed the OSI-approved NCSA component required by `libfuzzer-sys`, so
  the blocking `cargo deny` release gate covers the fuzz targets successfully.

## 0.4.1-rc.1 - 2026-08-28

- Retargeted the Xray-core oracle, ignored interoperability suite, and
  benchmark harness from v26.5.9 to exact v26.7.28 commit
  `5ca6f4b7d4dc20a881d4330e498892697627ec0c`. Oracle Go modules and committed
  REALITY/gRPC fixtures now use the target dependency graph, while benchmark
  auto-builds reject any other or source-modified checkout.
- Synchronized supported v26.7.28 behavior for `streamSettings.method`, XHTTP
  `sessionID*` names and `maxConnections=3` explicit-settings default, DNS TTLs
  above 300 seconds, DNS-outbound `qType`/`Return`/`rCode`, and fail-closed
  plaintext VLESS servers. The DNS default for non-A/AAAA queries is now an
  empty NOERROR response; legacy `qtype` and `Reject` remain warned aliases,
  with `Reject` preserving REFUSED unless an explicit `rCode` overrides it.
  VLESS without TLS/REALITY is now limited to Xray's exact
  private/reserved/test IP and private/test/dotless-domain exemption set.
  This is intentionally stricter than Xray v26.7.28 for legacy `vnext` input:
  upstream applies the guard only to its simplified top-level settings, while
  xray-rust applies it to the legacy shape it supports.
  TLS now rejects canonical `allowInsecure: true` and supports Xray's
  comma-separated full-DER `pinnedPeerCertSha256` model. Exact leaf pins
  short-circuit PKI/name checks; presented CA pins retain chain, time, and
  destination-derived DNS/IP name verification. Comma-separated
  `verifyPeerCertByName` now trims and ORs DNS/IP SAN names against ordinary
  roots or a pinned CA without changing SNI; leaf pins retain their upstream
  short-circuit. Unsupported `fromMitm`, ECH, custom trust stores, and removed
  pin forms remain fail-closed.
  XHTTP now generates target-compatible custom session IDs for all nine
  predefined tables and literal ASCII alphabets, preserving exact/half-open
  length semantics, per-flow freshness, placement keys, the UUID fallback, and
  Xray's conditional trailing-slash behavior for path metadata.
- Added release-candidate-only blocking interoperability and bounded libFuzzer
  gates, plus idempotent source-only GitHub prerelease publication. The RC path
  does not publish a crate or invoke any package registry.

## 0.4.0 - 2026-08-27

- Added Apple VLESS share-link import for `xhttp`/`splithttp` with plaintext,
  TLS, or REALITY transport security, including bounded single- or
  double-percent-decoded `extra` JSON. TLS/REALITY fields are preserved and
  unsupported non-empty certificate-pin/ECH parameters fail closed. XHTTP
  profiles never acquire a raw-only Vision flow from the Apple profile
  migration helpers. The core now applies Xray's one-level `extra` replacement
  rule for the modeled v26.5.9 XHTTP surface, preserving outer `host`, `path`,
  and `mode`. Removed `scMaxConcurrentPosts` values remain import-compatible
  but are explicitly ignored rather than being misread as
  `scMaxBufferedPosts`.
- Reduced plaintext H1 XHTTP packet-up memory pressure: body buffers now grow
  in Xray-sized 8 KiB steps only while data is available, so a 500000-byte
  `scMaxEachPostBytes` ceiling is not pinned by every active flow. Body-mode
  POSTs also reuse the actual allocation instead of cloning every payload;
  H2/H3 behavior is unchanged. Added an exact-profile RSS harness with
  held-flow, 16 KiB control, settle, and ACK-gated rollover phases.
- Updated `h2` to 0.4.16 for its upstream RustSec fix and refreshed the
  transitive `chacha20` lock entry to 0.10.2 after 0.10.1 was yanked.

## 0.3.2 - 2026-08-16

- Preserved an omitted VLESS `flow` when importing Apple share links instead
  of silently enabling `xtls-rprx-vision`. This matches the link semantics and
  prevents an early EOF when the server-side client is configured without a
  flow. Explicit Vision and Vision UDP/443 values remain supported.

## 0.3.1 - 2026-08-16

- Updated the REALITY client version advertised in the authenticated handshake
  from `1.8.0` to the implemented Xray-core compatibility baseline `26.7.28`.
  This prevents current Xray-core servers from rejecting xray-rust under the
  default `minClientVer` of `26.3.27`.
- Synchronized the uTLS fingerprint namespace and `ModernFingerprints` pool
  with Xray-core v26.7.28. The explicit `hellochrome_133`,
  `hellofirefox_148`, and `hellosafari_26_3` names are accepted again, while
  `random` now draws from the current eleven-profile pool. Older profiles that
  moved out of that pool remain available by explicit name. All supported
  REALITY-capable shapes match the Go uTLS oracle, and all eleven modern
  profiles complete VLESS + REALITY + Vision interoperability against
  Xray-core v26.7.28.
- Added optional Android `XrayCore.create(fileLoggingDirectory = ...)` support
  for bounded, app-controlled diagnostic exports. File logging remains off
  unless the host supplies an existing private directory.

## 0.3.0 - 2026-08-10

- Fixed the fd-backed TUN pump giving up permanently on a single transient I/O
  error. Both the read and the write loop used to break on anything that was
  not `EINTR`, and nothing supervises those tasks, so one `ENOBUFS` or
  `ENETDOWN` — ordinary conditions while a phone moves between Wi-Fi and
  cellular — stopped all packet flow for good while the tunnel went on
  reporting itself connected. Errors are now classified: an interrupted
  syscall is reissued for free, a packet that cannot be encoded is dropped
  without consuming the retry budget, a genuinely transient failure backs off
  and retries, and only a closed descriptor ends the loop.
- Added `tunFdReadLoopExits`, `tunFdWriteLoopExits` and
  `tunFdTransientIoErrors`, surfaced through the FFI, the periodic debug log
  and the Swift adapter. A pump that gives up is no longer silent: a non-zero
  exit counter means the tunnel has stopped moving packets while still
  reporting connected, and transient errors growing without an exit means the
  descriptor is unhealthy but recovering. The packet-I/O log line now also
  records which utun descriptor and interface the pump bound to.
- Apple utun discovery now identifies the interface by its kernel control id
  rather than by an interface-name prefix. Option 2 on `SYSPROTO_CONTROL` is
  defined per control, and an ordinary `AF_UNIX` socket answers it with four
  unrelated bytes instead of failing — so a successful lookup never implied
  "this is a utun". This is the same technique WireGuard adopted after
  73 minutes with the prefix version, and the one sing-box and Tun2SocksKit
  use today. It still returns the first match; proving the interface belongs
  to this provider needs `virtualInterface`, which is iOS 18 and later.
- `XrayCoreError` now carries its status code and message through the NSError
  bridge. It conformed only to `Error`, so Swift bridged it using the type
  name and case index alone and a real engine failure reached the user as
  "The operation couldn't be completed. (XrayMobileAdapter.XrayCoreError
  error 0.)", discarding the one thing that said what went wrong.
- Imported VLESS configs now enable `http`, `tls` and `quic` sniffing and pin
  `dns.queryStrategy` to `UseIPv4`, and a DNS mode switch no longer discards
  that pin. Sniffing is the only way a flow recovers its domain when the
  fake-IP mapping is gone — after a tunnel restart the table is empty while
  clients still hold cached fake IPs, and without it those connections are
  dialled literally as unroutable `198.19.x.y`. Existing profiles keep the
  config they were imported with; re-import the share link to pick this up.
- The Apple full tunnel continues to install both IPv4 and IPv6 default
  routes. An earlier implementation of this work removed `::/0` because the
  fake-IP pool is IPv4-only, but that made IPv6 literals and AAAA destinations
  bypass the VPN. The Rust TUN data path supports literal IPv6 TCP/UDP, so the
  privacy-preserving default is to capture it; only resolved outer proxy
  endpoints receive narrow `/128` bootstrap exclusions.
- Added the WebSocket and HTTPUpgrade stream transports for VLESS outbounds.
  `streamSettings.network` now accepts `ws`/`websocket` and `httpupgrade`
  alongside `tcp`/`raw`, with `wsSettings` and `httpupgradeSettings` carrying
  `path`, `host`, `headers` and — for WebSocket — `heartbeatPeriod`. Both
  transports send Xray's browser-masquerade header block and serialize the
  request the way Go writes an `http.Request`, and both are verified against a
  live xray-core rather than against a reading of it.
  `?ed=N` in the path means different things on the two despite the shared
  spelling: on WebSocket it is an early-data budget carried in
  `Sec-WebSocket-Protocol`; HTTPUpgrade retains the spelling for config
  compatibility but waits for the `101` because sending payload before it can
  strand bytes in Xray's inbound buffered reader. `docs/config-compatibility.md`
  has the full surface, including the
  header-casing split between the two and the one place the masqueraded
  browser version diverges from Xray's.
- Rejected two transport pairings that would otherwise build here and then
  fail on the wire: REALITY with `ws` or `httpupgrade`, which xray-core
  answers with "REALITY only supports RAW, XHTTP and gRPC for now", and
  `xtls-rprx-vision` with anything but raw under `tls` or `reality`, because
  Vision splices itself into the security connection's internals and breaks
  when a transport wraps it. The second is narrower than xray-core's own rule
  rather than a copy of it — xray-core asks whether the transport dialer
  handed the security conn straight back, which mKCP does and raw with a
  `tcpSettings.header.type` authenticator does not, and it skips the question
  entirely when VLESS `encryption` is on. Neither case arises here: no
  transport we implement hands the conn back except raw, and
  `encryption: "none"` is the only value we accept.
  `docs/config-compatibility.md` has the full account. A `freedom` outbound
  also refuses ws and httpupgrade; they are implemented for VLESS only, and
  refusing beats silently dialling plain TCP.
- TLS connections are now shaped to look like a browser.
  `tlsSettings.fingerprint` selects a uTLS ClientHello shape from the same 58
  names xray-core accepts, and an absent or empty value means `chrome` rather
  than no shaping, which is the default xray-core itself applies.
  `fingerprint: "unsafe"` is the opt-out and sends the TLS stack's own hello.
  Fourteen of the 58 names are TLS-1.2-era: eleven of those are shaped but not
  byte-exact, because rustls emits a `supported_versions` extension uTLS does
  not and nothing in the shaping API can suppress it, and the other three — the
  `hello360_7_5` aliases refused below — build no ClientHello at all.
  `docs/config-compatibility.md` carries the detail and the full name list.
- Shaped connections handshake on the aws-lc-rs crypto backend rather than
  ring, and offer the post-quantum key share their profile plans:
  X25519MLKEM768 for `chrome`, none at all for a TLS-1.2-era profile. Matching
  a current browser requires both, and both are real changes — in what goes on
  the wire, and in which backend performs the handshake.
  `fingerprint: "unsafe"` keeps the previous ring path.
- Session resumption is disabled on shaped connections. A resumed handshake
  emits a second ClientHello carrying `pre_shared_key`, an extension the
  fingerprint never described, so shaping and resumption cannot both hold.
  Every reconnect is now a full handshake where it previously resumed, which
  costs a round trip and a signature verification on links that reconnect
  often. `fingerprint: "unsafe"` keeps resumption.
- `fingerprint: "random"` and `fingerprint: "randomized"` now draw a real
  fingerprint per process instead of both resolving to one frozen shape. Every
  install used to send the same ClientHello for these names — the opposite of
  what someone selecting them is asking for. Each name now draws independently
  from xray-core's `ModernFingerprints` on first use and keeps that draw for
  the life of the process, so two installs differ while one install never
  changes between connections. `randomized` diverges from xray-core in kind:
  xray-core hands it to uTLS's randomized-spec generator, which has no port
  here, so a real browser shape is drawn rather than a novel one synthesized.
  `randomizednoalpn` stays pinned to a fixed shape, because every modern
  fingerprint carries the ALPN extension that name exists to suppress.
- Removed three `fingerprint` names that xray-core does not accept:
  `hellochrome_133`, `hellofirefox_148` and `hellosafari_26_3`. They are real
  uTLS `ClientHelloID`s but appear in none of the three maps Xray's
  `GetFingerprint` consults, so a profile naming one parsed here and then
  failed on xray-core with `unknown "fingerprint"`. The accepted set is now
  exactly Xray's, and `tlsSettings.fingerprint` / `realitySettings.fingerprint`
  reject the three at parse time. Replace them with `chrome`, `firefox` and
  `safari` respectively — those are the shapes the dropped names already
  resolved to, byte for byte, so the ClientHello on the wire does not change.
  The Apple `XrayRealityFingerprintMode` constants and picker entries are gone
  with them; a stored profile still naming one reads back as no selection.
- Added the gRPC stream transport for VLESS outbounds.
  `streamSettings.network` now accepts `grpc`, with `grpcSettings` carrying
  Xray's own eight keys — `serviceName`, `multiMode`, `authority`,
  `user_agent`, `idle_timeout`, `health_check_timeout`,
  `permit_without_stream` and `initial_windows_size`. Unlike the other stream
  transports it does not wrap one socket: every flow to one server becomes
  another stream on one shared HTTP/2 connection, opened by the first flow and
  held between them, with grpc-go's keepalive gate and its dormancy on a
  connection carrying no call. The reusable connection is also retired after
  grpc-go's independent 30-minute no-RPC timeout, which Xray leaves at its
  default; active streams are not interrupted, and the next flow performs a
  fresh bounded dial. A camelCase `idleTimeout` is rejected rather than
  accepted, because Go matches on the struct tag and drops that key in silence,
  leaving a profile that looks configured and dials with no keepalive.
  The `:path`, the `Hunk` and `MultiHunk` framing and the first HEADERS block
  are pinned against a live grpc-go v1.81.0 oracle, and five ignored scenarios
  carry real traffic through an xray-core gRPC inbound over plaintext, TLS and
  REALITY. One thing is deliberately not grpc-go's: the connection-level
  receive window is opened to 16 MiB, because `h2` pins it at 65535 whatever
  SETTINGS say and releases it only from the application's read path, so on a
  connection every flow of an outbound shares, one flow whose consumer stops
  reading would hold the window all the others need. It costs one extra
  `WINDOW_UPDATE` in the opening burst. `docs/config-compatibility.md` has the
  full surface, `docs/status.md` the four differences that remain.
- REALITY is now accepted with `network: "grpc"`, where it was refused. The
  guard allowed only the raw transport while its own error message read
  "REALITY only supports RAW, XHTTP and gRPC for now" — the message quoted
  Xray's rule correctly and the condition did not. REALITY over gRPC is the
  deployment gRPC mostly exists for, so this is the pairing that unblocks it.
  `xtls-rprx-vision` is still refused alongside it, and xray-core refuses it
  over gRPC too: the gRPC dialer returns a `Hunk` wrapper rather than the
  security conn, so the connection under Vision is neither a `*tls.Conn`, a
  `*tls.UConn` nor a `*reality.UConn`. That is a fact about the dialer, not
  about the network name — mKCP hands its TLS conn straight back and carries
  Vision fine — and it holds only because VLESS `encryption` is off, which is
  the sole setting we accept. `docs/config-compatibility.md` has the full
  account.
- Added two direct dependencies for the gRPC transport: `h2` 0.4.15 for the
  HTTP/2 client it speaks over, and `http` 1 for the request and header types
  that client takes — `grpcSettings.authority` is parsed and stored as an
  `http::uri::Authority`, so the type is part of the transport's public
  surface. Six more crates land in the lockfile behind them — `atomic-waker`,
  `fnv`, `futures-sink`, `tokio-util`, `tracing` and `tracing-core` — and
  `cargo deny check advisories bans licenses sources` is clean against the
  existing allow-list.
- Added the XHTTP stream transport for VLESS outbounds. `network` accepts
  `xhttp` and the legacy `splithttp` alias, with Xray-compatible priority
  between their settings blocks and all three modes: `packet-up`, `stream-up`,
  and `stream-one`. The runtime normalizes the complete modeled padding,
  metadata-placement, packet-pacing, and xmux surface instead of accepting
  those settings and ignoring them. HTTP/1.1 has safe packet-connection reuse;
  HTTP/2 uses capacity-aware pooled connections; the xmux manager persists
  across every cached selection of one outbound. H1/H2 mode, wire, lifecycle,
  and live Xray-core interoperability matrices cover the production paths.
- Replaced the public one-shot `select_*` helpers with methods on a long-lived
  `OutboundRouter`. Callers embedding `xray-core-rs` must construct one
  `Arc<OutboundRouter>` from their immutable `Arc<CoreConfig>`, retain it for
  that configuration's lifetime, and call its selector methods. Reconstructing
  a router for each selection discards the gRPC and XHTTP connection pools, so
  compatibility wrappers would preserve source syntax while silently losing
  the lifecycle behavior this release adds.
- Added phase-one XHTTP over HTTP/3. Exact TLS `alpn: ["h3"]` selects a
  protected UDP/QUIC v1 path with no TCP downgrade, stock TLS 1.3, Happy
  Eyeballs candidate racing, reusable H3 connections, and all three XHTTP
  modes. Its declared limits fail closed: receive windows are static in Quinn
  rather than quic-go-adaptive, standard BBR is a Quinn approximation, and
  the pool conservatively permits one active HTTP request per QUIC connection.
  QUIC v2, unequal adaptive maxima, non-standard BBR profiles, Brutal,
  UDP-hop, and debug side effects are not accepted. Hermetic H3 wire and
  lifecycle tests plus live Xray-core `packet-up`, `stream-up`, and
  `stream-one` cases pass. The generic stream benchmark now exposes
  `xhttp-h3` with an exact `h3`/UDP fixture and default QUIC parameters. Actual
  release and controlled-RTT/loss runs remain required before any H3
  performance-parity claim.
- Patched the vendored `h3-quinn` 0.0.10 receive adapter so cancelling a
  pending response read can send `STOP_SENDING(H3_REQUEST_CANCELLED)` instead
  of panicking on an empty internal stream slot. Focused regressions cover the
  pending-poll edge, the exact cancellation code, and reuse of the same QUIC
  connection for a later request.
- Matched Go's XHTTP automatic gzip behavior across H1, H2, and H3, including
  Range/HEAD and explicit-header suppression, H1/H2 versus H3 casing rules,
  raw H1 packet bypass, concatenated gzip members, and stream-local malformed
  response errors that do not retire a healthy multiplexed connection.
- Fixed nine uTLS profiles — eleven of the accepted `fingerprint` names — being
  unable to complete a plain-TLS handshake at all. Their parrot sends a
  TLS-1.2-era ClientHello with no `supported_versions` extension while the
  rustls config still offered TLS 1.3, so a 1.3-capable server answered with
  TLS 1.2, its ServerHello carried the RFC 8446 §4.1.3 downgrade sentinel, and
  rustls read that as an attack. The config is now capped at the version the
  hello actually claims, as uTLS caps its own, and the 32-byte legacy session
  id rustls drops along with TLS 1.3 is redrawn per connection so the hello
  does not change shape in exchange. Nothing had exercised these before
  `security: "tls"` started shaping: REALITY has always refused them for
  lacking an X25519 key share, which is the same fact from the other side.
- `fingerprint: "hello360_7_5"`, and its aliases `360` and `hello360_auto`, are
  now refused with a reason instead of dialling. All twenty of that profile's
  cipher suites are CBC, RC4 or 3DES and this client implements none of them,
  so whichever the server picked was one it could not speak and the connection
  died at ServerHello under an error naming neither the fingerprint nor the
  cause. The refusal happens where the rustls config is built, so the TCP
  socket is still opened but no ClientHello is sent. xray-core completes that
  handshake, because Go still ships the legacy suites; this is our limit rather
  than the parrot's, and saying so beats discovering it a round trip later.

## 0.2.0 - 2026-08-05

- Fixed file logging initialization inside the iOS Network Extension sandbox.
  `xray_core_new` failed with "Operation not permitted" because runtime log
  files were opened by walking every ancestor directory with read access,
  which the sandbox denies outside the app-group container. Apple platforms
  now resolve the log path with a single `O_NOFOLLOW_ANY` open, which keeps
  rejecting symlinks in any path component; other unix targets keep the
  hardened directory walk.

## 0.1.1 - 2026-08-03

- Added Packet Tunnel support for loading verified geodata generations from a
  shared App Group directory. Explicit App Group generations are searched
  exclusively so missing assets fail closed instead of mixing with bundle or
  process-default geodata; configurations without App Group settings preserve
  the existing bundle-resource fallback.
- Stabilized the Packet Tunnel provider's cross-process `NSError` domain and
  codes, and expanded tests for App Group path validation, start configuration,
  DNS pinning, and runtime geodata loading. Swift clients with an exhaustive
  switch over `XrayPacketTunnelProviderError` must handle the new
  `invalidGeodataConfiguration` case.
- Documented an atomic, immutable-generation workflow for host-managed geodata.

## 0.1.0 - 2026-08-02

- Added a sample-only `Default DNS` preset (`FakeDNS` with routed
  `tcp://1.1.1.1`) and shared mobile DNS preflight so invalid full-tunnel DNS
  topologies are rejected by the host before Network Extension startup. The
  Apple client now waits for a real connected or failed status and surfaces the
  provider's last disconnect error instead of treating submission of the start
  request as success.
- Added non-destructive DNS test controls to the Apple reference client. A
  saved profile can switch at reconnect between its original JSON, the fixed
  sample preset, FakeDNS, and the local DNS proxy over classic, routed TCP, or
  provider-local TCP;
  an optional FakeDNS upstream also enables restored-domain resolution when
  routing selects Freedom. Manual modes keep the trusted upstream
  user-supplied; generated effective DNS settings retain `dns.hosts` bootstrap
  pins and the routed-DNS tag, and never overwrite the source profile JSON.
- Kept the DNS outbound TCP handler out of ordinary SOCKS connection futures,
  allocating its type-erased future only after a DNS route is selected. This
  removes 1.2 KiB from both enclosing async states and brought the same-machine
  1000-flow RSS median from 20.52 MiB back to 18.27 MiB without detached tasks
  or changed cancellation behavior.
- Extended the process benchmark harness with a strict, repeatable DNS matrix
  covering FakeDNS and proxied UDP/TCP clients, plus latency, query-rate,
  CPU-per-1000-query, and RSS charts. Raw artifacts now carry run IDs, DNS
  transport, Git/worktree provenance, canonical CLI arguments, and SHA-256
  hashes for the measured binaries; incompatible series fail chart generation.
- Added global Xray-compatible `dns.queryStrategy` for `UseIP`, `UseIPv4`, and
  `UseIPv6`, including common Xray aliases. The policy controls configured DNS
  wire queries, destination static host arrays, and destination fallback
  results; wrong-family static mappings remain terminal NODATA. Bootstrap
  resolution keeps all pinned/system candidates for IPv6-only and DNS64/NAT64
  carrier reachability. IPv4-mapped AAAA answers are discarded before server
  failover, while mapped socket candidates otherwise follow their IPv4
  semantics. IPv4 fake-IP returns NODATA without allocating a mapping under
  `UseIPv6`; the byte-transparent raw TUN DNS proxy preserves client qtypes.
  `UseSystem` fails config validation until route capability can be supplied by
  the embedding platform instead of being approximated.
- Added Xray-compatible `streamSettings.sockopt.happyEyeballs` for Freedom and
  VLESS TCP carriers. The modeled defaults are IPv4 preference,
  `interleave: 1`, `tryDelayMs: 0`, and `maxConcurrentTry: 4`; zero delay or
  zero concurrency is the feature-off sentinel, while `interleave: 0`
  exhausts the preferred address family before trying the alternate family.
  When enabled with multiple candidates, the scheduler races raw TCP only,
  accelerates the next candidate after a fast failure, bounds concurrency, and
  performs exactly one TLS or REALITY handshake on the winning socket. Losing
  and caller-cancelled attempts are dropped in place without detached tasks;
  socket protection is applied independently to every launched candidate.
- Added ordered multi-address DNS results with TTL metadata. Configured A and
  AAAA lookups run concurrently, preserve every usable candidate, apply the
  Xray-core 300-second answer/cache cap and 10-second static-host TTL, and
  expose remaining TTL on cache hits. `IPIfNonMatch` now evaluates rules in
  configuration order against all resolved IPs instead of only the first.
  Xray-compatible `dns.hosts` values may now be a single IP/domain string or a
  nonempty ordered array of IP strings; every array candidate is retained. Bare
  host keys now use Xray's exact/full default instead of routing keyword
  semantics, including during Android and Apple bootstrap.
  Authoritative NXDOMAIN/NODATA advances to later configured upstreams before
  becoming terminal, while the bounded cancellation-safe cache remains
  mobile-friendly.
- Added a reusable DNS query-transport boundary: query construction and strict
  A/AAAA/CNAME parsing stay in `xray-transport`, while TUN, SOCKS, HTTP, and
  startup probes can send configured DNS through routed Freedom or VLESS.
  Valid truncated UDP answers retry over TCP, results are bounded/cached with
  cancellation-safe typed single-flight plus one-at-a-time LRU eviction, and
  fake-IP-restored Freedom targets resolve through `dns.servers` even in mobile
  `StaticOnly` mode. Exact `full:` hosts mappings win over broader rules, and
  managed/cache identities are canonicalized across case and a terminal dot.
- Made configured-DNS failure semantics explicit: NXDOMAIN and A+AAAA NODATA
  are terminal, SERVFAIL/invalid/transport failures advance to the next
  upstream, one server shares an A/AAAA timeout budget, and the total lookup
  deadline now includes any operating-system fallback.
- Extended routed DNS to preserve domain upstreams. VLESS sends them for remote
  resolution; Freedom uses the separate bootstrap resolver and fails over when
  `StaticOnly` has no terminal `dns.hosts` IP or IP array. After domain rules
  miss, DNS-upstream `IPIfNonMatch` routing uses only that bootstrap role for
  its IP pass and cannot recurse through destination DNS. Like Xray-core, a failed
  `IPIfNonMatch` lookup continues to the default outbound instead of aborting
  routing, so a default VLESS can still resolve the domain remotely.
- Added fake-IP DNS-over-TCP and Xray-style bounded LRU mappings through
  `dns.fakeIp.poolSize`; reserved `198.18.0.1` for the local DNS anchor and
  `198.18.0.2` for the TUN client address. A pool covering its complete address
  range now reuses the evicted LRU address without scanning the exhausted range.
- Fixed Apple full-tunnel DNS without selecting a public resolver: fake-IP and
  any valid IP/domain `dns.servers` profile advertise the tunnel-local
  `198.18.0.1` interception anchor, while explicit host IPv4/IPv6 DNS overrides
  remain supported. Before applying the anchor, the provider resolves domain
  VLESS servers and domain DNS upstreams, installs every ordered IPv4/IPv6
  bootstrap result as canonical exact `dns.hosts` arrays, preserves VLESS
  addresses exactly, bounds alias traversal, accepts DNS64 results, and fails
  startup on cycles or unresolved bootstrap. The asynchronous preflight has
  one shared five-second deadline, exactly-once lifecycle completion, and a
  process-wide gated resolver worker so a non-interruptible `getaddrinfo`
  cannot block the provider callback or create an unbounded queue. Before the
  core starts, Apple installs an excluded `/32` or `/128` route for every VLESS
  carrier candidate alongside both default tunnel routes. Pinned DNS-upstream
  addresses remain routed through the tunnel instead of gaining a global
  privacy-bypassing exclusion, and tunnel-owned addresses fail closed instead
  of becoming route-poisoning carrier exclusions. IPv4-mapped IPv6 carriers
  are normalized consistently before both Rust dialing and Apple route setup.
  Missing or conflicting host DNS modes still fail closed.
  Fake-IP DNS returns NODATA for supported non-A queries sent to the anchor.
- Made fake-only mobile profiles topology-aware without choosing a public DNS:
  default VLESS plus IP-only Freedom rules remains valid because VLESS resolves
  restored domains remotely, while default or domain-routed Freedom requires
  explicit `dns.servers` and is rejected before the VPN interface is installed.
  The Apple direct reference profile no longer auto-enables fake-IP and instead
  requires a host-selected DNS override.
- Made Android reference VPN startup asynchronous and cancellation-safe. DNS
  bootstrap lookups share one five-second deadline; start and blocking resolver
  workers use bounded zero-queue pools, stop never waits for a pending lookup,
  token-scoped state transitions prevent late publication or rapid-restart
  races, and every ordered A/AAAA bootstrap result is pinned in a `dns.hosts`
  array. Each Happy Eyeballs TCP candidate is protected separately through
  `VpnService.protect(fd)` before connect.
- Added a bounded tunnel-local UDP/TCP DNS proxy for IP/domain `dns.servers`.
  Upstream attempts follow configured order and use the existing outbound
  router (including VLESS and protected Freedom sockets); failures return
  SERVFAIL or reset TCP without silently selecting a public resolver. UDP
  ignores unrelated replies from the selected peer until the attempt deadline;
  raw and fake DNS/TCP share a dedicated flow limit, and raw TCP inactivity is
  bounded by `connIdle` with a five-second ceiling.
- Fixed a Vision direct-mode read switching the whole connection to cleartext:
  the TLS session now survives a direct read so the uplink stays encrypted
  until Vision switches that direction too, matching Xray-core's per-direction
  reader/writer swap.
- Added the first interop coverage that carries a real TLS session through
  REALITY Vision, exercising the direct-mode path that echo workloads skip.
- Hardened FFI, DNS, logging, geodata, and mobile lifecycle boundaries.
- Added bounded routing and TUN data paths.
- Added reproducible mobile artifact and supply-chain checks.
- Added open-source licensing, security, contribution, and release
  documentation.
- Recorded the pre-release live-profile disclosure in `SECURITY.md` and made
  the history secret scan attribute hits to individual commits.
