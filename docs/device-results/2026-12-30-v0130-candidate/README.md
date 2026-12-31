# 0.13.0 device and host results

The release candidate is [`dba184ba`](https://github.com/aimalygin/xray-rust/commit/dba184baeceabfc6eb9864177e7da8d9d2254423),
tree `b8030b03fabdffbaf2e9a8723833665baee6daca`. All applicable jobs in
[candidate CI](https://github.com/aimalygin/xray-rust/actions/runs/52632167947)
passed. The [SDK pin](https://github.com/aimalygin/xray-rust-mobile/pull/76) is commit
`298ee0482d4fb55b4055529ccedfc159798b6b37`. It names the same core commit and
tree, with ABI 1.20. The phone builds were made from `2a17c3ea`, the release
commit that [#505](https://github.com/aimalygin/xray-rust/pull/505) merged. Its
tree is the same `b8030b03`.

We used release Rust libraries in Debug test applications on a physical
iPhone 17 Pro Max running iOS 27.2.1 (24B156) and a Samsung SM-A145F running
Android 15. XrayClient ran the iOS checks. Device Gate used an isolated Android
application ID. In the cancellation and resource runs, and in the projection part of the shared
run, its VPN carried just the probe. In the rest of the shared run, in the other
Android runs and in the Wi-Fi drops it carried the phone's other applications too.
Both applications are built around this core, not around the SDK package. The SDK and KMP each have their own package and consumer checks.

| Build | SHA-256 |
| --- | --- |
| `android/devicehost-debug.apk` | `0790bcb86881125ea6a9925e3bfdfbb300baa2d3d6ec6147238771caeb032778` |
| `android/deviceprobe-debug.apk` | `77085f432ab6469c4fe5e100ad4d15025e890c99cd8e171de6d05df5ad37ca29` |
| `android/ffi/jniLibs/arm64-v8a/libxray_ffi.so` | `7518c97c7277aea3ce7aeaec7b741dba29ad4da169da3ac83088b1697813c439` |
| `apple/XrayClient-projection.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib` | `440132a2bb020cbbd4e866ac24309fdc7b9d85fa5a9aaba4949519b6c4f56360` |
| `apple/XrayClient.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib` | `47feffb86f24b2d5428186d78f6c8b6148ed71c5491a5498aadb32f5b4568171` |
| `apple/libxray_ffi.a` | `3c91f55c3d9bdeec162a0632a65704de8e5ddbd3031d8c9f1dd65942aaa83691` |
| Candidate's command-line client (`cand`), macOS | `920158c7f7b71f9f192994bd1e63af9bc2dfa4a8d9b3d07b67458f1054c99837` |
| Candidate's `xray-bench` (`harness`), macOS | `b05b4a27eefd4a9f831269a264b83e30ce647b7730360116a699ecc1af32824a` |
| v0.9.0 client (`anchor`), macOS | `a727a2952e0fa7d3a7cbbfa45d797e4bef47a919a048a13a6db73e2f24b8864b` |
| v0.12.0 client (`prev`), macOS | `c90dd17a68bf95461b830c14098a90b11b9c40ce71a1d3f50ff79b731bbc2693` |
| Xray-core `v26.12.22`, macOS | `dfe193c9e776ac309cc6e1a6c83803256652a858b18846db030677ce27dbd060` |
| Xray-core `v26.12.22`, Linux, for the remote server | `758f45bc7acdf01fc49b4b3ed2f7db8ee9c1175b9577f3716b98f189359f2cef` |
| Xray-core `v26.11.9`, for `xmc` and three upload sessions | `d8143d6bc861c1e13b3f24567d0a8beadc21f96e1be8d98ea073000c7f237aab` |

The server was Xray-core `v26.12.22` at `cb0b20ee851d7fd68a903756b0c6ae3cd6486349`.
The `xmc` case ran against Xray-core `v26.11.9` at
`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`, because the client does not speak
the login that v26.12.22 gave that mask. Three single upload sessions under
[Slow bursts of parallel uploads](#slow-bursts-of-parallel-uploads) used v26.11.9
too. The [inventory](inventory.json) lists
attempt logs, supporting tools and their checksums. Host paths and device
identifiers have been replaced. Raw profiles and relay addresses stay private. The
packet recordings, the phone's core log and the logs of the remote test server are
not published either, so the statements that rest on them cannot be checked from
this directory.
See [interruptions and retries](failed/README.md) for the attempts that the
scenario tables do not count.

## Coverage and limitations

- On the iPhone, VLESS + REALITY, Hysteria2, XHTTP H3 and WireGuard recovered
  after Wi-Fi → cellular → Wi-Fi and lock/wake, each on the first attempt. The
  WireGuard run also waited seven minutes with no flow through WireGuard. The
  fixture blocked the phone's other traffic in the core. The next exchange started
  a new WireGuard device. A test relay in front of the WireGuard server records the
  address and port each client socket sends from. It had seen four before the wait and
  got a handshake from a fifth after it. See the
  [relay check](wireguard-idle-restart.json).
- The Samsung has no cellular service, so on Android `file-descriptor`
  `wifi-cellular-wifi` and `xhttp-h3-network-change` were omitted, and on Android
  `packet-pump` `wifi-cellular-wifi` and `xhttp-h3-network-change` were omitted.
  The owner accepted this for 0.13.0. Lock and wake ran on both backends.
  [Wi-Fi drops](#checks-of-what-0130-changes) were tested instead and do not
  replace the omitted transitions.
- The four iPhone runs above and the xicmp runs of both phones used the remote
  test server. The two test services on TCP and UDP port 53053 were restored after
  each of these six uses. The other device tests used Wi-Fi on a local network.
- XMC and XDRIVE's `template` and `google-drive` services do not work with
  Xray-core v26.12.22 servers. `local` and `s3` do.

## Checks of what 0.13.0 changes

The iPhone's network changes come from the four counted runs above, and their times are
in the [`ios/ios-wan-*-result.json`](ios/) files. The other runs are not part of the
archive's contract. Their numbers are in the [trial data](trials/measurements.json).

- **Network change on the iPhone.** XrayClient reports a new path to the core
  through `networkChanged()`. After each switch in the four runs above, the probe
  made five exchanges one after another: TCP over IPv4, over IPv6 and by name,
  then UDP over IPv4 and IPv6. All passed without a retry and without a restart of
  the tunnel. The first finished 2.4–4.7 s after the switch to cellular and
  1.1–2.0 s after the return to Wi-Fi, the last after 4.3–9.4 s and 2.8–4.3 s.
  With no switch, the same five exchanges took 2.2–5.1 s. There was one run per
  protocol. In 0.12.0 the last exchange finished 5.3–10.1 s after the switch to
  cellular and 3.3–6.5 s after the return to Wi-Fi. On cellular VLESS + REALITY was
  slower this time, 9.4 s against 6.1 s. The other seven switches were faster or at
  most 0.4 s slower. One run each cannot show a trend. These carriers keep no
  pooled TCP connections, which the new call retires for gRPC, XHTTP over HTTP/1.1
  and HTTP/2, and Mux.Cool. Those transports were not switched between Wi-Fi and
  cellular on a phone, and no switch between two Wi-Fi networks was tried.
- **Wi-Fi drops on the Samsung.** Wi-Fi was switched off and on under a running VPN,
  on a local network: for 5 s and 30 s with no probe traffic, and for 15 s while the
  probe kept sending. Other applications on the phone also used the VPN. In the ten
  drops with probe traffic no exchange passed while Wi-Fi was off. After all 30
  drops both
  TCP and UDP passed again on the same runtime, and the application reported the
  new network to the core once each time. The Device Gate application of the
  [0.12.0 campaign](../2026-12-17-v0120-candidate/README.md) (`a2aec178…`) went
  through the same drops until the phone disappeared from USB, so it has no result
  for Hysteria2, WireGuard and half of XHTTP H3:

  | Protocol, both backends | 0.13.0: drops, with failed exchanges | Both passed after, s | Last failure, s | 0.12.0: drops, with failed exchanges | Both passed after, s | Last failure, s |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | VLESS + REALITY | 6, 1 | 0.5–6.4 | 5.1 | 6, 0 | 0.5–1.1 | — |
  | XHTTP H2 | 6, 2 | 0.5–7.4 | 3.5 | 6, 1 | 0.6–3.5 | 2.4 |
  | XHTTP H3 | 6, 4 | 1.4–10.9 | 12.5 | 3, 2 | 0.7–4.5 | 14.3 |
  | Hysteria2 | 6, 3 | 0.6–12.5 | 5.5 | not run | | |
  | WireGuard | 6, 2 | 0.6–4.4 | 3.4 | not run | | |

  Times count from the report of the new network. "Both" is the first moment at
  which a TCP and a UDP exchange had passed. The test itself adds to these times. The
  probe sends one exchange at a time and waits up to five seconds for each. After a
  failure in a drop without probe traffic the test restarts it, which takes about
  three seconds more.

  The table does not show that 0.13.0 recovers worse than 0.12.0. The two failed
  VLESS + REALITY exchanges began less than 0.1 s after the report, before any
  connection had reached the server. One of the two XHTTP H2 failures of 0.13.0 began
  1.5 s before the report. The other began 0.4 s after it and failed two seconds
  later, as the one of 0.12.0 did. With XHTTP H3, exchanges could still fail 10 to
  15 s after the network returned, in both releases. TCP and UDP had both passed sooner
  with 0.12.0, within 4.5 s against 10.9 s, but it ran only three of the six drops, and
  an early pass did not mean it had recovered: in one of them both passed after 1 s, and
  TCP still failed at 7.0 and 14.3 s. The cause was not investigated on
  the phone. These few drops can neither rule out a small difference nor show that the
  new call makes XHTTP H2 recover sooner.
- **Paused XHTTP downloads.** Three videos in Safari, paused for a minute, went on
  afterwards and could seek past what they had buffered. The 115 small requests
  made during the pause all succeeded, the slowest in 0.28 s. Safari closes the
  transfers of a paused video, so a test application also opened three 32 MiB
  downloads, read 4 MiB of each and then nothing for a minute:

  | Core | Held downloads completed | Small exchanges, failed | Slowest exchange, s |
  | --- | ---: | ---: | ---: |
  | 0.13.0, run 1 | 3 of 3 | 140, 0 | 0.42 |
  | 0.13.0, run 2 | 3 of 3 | 139, 0 | 0.30 |
  | 0.12.0 | 1 of 3 | 130, 0 | 4.32 |

  Twelve other downloads of 4 MiB completed during each of the three runs.
- **DNS burst.** The `Mobile` profile takes 128 queries at once and answers the
  rest with SERVFAIL, as documented. In 0.12.0 the limit was 64 when the TUN answered
  from `dns.servers`. With a `dns` outbound it was 16, and the rest were refused
  instead of waiting. Safari sends three
  for each new name (A, AAAA and HTTPS). When the TUN answers from `dns.servers`
  itself, all three count. A page that requested 40 names at once, 120 queries,
  resolved all of them. Of 50 names 8 failed, and of 60 names 18. When port 53 is
  routed to a `dns` outbound, the core answers HTTPS queries at once and they do
  not count. There, 40 names used 80 places, so that run did not reach the limit.
  All 40 requests succeeded, the slowest in 2.0 s. The upstream server answered
  each query after 300 ms and had at most 16 at a time, so the rest waited in the
  core. `LowMemory` was not run on a phone.
- **Core log.** One four-second session of XrayClient with debug logging on
  (`MobilePlus` profile) wrote the start and stop lines, with its targets redacted.
  The test tunnels run with file logging off and wrote none. Nothing failed in that
  session, so the reasons of failures were not seen on a phone, and the 32 MiB
  limit was not reached.
- **Memory.** The largest lifetime footprint of the tunnel extension was
  21.1 MiB, with 96 parallel downloads over WireGuard, which was not measured in
  0.12.0. 64 parallel uploads over WireGuard peaked at 13.7 MiB. Over XHTTP H2,
  64 parallel uploads peaked at 9 to 10 MiB in 15 sessions (0.12.0: 21.7 MiB in
  one), and 96 parallel downloads at 16.0 MiB (0.12.0: 14.0 and 14.3 MiB). The
  core's own counter of dropped packets stayed at zero. It does not count packets
  lost before they reach the core.

### Slow bursts of parallel uploads

With 64 parallel uploads of 512 KiB over XHTTP H2, some bursts took longer than
four seconds, with both cores:

| Core | Bursts of 64 | Median, s | Longest, s | Over 4 s | Peak footprint, MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0.13.0 | 32 | 2.9 | 5.6 | 10 | 14 |
| 0.12.0 | 24 | 2.7 | 8.4 | 7 | 25 |

Both were diagnostic builds with this workload and ran in turn on one iPhone. The
0.13.0 build also recorded packet headers in a buffer of up to 9 MiB, which its
footprint includes.

The table leaves out one more launch of each build, against a server that was made to
read slowly. There the eight bursts of 0.13.0 took 4.3 to 5.2 s with a median of
5.1 s, and the eight of 0.12.0 took 4.0 to 5.3 s with a median of 4.2 s. It also
leaves out four single bursts of the recording build, 1.7 to 2.7 s. No transfer
stopped in these 20.

- In 3 of the 10 slow bursts of 0.13.0, two transfers stopped for four to five
  seconds. In 3 of the 7 of 0.12.0, one transfer resumed just over five seconds
  after the burst began. The server saw pauses of 2.5 to 3.7 s there, after 286 to
  434 KB. In 0.13.0 they lasted 3.9 to 4.9 s and came after 39 to 48 KB. This may be
  the same stop, but no packets were recorded with 0.12.0.
- In the others, one or two transfers crawled at one segment every quarter to
  third of a second, among them the 8.4 s burst of 0.12.0, or the whole burst was
  slow.

The recording holds four transfers that stopped, in two bursts. The core
acknowledged data with a window of 648 bytes, less than a segment, and queued an
announcement of 32768 bytes within the same millisecond. iOS behaved as if only the
first counted: it sent exactly 648 bytes 5.1 s later, which looks like its window
probe, and the transfer went on. The recording does not show whether iOS received
the second packet, or in which order.

The candidate's own application ran 15 sessions with one burst each. The median was
3.6 s, and 6 took over 4 s. Three of them used Xray-core v26.11.9 as the server, to
see whether the server mattered. They took 1.9, 2.3 and 6.0 s. The two longest of the
15 took 35.8 s and 10.2 s, both with v26.12.22. Their packets were not recorded and
the cause is unknown. 0.12.0 ran this session once, in its own campaign and against
v26.11.9. That burst took 2.5 s.

## Host checks

The four feature checks use the median of five samples. The script built its own
executables from the same revisions, so their hashes differ from the table above.
They are in the [build manifest](performance-features/build-manifest.json), next to
the [raw observations](performance-features/benchmark-raw.json).

| Measurement | Median | Limit | Unit |
| --- | ---: | ---: | --- |
| `process-throughput` | 545.58 | ≥ 10 | MiB/s |
| `vless-encryption-throughput` | 370.59 | ≥ 265.33 | MiB/s |
| `ip-on-demand-latency` | 0.16875 | ≤ 1.1661 | ms |
| `xhttp-memory` | 12.656 | ≤ 64 | MiB |

### Five-engine comparison

The [release gate](../../v013-release-evidence.md) compares the candidate, its
byte-identical control, v0.9.0, v0.12.0 and Xray-core v26.12.22. The
[measurements](perf-gate/perf-gate.json) and [run log](perf-gate/manifest.json)
come from the release Mac. The campaign ran for 152 minutes. All 48 gated
rows passed, and 95 other rows are recorded. There were 1,748 accepted samples.
The collector discarded and repeated 1 run because it saw an
`xcodebuild` process, which was using no CPU at the time. An earlier start, 12 seconds before this one, stopped while it was
preparing the test server and measured nothing.

Against v0.12.0 the largest increase in a gated row was `vmess-udp-instructions`,
3.6% by medians. Its limit was 6.3% instead of the usual 2%, because the candidate
and its identical copy differed by 3.2% there. The copy was 0.4% above v0.12.0, so
this looks like noise. Every other gated row was within 2% of v0.12.0 or better.
The largest difference in instructions between the candidate and its copy was
`socks-fd-instructions`, 3.27%, a recorded row. Between the two, recorded rows vary more: up to 13% in throughput, 17% in peak
footprint and 23% in p95 latency.

Among the recorded rows, the candidate and its copy were both more than 2% behind
v0.12.0 in five: `masque-fd-throughput` (5% both), `masque-fd-instructions` (4%
both), `shadowsocks-aead-fd-throughput` (2% and 7%), `trojan-fd-peak-footprint` (3%
and 5%) and `shadowsocks-aead-lat-p95` (6% and 7%). The rounds overlap, so this may be
noise.

The tables give per-engine medians and the median of the five per-round ratios. A
higher ratio costs more for instructions per GiB. A lower ratio delivers less
throughput. The ratio can disagree with the two medians beside it. These numbers
are not comparable with those of 0.12.0, whose reference was another Xray-core
release.

#### Rows behind Xray-core in gated classes

| Row | Candidate median | Xray-core median | Unit | Paired candidate / Xray-core |
| --- | ---: | ---: | --- | ---: |
| `xhttp-h1-dl-instructions` | 9674 | 8071.6 | Minstr/GiB | 119.26% |

A gated row is listed when it is behind Xray-core by more than its limit. Such a row
still passes the gate if the release names it among its known limits, as 0.13.0 does.
v0.12.0 has the
same ratio in this row, 119.37%. `vmess-dl-instructions` is 0.8% behind, within its
2.5% limit.

#### Rows behind Xray-core in recorded classes

| Row | Candidate median | Xray-core median | Unit | Paired candidate / Xray-core |
| --- | ---: | ---: | --- | ---: |
| `shadowsocks2022-fd-throughput` | 1141.8 | 1214.5 | MiB/s | 93.42% |
| `socks-dl-throughput` | 3685.2 | 4021.8 | MiB/s | 97.44% |
| `socks-ul-throughput` | 4024.7 | 3853.4 | MiB/s | 98.82% |
| `trojan-ul-throughput` | 1459.5 | 1540.6 | MiB/s | 94.63% |
| `vmess-fd-instructions` | 4804.5 | 4756.9 | Minstr/GiB | 101.07% |
| `vmess-fd-throughput` | 2458 | 3202.6 | MiB/s | 80.12% |
| `vmess-ul-throughput` | 2137.9 | 2157.1 | MiB/s | 96.90% |
| `wireguard-ul-throughput` | 168.79 | 159.39 | MiB/s | 95.04% |
| `xhttp-h1-fd-throughput` | 59.723 | 61.247 | MiB/s | 97.51% |
| `xhttp-h1-ul-throughput` | 29.531 | 30.61 | MiB/s | 97.43% |

A recorded row is listed for any difference. The candidate's identical copy was
ahead of Xray-core in `socks-dl-throughput` (105%), `vmess-ul-throughput` (101%) and
`wireguard-ul-throughput` (115%) and level in `socks-ul-throughput`, so those four
rows are within the noise of this campaign. In the other six the candidate, its
copy and v0.12.0 are all behind.

The checker compares only instructions and throughput with Xray-core. By the same
ratio, p95 latency is also behind for `shadowsocks2022` (226 against 173 µs, 141%),
`shadowsocks-aead` (203 against 160 µs, 120%), `wireguard` (212 against 207 µs,
104%), `xhttp-h1` (32.7 against 31.5 ms, 104%) and `mkcp` (104.0 against 102.8 ms,
101%).

## iPhone scenarios

| Scenario | Transitions | Runs (attempt) | Build |
| --- | --- | --- | --- |
| `vless-reality` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-reality-lifecycle` (attempt-1), `ios-reality-resources` (attempt-1), `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-reality` | start-stop | `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-reality` | cancel-active-flow | `ios-reality-resources` (attempt-1), `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-reality` | reconnect | `ios-reality-lifecycle` (attempt-1), `ios-reality-smoke` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-reality` | wifi-cellular-wifi, lock-wake | `ios-wan-reality` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-reality` | resource-recovery | `ios-reality-resources` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-full-lifecycle` (attempt-3), `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | start-stop | `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | cancel-active-flow | `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | reconnect | `ios-full-lifecycle` (attempt-3), `ios-full-smoke` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | wifi-cellular-wifi, lock-wake | `ios-wan-hysteria2` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `hysteria2` | resource-recovery | `ios-full-resources` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-full-lifecycle` (attempt-3), `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | start-stop | `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | cancel-active-flow | `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | reconnect | `ios-full-lifecycle` (attempt-3), `ios-full-smoke` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | wifi-cellular-wifi, lock-wake, idle-device-restart | `ios-wan-wireguard-idle` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `wireguard` | resource-recovery | `ios-full-resources` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `tun-sniffing` | decoy-sni-address, domain-rule-refusal, http-host-route, saved-profile-migration, sniffed-name-dial, tls-sni-route | `ios-sniff` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `profile-import` | vmess-link-plain, xray-json-subscription, invalid-input-redaction | `ios-import` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | header-custom, realm, sudoku, vless-reverse, xdns, xdrive, xmc | `ios-smoke-v010` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | http, hysteria2, shadowsocks-aead, shadowsocks2022, socks, trojan, vless-reality, vmess, wireguard, xhttp-h1, xhttp-h2 | `ios-legacy-v010` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | masque, mkcp | `ios-v010-smoke` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | xhttp-h3 | `ios-legacy-v010` (attempt-1), `ios-wan-xhttp-h3` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | xicmp | `ios-xicmp` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `legacy-regression` | xhttp-h3-network-change | `ios-wan-xhttp-h3` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `vless-encryption` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-shared` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `ip-on-demand` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-fakedns-recovery` (attempt-1), `ios-shared` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `ip-on-demand` | fakedns-positive-asis-negative-recovery | `ios-fakedns-negative` (attempt-1), `ios-fakedns-recovery` (attempt-1), `ios-shared` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `xhttp-download-session` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-shared` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `cancellation` | startup-cancel-restart, rapid-restart | `ios-full-lifecycle` (attempt-3) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `cancellation` | active-local-connection-close-verified | `ios-full-smoke` (attempt-1) | dba184ba (0.13.0 candidate): XrayClient Tunnel.debug.dylib 47feffb8… |
| `host-adapter-projection` | fd-and-packet-pump, actual-tcp-udp-callback-counters | `ios-projection-file-descriptor` (attempt-1), `ios-projection-packet-pump` (attempt-1) | dba184ba (0.13.0 candidate): projection build, Tunnel.debug.dylib 440132a2… |

## Android scenarios

| Scenario | Transitions | Runs (attempt) | Build |
| --- | --- | --- | --- |
| `vless-reality-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-reality-file-descriptor` | cancel-active-flow | `android-cancel-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-reality-file-descriptor` | resource-recovery | `android-resources-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-reality-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-reality-packet-pump` | cancel-active-flow | `android-cancel-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-reality-packet-pump` | resource-recovery | `android-resources-reality` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-file-descriptor` | cancel-active-flow | `android-cancel-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-file-descriptor` | resource-recovery | `android-resources-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-packet-pump` | cancel-active-flow | `android-cancel-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `hysteria2-packet-pump` | resource-recovery | `android-resources-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1), `android-wg-idle` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-file-descriptor` | cancel-active-flow | `android-cancel-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-file-descriptor` | resource-recovery | `android-resources-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-file-descriptor` | idle-device-restart | `android-wg-idle` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1), `android-wg-idle` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-packet-pump` | cancel-active-flow | `android-cancel-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-packet-pump` | resource-recovery | `android-resources-v07` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `wireguard-packet-pump` | idle-device-restart | `android-wg-idle` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `tun-sniffing` | decoy-sni-address, domain-rule-refusal, http-host-route, saved-profile-migration, sniffed-name-dial, tls-sni-route | `android-sniff` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `profile-import` | vmess-link-plain, xray-json-subscription, invalid-input-redaction | `android-import` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `legacy-regression` | header-custom, realm, sudoku, vless-reverse, xdns, xdrive, xmc | `android-smoke-v010` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `legacy-regression` | http, hysteria2, shadowsocks-aead, shadowsocks2022, socks, trojan, vless-reality, vmess, wireguard, xhttp-h1, xhttp-h2, xhttp-h3 | `android-legacy-v010` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `legacy-regression` | masque, mkcp | `android-v010` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `legacy-regression` | xicmp | `android-xicmp` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `vless-encryption` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery | `android-shared` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `ip-on-demand` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery, asis-negative-and-recovery | `android-shared` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `xhttp-download-session` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery | `android-shared` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `cancellation` | local-active-close, remote-eof-within-bound | `android-cancel-tcp-v09` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `cancellation` | delayed-udp-cancel, traffic-recovery | `android-cancel-udp-v09` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
| `host-adapter-projection` | included-uid-tcp-udp, controls-complete | `android-shared` (attempt-1) | dba184ba (0.13.0 candidate): Device Gate APK 0790bcb8…, libxray_ffi.so arm64 7518c97c… |
