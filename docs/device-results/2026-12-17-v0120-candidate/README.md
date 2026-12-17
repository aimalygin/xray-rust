# 0.12.0 device and host results

The release candidate is [`166e1537`](https://github.com/aimalygin/xray-rust/commit/166e1537fc4fe1bd0e7a54f09a10cb5963c751bc),
tree `c348a499edbc6058271967f00408971d0c04ebda`.
All 13 applicable jobs in [candidate CI](https://github.com/aimalygin/xray-rust/actions/runs/49917526536)
passed. The [SDK pin](https://github.com/aimalygin/xray-rust-mobile/pull/72)
is commit `b86a705aba6da0800f80f400c9ae731d87f90349`, tree `5d1a54d47ce23e3aa837bfca054fcb583c40c8d8`.
It identifies the same core commit and tree, ABI 1.19 and header SHA-256
`9cfc0b35c2e3149ca743365cb7c499cefb89b3fef386588442f0472bc8572f3c`.

We used release Rust libraries in Debug test applications on a physical
iPhone 17 Pro Max running iOS 27.2.1 (24B156) and a Samsung SM-A145F
running Android 15. XrayClient ran the iOS checks. Device Gate used an
isolated Android application ID with just the probe in the VPN. The hosts
exercise this core directly. The SDK and KMP each have their own package
and consumer checks.

| Build | SHA-256 |
| --- | ---: |
| `apple/libxray_ffi.a` | `d35c6f278501701d1280562ed3277a4fe2bd7abd48ed57027a153d56051336fb` |
| `apple/XrayClient-projection.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib` | `9496a30f453cbb97f33b226d1dbb62ea8d75371bcca9210c71a1b3263de38e3a` |
| `apple/XrayClient.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib` | `4da3347202141c939aeb8a40999ec3a4553dc064562ec0dd537b372e2c64bc5d` |
| `android/devicehost-debug.apk` | `a2aec178cceb36d9f1fa0402ce1451721c06fd6cc45a77f599e895783798b1b4` |
| `android/deviceprobe-debug.apk` | `5aca229c37c1f2805afae497a96aeca5881746d9c8a30587d3462a704c3abba0` |
| `android/ffi/jniLibs/arm64-v8a/libxray_ffi.so` | `2ac97ffd9ee128d424e687d92a9dd565d3c2385225f947f7c3b7ab7e0e22b585` |
| cand `166e1537fc4f` | `0d9857c15c98bd69d360d0b57838be0954db938281e5a8600465720ef4a687a3` |
| harness `166e1537fc4f` | `adfd1f4c33023219aabace5848bae216fdc540e5f75043682ed14c15776ee48a` |
| anchor `30928ad51b4a` | `58dd00a86b2187696a64eb0fb6f3e08af204bf61539cb6e2c22fb58445191b2b` |
| prev `fbe58be6056c` | `75b322c1e261592f58c49f3fd6ecb6432418d7cd5afc18af3717ea86cb120b4f` |
| Xray-core `v26.11.9` | `d79f88c264fc0bde087d7b5506aaa69b2fa8e741a63fc6c24859cf1df446f555` |

The server was Xray-core `v26.11.9` at `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.
The [inventory](inventory.json) lists attempt logs, supporting tools and
their checksums. Host paths and device identifiers have been replaced.
Raw profiles and relay addresses stay private. The scenario tables below identify
the accepted attempts. See [interruptions and retries](failed/README.md)
for the other attempts and negative controls.

## Coverage and limitations

- On the iPhone, VLESS + REALITY, Hysteria2, XHTTP H3 and WireGuard
  recovered after Wi-Fi → cellular → Wi-Fi and lock/wake. The WireGuard
  run also waited seven minutes with no traffic. On attempt 3 the relay
  saw four prior sources and two subsequent handshake initiations, one
  from a new source. See the [relay check](wireguard-idle-restart.json).
- On Android `file-descriptor`, the owner kept mobile data off.
  `wifi-cellular-wifi` and `xhttp-h3-network-change` were omitted.
- On Android `packet-pump`, the owner kept mobile data off.
  `wifi-cellular-wifi` and `xhttp-h3-network-change` were omitted.
- Both phones exercised xicmp with the remote test server. The two
  [test services](wan/wan-services-restored.txt) on TCP and UDP port 53053
  were restored after each use. The other device tests used Wi-Fi on a
  local network.
- The iOS concurrency probe used a synthetic REALITY endpoint in XrayClient.
  It cannot establish whether Ookla Multi still fails on the affected
  connection in Vane. One latency probe failed and two separate TLS runs
  ended early. Details follow.

## TUN throughput and memory

The [trial data](trials/measurements.json) includes unsuccessful attempts.
The table covers VLESS over TLS with XHTTP H2 `stream-up`. Each stage
transferred 32 MiB. The download columns use the median of three stages
per iOS session and one stage per Android session. CPU covers the tunnel
process. iOS reports the extension's lifetime footprint peak, which can
include earlier use of the same process. Android reports sampled host RSS.
Those two memory counters are not directly comparable.

| Host and backend | MTU | Workers | Up 1, MiB/s | Up 64, MiB/s | Down 8, MiB/s | Down CPU ms/GiB | Peak MiB | Drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| iOS FD | 1500 | 6 | 12.12 | 12.61 | 18.48 | 10,305 | 21.67 | 0 |
| iOS FD | 1500 | 2 | 17.07 | 18.43 | 21.44 | 8,705 | 20.05 | 0 |
| iOS FD | 4000 | 6 | 16.59 | 20.25 | 20.42 | 8,243 | 23.80 | 0 |
| iOS FD | 4000 | 2 | 17.74 | 19.87 | 26.01 | 7,906 | 10.24 | 0 |
| Android FD | 1500 | 6 | 15.06 | 13.77 | 16.60 | 90,442 | 159.48 | 0 |
| Android FD | 1500 | 2 | 15.67 | 8.00 | 13.15 | 69,224 | 157.39 | 0 |
| Android FD | 4000 | 6 | 12.73 | 12.59 | 15.80 | 73,197 | 159.70 | 0 |
| Android FD | 4000 | 2 | 14.53 | 14.95 | 18.35 | 52,517 | 155.15 | 0 |
| Android packet pump | 1500 | 6 | 11.58 | 12.10 | 3.76 | 417,514 | 157.68 | 0 |
| Android packet pump | 1500 | 2 | 14.99 | 11.26 | 3.67 | 414,829 | 149.43 | 0 |
| Android packet pump | 4000 | 6 | 15.09 | 15.16 | 19.01 | 105,166 | 156.58 | 0 |
| Android packet pump | 4000 | 2 | 16.19 | 15.95 | 16.90 | 114,692 | 149.96 | 0 |

Keep MTU 1500 and the current worker default. At 4000/2 the
eight-flow download used less CPU per GiB on both phones, and the
Android packet pump ran much faster with MTU 4000. There was only
one completed session per setting on this Wi-Fi path. The ranking
changed across hosts and the earlier exploratory runs. A larger
interface MTU also needs testing on real network paths.

### Concurrent iOS downloads

Each session ran three batches with 96 parallel downloads of 1 MiB each.
All three REALITY sessions used MTU 1500 and six workers. Two successful
TLS sessions used that setting and one used 4000 and two workers.
Rates are medians of completed batches. The latency series pools fresh
TCP exchanges while transfers ran. Longer batches contribute more samples.
A failed probe ends monitoring for its stage, so the tail may be understated.
There is one post-stage footprint sample per completed REALITY batch.
All batches within a completed session used the same runtime. Idle
exchange times and the recovery samples are in the trial data. There
is no independent OS memory termination report for the two failed TLS
attempts. The p95 is the sample at rank `ceil(0.95 × n)`.

| XHTTP profile | Batches | MiB/s | Median ms | p95 ms | Max ms | Above 1 s | Failed probes | Peak MiB | Drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| REALITY auto | 9 | 11.502 | 25.76 | 1336.30 | 5651.05 | 14/143 | 1 | 19.22 | 0 |
| TLS H2 stream-one | 9 | 17.201 | 67.72 | 1233.62 | 2264.33 | 6/92 | 0 | 16.94 | 0 |

Both profiles left the fixed receive window unset. The mobile HTTP/2
policy starts with 65,535 bytes per stream, shares 4 MiB of opening
credit at headers, and adjusts to application reads. A new response
larger than 64 KiB can need one extra round trip for credit.
See the [earlier controlled comparison](../../v0120-release.md#loaded-latency-with-reality)
for the before/after experiment. It used the [parent of #461 and a
development build with the fix](preflight/README.md). The phone did
not run the same workload with the 0.11.0 tag. Only the host measurements
use a 0.11.0 baseline. The [development measurements](../../../CHANGELOG.md) found
31–46% more instructions per byte than 0.11.0 with 64–256 slow readers
using small reads at 40 MiB/s. On a 100 ms path with eight fast and eight
slow downloads, a small exchange took about 160 ms versus 110 ms in
0.11.0. These are separate host experiments.

## Resource recovery

All three full protocols passed the 60-second screen-off check on
each Android backend. Both WireGuard runs recovered after another
420 seconds idle with one new handshake source per backend.

Every recovery window passed its own limits. iOS uses the largest increase
over baseline across the recovery samples. The RSS limit per protocol is
the larger of 8 MiB and a quarter of the median RSS at the first cycle’s
eight-flow recovery. The footprint and thread limits are 8 MiB and 8.
Android compares the two recovery windows. Its RSS limit for each case
is the larger of 8 MiB and a quarter of the first recovery RSS. Its thread
limit is 4. The traffic check after both bursts is required in every case.

| Host and protocol | RSS change, MiB | RSS limit, MiB | Footprint growth, MiB | Thread change |
| --- | ---: | ---: | ---: | ---: |
| iOS hysteria2 | 4.80 | 9.40 | 0.062 | 0 |
| iOS vless-reality | 3.62 | 9.11 | 0.219 | 0 |
| iOS wireguard | 2.70 | 8.29 | 0.078 | 0 |
| Android hysteria2 file-descriptor | -0.87 | 37.40 | — | -1 |
| Android hysteria2 packet-pump | -9.01 | 37.91 | — | -1 |
| Android vless-reality file-descriptor | 8.54 | 40.34 | — | -1 |
| Android vless-reality packet-pump | -4.35 | 43.54 | — | -1 |
| Android wireguard file-descriptor | -1.46 | 42.10 | — | -1 |
| Android wireguard packet-pump | -9.15 | 41.92 | — | -1 |

## Host checks

The four feature checks use the median of five samples. The harness built
its own executables from the same revisions. Their hashes are in the
feature manifest. The
[raw observations](performance-features/benchmark-raw.json) and
[build manifest](performance-features/build-manifest.json) accompany them.

| Measurement | Median | Limit | Unit |
| --- | ---: | ---: | ---: |
| `process-throughput` | 665.43 | ≥ 10 | MiB/s |
| `vless-encryption-throughput` | 324.76 | ≥ 258.55 | MiB/s |
| `ip-on-demand-latency` | 0.16913 | ≤ 1.1733 | ms |
| `xhttp-memory` | 12.578 | ≤ 64 | MiB |

### Five-engine comparison

The [release gate](../../v012-release-evidence.md) compares the candidate,
its byte-identical control, v0.9.0, v0.11.0 and the pinned Xray-core.
The [measurements](perf-gate/perf-gate.json) and [run log](perf-gate/manifest.json)
come from the release Mac. Campaign 4 ran for 167 minutes.
All 48 gated rows passed, and 95 other rows are recorded.
There were 1,748 accepted samples across five traffic rounds
and three memory rounds, including 1,000 held flows. The collector
discarded and repeated 7 runs because a compiler was active.
The SOCKS upload instruction count differed by 1.28% between
the candidate and its identical copy. The cap is 3%.

The earlier campaigns each failed the noise check. No observations
were transferred between campaigns.

- [Campaign 1](excluded/rejected-1/perf-gate.json) had 3.59% A/A variation on `socks-ul-instructions`.
- [Campaign 2](excluded/rejected-2/perf-gate.json) had 7.41% A/A variation on `socks-ul-instructions`.
- [Campaign 3](excluded/rejected-3/perf-gate.json) had 4.70% A/A variation on `socks-ul-instructions`.

Two targeted SOCKS checks were diagnostic only. After the second campaign, a
five-round check measured 0.09% variation. After the third, a fifteen-round
check in a clean environment measured 2.24% overall. The three consecutive
groups of five varied by 1.65%, 1.38% and 7.08%. This variability makes the
comparison sensitive to the sample. The first three campaigns inherited the
host process environment, including `MallocNanoZone=0`. From campaign 4 the
collector ran with only the user and home names, executable search path,
temporary directory and locale set for all five engines. The effect of any
single setting cannot be isolated from these runs. Five Apple simulators were
shut down at 13:17:36–13:17:40 UTC on December 17, during campaign 4. This
overlapped the start of the round 2 WireGuard mobile memory measurement for
0.11.0. The collector retained the sample. Later rounds ran with those
simulators off.

The tables give per-engine medians and the paired ratio used by the
checker. A higher ratio costs more for instructions per GiB. A lower
ratio delivers less throughput. The public three-engine comparison in
the repository README uses a separate set of workloads.

#### Rows behind Xray-core in gated classes

| Row | Candidate median | Xray-core median | Unit | Paired candidate / Xray-core |
| --- | ---: | ---: | ---: | ---: |
| `xhttp-h1-dl-instructions` | 9562 | 8273.1 | Minstr/GiB | 115.46% |

#### Rows behind Xray-core in recorded classes

| Row | Candidate median | Xray-core median | Unit | Paired candidate / Xray-core |
| --- | ---: | ---: | ---: | ---: |
| `shadowsocks2022-fd-throughput` | 1080.4 | 1199.7 | MiB/s | 95.66% |
| `trojan-ul-throughput` | 1423.2 | 1439 | MiB/s | 95.53% |
| `vmess-dl-throughput` | 2125.2 | 2132.7 | MiB/s | 99.82% |
| `vmess-fd-throughput` | 2457.2 | 3258.5 | MiB/s | 76.94% |
| `vmess-ul-throughput` | 2191.7 | 2267.4 | MiB/s | 98.02% |
| `xhttp-h1-fd-throughput` | 59.413 | 60.01 | MiB/s | 98.02% |
| `xhttp-h1-ul-throughput` | 29.598 | 29.985 | MiB/s | 98.23% |

## iPhone scenarios

| Scenario | Transitions | Runs (attempt) | Build |
| --- | --- | --- | --- |
| `vless-reality` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-reality-lifecycle` (attempt-1), `ios-reality-resources` (attempt-1), `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-reality` | start-stop | `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-reality` | cancel-active-flow | `ios-reality-resources` (attempt-1), `ios-reality-smoke` (attempt-1), `ios-wan-reality` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-reality` | reconnect | `ios-reality-lifecycle` (attempt-1), `ios-reality-smoke` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-reality` | wifi-cellular-wifi, lock-wake | `ios-wan-reality` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-reality` | resource-recovery | `ios-reality-resources` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-full-lifecycle` (attempt-1), `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | start-stop | `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | cancel-active-flow | `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-hysteria2` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | reconnect | `ios-full-lifecycle` (attempt-1), `ios-full-smoke` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | wifi-cellular-wifi, lock-wake | `ios-wan-hysteria2` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `hysteria2` | resource-recovery | `ios-full-resources` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns | `ios-full-lifecycle` (attempt-1), `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-3) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | start-stop | `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-3) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | cancel-active-flow | `ios-full-resources` (attempt-1), `ios-full-smoke` (attempt-1), `ios-wan-wireguard-idle` (attempt-3) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | reconnect | `ios-full-lifecycle` (attempt-1), `ios-full-smoke` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | wifi-cellular-wifi, lock-wake, idle-device-restart | `ios-wan-wireguard-idle` (attempt-3) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `wireguard` | resource-recovery | `ios-full-resources` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `tun-sniffing` | decoy-sni-address, domain-rule-refusal, http-host-route, saved-profile-migration, sniffed-name-dial, tls-sni-route | `ios-sniff` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `profile-import` | vmess-link-plain, xray-json-subscription, invalid-input-redaction | `ios-import` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | header-custom, realm, sudoku, vless-reverse, xdns, xdrive, xmc | `ios-smoke-v010` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | http, hysteria2, shadowsocks-aead, shadowsocks2022, socks, trojan, vless-reality, vmess, wireguard, xhttp-h1, xhttp-h2 | `ios-legacy-v010` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | masque, mkcp | `ios-v010-smoke` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | xhttp-h3 | `ios-legacy-v010` (attempt-1), `ios-wan-xhttp-h3` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | xicmp | `ios-xicmp` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `legacy-regression` | xhttp-h3-network-change | `ios-wan-xhttp-h3` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `vless-encryption` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-shared` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `ip-on-demand` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-fakedns-recovery` (attempt-1), `ios-shared` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `ip-on-demand` | fakedns-positive-asis-negative-recovery | `ios-fakedns-negative` (attempt-1), `ios-fakedns-recovery` (attempt-1), `ios-shared` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `xhttp-download-session` | tcp-udp-domain-routed-dns, active-close-and-recovery | `ios-shared` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `cancellation` | startup-cancel-restart, rapid-restart | `ios-full-lifecycle` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `cancellation` | active-local-connection-close-verified | `ios-full-smoke` (attempt-1) | 166e1537 (0.12.0 candidate): XrayClient Tunnel.debug.dylib 4da33472… |
| `host-adapter-projection` | fd-and-packet-pump, actual-tcp-udp-callback-counters | `ios-projection-file-descriptor` (attempt-1), `ios-projection-packet-pump` (attempt-1) | 166e1537 (0.12.0 candidate): projection build, Tunnel.debug.dylib 9496a30f… |

## Android scenarios

| Scenario | Transitions | Runs (attempt) | Build |
| --- | --- | --- | --- |
| `vless-reality-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-reality-file-descriptor` | cancel-active-flow | `android-cancel-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-reality-file-descriptor` | resource-recovery | `android-resources-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-reality-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-reality-packet-pump` | cancel-active-flow | `android-cancel-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-reality-packet-pump` | resource-recovery | `android-resources-reality` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-file-descriptor` | cancel-active-flow | `android-cancel-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-file-descriptor` | resource-recovery | `android-resources-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-packet-pump` | cancel-active-flow | `android-cancel-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `hysteria2-packet-pump` | resource-recovery | `android-resources-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-file-descriptor` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1), `android-wg-idle` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-file-descriptor` | cancel-active-flow | `android-cancel-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-file-descriptor` | resource-recovery | `android-resources-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-file-descriptor` | idle-device-restart | `android-wg-idle` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-packet-pump` | ipv4-tcp, ipv6-tcp, ipv4-udp, ipv6-udp, domain-destination, routed-dns, start-stop, reconnect, lock-wake | `android-v07` (attempt-1), `android-wg-idle` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-packet-pump` | cancel-active-flow | `android-cancel-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-packet-pump` | resource-recovery | `android-resources-v07` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `wireguard-packet-pump` | idle-device-restart | `android-wg-idle` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `tun-sniffing` | decoy-sni-address, domain-rule-refusal, http-host-route, saved-profile-migration, sniffed-name-dial, tls-sni-route | `android-sniff` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `profile-import` | vmess-link-plain, xray-json-subscription, invalid-input-redaction | `android-import` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `legacy-regression` | header-custom, realm, sudoku, vless-reverse, xdns, xdrive, xmc | `android-smoke-v010` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `legacy-regression` | http, hysteria2, shadowsocks-aead, shadowsocks2022, socks, trojan, vless-reality, vmess, wireguard, xhttp-h1, xhttp-h2, xhttp-h3 | `android-legacy-v010` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `legacy-regression` | masque, mkcp | `android-v010` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `legacy-regression` | xicmp | `android-xicmp` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `vless-encryption` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery | `android-shared` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `ip-on-demand` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery, asis-negative-and-recovery | `android-shared` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `xhttp-download-session` | both-tun-backends, tcp-udp-domain-routed-dns, close-recovery | `android-shared` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `cancellation` | local-active-close, remote-eof-within-bound | `android-cancel-tcp-v09` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `cancellation` | delayed-udp-cancel, traffic-recovery | `android-cancel-udp-v09` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
| `host-adapter-projection` | included-uid-tcp-udp, controls-complete | `android-shared` (attempt-1) | 166e1537 (0.12.0 candidate): Device Gate APK a2aec178…, libxray_ffi.so arm64 2ac97ffd… |
