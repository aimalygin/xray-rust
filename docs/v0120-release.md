# 0.12.0 release record

[Candidate `166e1537`](https://github.com/aimalygin/xray-rust/commit/166e1537fc4fe1bd0e7a54f09a10cb5963c751bc)
passed [all 13 applicable CI jobs](https://github.com/aimalygin/xray-rust/actions/runs/49917526536).
The [device report](device-results/2026-12-17-v0120-candidate/README.md)
and [archive record](releases/v0.12.0-device-evidence.json) identify the
builds tested. The [release process](release-process.md) defines the
remaining checks, tags and package publication order.

## Scope

The core reference is Xray-core v26.11.9 (`676eaf66`). This cycle includes
TUN queue and flow handling, XHTTP H2 memory and latency, WireGuard timestamps
and connection shutdown, UDP routing, DNS and configuration compatibility.
C ABI 1.19 appends five TUN counters. Swift and Kotlin expose loop turns,
stack polls, descriptor reads, reads that would block and writes.

The larger WebSocket frames, full-cone SOCKS inbound, general key casing and
unknown-key changes, WireGuard in a chain and binary size reduction are deferred
to 0.13. The Apple CI code size report is informational. ECH remains outside
the supported configuration surface.

### Idle balancers

This release includes the observatory changes from #383. The original draft conflicted
with later development. The two code commits from #383 were reapplied
with their authorship, with the changelog moved to a fragment.

On 2026-12-16 the Samsung ran the same probe-only VPN and two `freedom`
outbounds in one round-robin balancer. Both were observed concurrently
every ten seconds against a local HTTP endpoint returning 204. Both builds
made two initial requests. In 65 seconds with the display asleep (Android
`Dozing`), the server then saw twelve requests from the original build
and zero in each of two runs with #383. After wake, a TCP echo through
the balancer succeeded and both checks reached the server within 0.3 s
of issuing the probe command. This measures requests while idle. It
does not establish battery savings or CPU savings.

## Preparation

- [x] Publish the three forks from clean core `72c1f8577b327b1629cbb3cf2c8b4b35a2da61c2`
  after dry runs. The downloaded `xray-h2` 0.4.2001, `xray-gotatun` 0.9.101
  and `xray-smoltcp` 0.14.3 archives matched both the local packages and
  the registry checksums. [#462](https://github.com/aimalygin/xray-rust/pull/462)
  pins the [SHA-256 values](../scripts/check-vendored-published.sh).
- [x] Verify the module size report on Apple CI and the explicit fixed-window
  regression test in [#463](https://github.com/aimalygin/xray-rust/pull/463).
- [x] Complete SDK [#71](https://github.com/aimalygin/xray-rust-mobile/pull/71)
  for the pre-candidate ABI sync, DNS changes and `v012` evidence selector.
- [x] Run the [phone trials](v012-release-evidence.md#mobile-checks-before-the-release-campaign).
  Assess throughput, CPU, footprint, latency, drops and failures before making
  any change to MTU 1500 or the default worker count. A trial on development
  sources does not count toward the release archive.

## Exploratory phone trials, 2026-12-16

Keep the existing MTU and worker defaults for the candidate. The tests used
the production code of `72c1f857`, a release ARM64 library and development
hosts with the [#464](https://github.com/aimalygin/xray-rust/pull/464)
instrumentation under development. They used Xray-core v26.11.9 on a Wi-Fi
Mac, VLESS over XHTTP H2 with TLS and no fixed receive window. These numbers
describe that setup only. See the [candidate runs](device-results/2026-12-17-v0120-candidate/README.md#tun-throughput-and-memory) for the final measurements.

The iPhone 17 Pro Max used the Mobile profile and the Samsung SM-A145F used
MobilePlus. The table shows the 64-way upload, eight-way download, download
CPU cost and peak memory over the whole session. Each stage moved 32 MiB.
Downloads are medians of three stages on iOS and one stage per setting on
Android. CPU time is for the tunnel process. Memory is the iOS extension's
kernel lifetime footprint peak or the Android app's sampled RSS.

| Host and backend | MTU | Workers | Up MiB/s | Down MiB/s | CPU ms/GiB | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| iOS FD | 1500 | 6 | 6.09 | 5.54 | 15,790 | 25.25 |
| iOS FD | 1500 | 2 | 6.00 | 3.58 | 8,624 | 23.14 |
| iOS FD | 4000 | 6 | 6.80 | 3.20 | 13,953 | 23.14 |
| iOS FD | 4000 | 2 | 6.12 | 5.04 | 14,701 | 20.08 |
| Android FD | 1500 | 6 | 6.01 | 2.71 | 220,409 | 186.59 |
| Android FD | 1500 | 2 | 6.05 | 3.18 | 148,637 | 181.22 |
| Android FD | 4000 | 6 | 5.47 | 3.99 | 138,573 | 189.28 |
| Android FD | 4000 | 2 | 4.31 | 2.76 | 102,970 | 182.37 |
| Android packet pump | 1500 | 6 | 6.39 | 3.03 | 487,708 | 181.95 |
| Android packet pump | 1500 | 2 | 5.47 | 2.17 | 466,744 | 178.84 |
| Android packet pump | 4000 | 6 | 3.75 | 2.08 | 280,906 | 184.29 |
| Android packet pump | 4000 | 2 | 3.01 | 2.77 | 246,405 | 180.96 |

All twelve completed configurations reported zero TUN drops. The Android
FD 4000/2 run completed on the phone during an ADB outage. Its full samples
and completion record were retrieved after USB reconnection. The iOS series
shown here used a five-second settle time and a kernel peak counter. Earlier
two-second trials included a first-exchange timeout at both 1500/6 and
4000/2 and a network error 53 at 4000/2. The five-second series still
recorded a loaded exchange of 5.37 s at 4000/6. Throughput varied widely
even within the same session.

In separate `stream-one` trials, each of three sessions completed three
96-way downloads of 1 MiB per connection. At 1500/6 the two sessions peaked
at 12.28 and 13.85 MiB and at 4000/2 the peak was 11.92 MiB. The first
three attempts at 1500/6 had timed out before the load began. The last two
successful sessions kept the Mac's Wi-Fi active as in the
[previous LAN diagnostic](device-results/2026-11-17-v0101-candidate/diagnostics/arp-first-exchange.md).
A loaded exchange still took 2.50 s at 1500/6. These probes include opening
a fresh TCP connection. This setup cannot establish the cause of the
timeouts or rule out a regression on the affected REALITY connection.

### Loaded latency with REALITY

A separate comparison used the same iPhone and XrayClient instrumentation
with two release libraries. The control was `a44b3bbf`, the parent of #461.
The other was `72c1f857`, which adds #461 and an FFI test change. The Mac
hosted the v26.11.9 server and a synthetic endpoint. Both builds used VLESS
over REALITY with XHTTP `auto`, no fixed window, MTU 1500 and six workers.
Each build ran three sessions of three 96-way downloads, 1 MiB per flow.
Both completed all nine batches with zero TUN drops or failed exchanges.

| Metric | Before #461 | With #461 |
| --- | ---: | ---: |
| Median batch throughput, MiB/s | 6.915 | 15.778 |
| Highest extension footprint, MiB | 19.64 | 16.27 |
| Median loaded exchange, ms | 24.33 | 67.05 |
| Loaded p95, ms | 1128.52 | 1085.92 |
| Longest exchange, ms | 4065.63 | 1162.00 |
| Exchanges above one second | 19/315 | 9/86 |

Each timed exchange opened a new TCP connection. Latencies pool individual
samples. Longer batches yielded more samples. The sessions with #461 ran
first. Wi-Fi conditions and the order of the runs can affect the comparison.
The median transfer rate was higher and the worst delay was shorter with
#461, but both the median delay and the fraction above one second increased.
The owner chose this test profile on 2026-12-16. It does not reproduce Ookla
Multi on the affected connection or establish that the problem is resolved.

## Candidate and evidence

The measured tree is `c348a499edbc6058271967f00408971d0c04ebda`.
[SDK #72](https://github.com/aimalygin/xray-rust-mobile/pull/72)
pins it at `b86a705aba6da0800f80f400c9ae731d87f90349`.
The core tag must identify that core commit even after this report lands.

- The two physical phones supplied 11 iOS and 14 Android scenarios.
  Both Android backends passed lock/wake and the WireGuard idle restart.
  The [owner decisions](releases/v0.12.0-owner-decisions.json) keep
  mobile data off. Both `file-descriptor` and `packet-pump` omit
  `wifi-cellular-wifi` and `xhttp-h3-network-change`. All four iPhone
  WAN runs completed, with the third attempt counted for WireGuard.
- All nine synthetic REALITY batches completed on iPhone. One latency
  probe failed. Two other TLS runs ended early and are retained.
  The before/after experiment used the parent of #461. It does not
  establish the behavior of Ookla Multi on the affected connection or
  compare the phone directly with 0.11.0. Keep the current TUN defaults.
- The [five-engine gate](v012-release-evidence.md) passed 48 rows and
  recorded 95. Three earlier campaigns exceeded the 3% SOCKS upload
  noise cap. Campaign four measured 1.28%. XHTTP H1 downloads used
  15.46% more instructions per GiB than Xray-core by the paired ratio.
- The [separate three-engine group](benchmarks/results/2026-12-17-v26.11.9-three-engine/README.md)
  updates the ten headline workloads and README figures.

See the [changelog](../CHANGELOG.md) for the effects of small reads,
the initial HTTP/2 receive window and mixed-load latency. The SDK tag
and KMP pin follow publication of their upstream artifacts.
