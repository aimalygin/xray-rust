# 0.12.0 release preparation

As of 2026-12-16 the core, mobile SDK and KMP library are in development.
The last published set is 0.11.0. The [release process](release-process.md)
defines the build, tag and publication order.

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

Include the observatory changes from #383. The original draft conflicted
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
describe that setup only. Run the matrix again on the exact candidate.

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

The owner asked to keep mobile data off on the Samsung. Record both
`wifi-cellular-wifi` and `xhttp-h3-network-change` as untested for each
Android backend. Lock and wake remain required on both backends. Test
network changes on the iPhone.

- [ ] Close the scope, prepare version 0.12.0, consolidate `changelog.d`,
  regenerate the configuration contract, merge and record the exact revision
  and tree. Run full candidate CI and pin the SDK to this revision.
- [ ] Use the [v012 checker](../scripts/check-v012-release-evidence.py) and
  [performance gate](v012-release-evidence.md) for the exact candidate.
  Retain the [0.11 device scenarios](v0110-release.md#evidence-contract)
  on iPhone and both Android TUN backends, including sniffing, lock/wake,
  idle restart and network changes. Disclose any permitted Android omissions
  separately for each backend. Keep the TUN trial results with the raw
  measurements. Preserve failed attempts and identify the runs counted.
- [ ] Repeat the multi-connection iOS test for #454 and #461. Record the
  transport, effective window policy, memory peak and latency during load.
  Include the slow-reader CPU cost, initial window and mixed-load latency
  in the limitations. Recompute the comparisons on the candidate.
- [ ] Refresh the three-engine comparison with sing-box and the README
  figures. Keep it separate from the five-engine gate.
- [ ] Validate and publish the evidence, decisions and dated device report.
  Tag the exact candidate and verify the immutable core release assets.
- [ ] Pin the annotated core tag in the SDK, prepare and verify its binaries,
  publish and check SwiftPM and Maven consumers. Pin KMP to the published
  SDK tag and actual binary digests, then verify and release KMP.
