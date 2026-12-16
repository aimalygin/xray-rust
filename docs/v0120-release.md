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
- [ ] Verify the module size report on Apple CI and the explicit fixed-window
  regression test in [#463](https://github.com/aimalygin/xray-rust/pull/463).
- [ ] Complete SDK [#71](https://github.com/aimalygin/xray-rust-mobile/pull/71)
  for the pre-candidate ABI sync, DNS changes and `v012` evidence selector.
- [ ] Run the [phone trials](v012-release-evidence.md#mobile-checks-before-the-release-campaign).
  Assess throughput, CPU, footprint, latency, drops and failures before making
  any change to MTU 1500 or the default worker count. A trial on development
  sources does not count toward the release archive.

## Candidate and evidence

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
