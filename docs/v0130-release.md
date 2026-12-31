# 0.13.0 release record

[Candidate `dba184ba`](https://github.com/aimalygin/xray-rust/commit/dba184baeceabfc6eb9864177e7da8d9d2254423)
passed [its full CI](https://github.com/aimalygin/xray-rust/actions/runs/52632167947).
The [device report](device-results/2026-12-30-v0130-candidate/README.md) and
[archive record](releases/v0.13.0-device-evidence.json) identify the builds
tested. The [release process](release-process.md) defines the checks, tags and
package publication order.

## Scope

The core reference is Xray-core v26.12.22 (`cb0b20ee`). See the
[migration record](xray-core-v26.12.22-migration.md) and the
[changelog](../CHANGELOG.md). C ABI 1.20 adds `xray_core_network_changed` with
capability bit 32 and raises the TCP stream limit that
`xray_core_set_hysteria_stream_limits` accepts from 256 to 1024. The default stays
64, and the UDP range stays 1 to 128.

Some configurations behave differently from 0.12.0:

- `mux` over Trojan and Shadowsocks is ignored with a warning. Shadowsocks UDP then
  goes as datagrams to the server's port, not through WebSocket or gRPC, and UDP/443
  is no longer refused. In a chain, a VLESS, VMess, Trojan, Shadowsocks or SOCKS hop
  still carries that UDP. Through an HTTP proxy or a freedom outbound it now fails.
- Bandwidths are decimal. A value in `mbps` is 4.6% lower than before, in `kbps` 2.3%
  and in `gbps` 6.9%. A `brutalUp` or `brutalDown` near the minimum, such as
  `512 kbps`, now fails the configuration. So do an XHTTP `scMaxEachPostBytes` that is
  negative or starts at 0 and an invalid TUN `guid`.

Known limits of this release, with the
[owner's decisions](releases/v0.13.0-owner-decisions.json):

- The `xmc` mask and the `template` and `google-drive` services of `xdrive` do
  not work with Xray-core v26.12.22 servers. `local` and `s3` do.
- The switch between Wi-Fi and cellular was tested on the iPhone only, with VLESS +
  REALITY, Hysteria2, XHTTP H3 and WireGuard. No phone made that switch with gRPC,
  XHTTP over HTTP/1.1 or HTTP/2, or Mux.Cool, whose pooled connections the new call
  retires. The
  Samsung has no cellular service, so both Android backends omit
  `wifi-cellular-wifi` and `xhttp-h3-network-change`. Wi-Fi was switched off and on
  under the VPN there instead, and traffic returned after all 30 drops. The
  [report](device-results/2026-12-30-v0130-candidate/README.md#checks-of-what-0130-changes) has the times.
- Classic Shadowsocks AEAD can fail in the middle of a download when a record of
  one or two bytes is cut by a read. The connection breaks with an error or, more
  rarely, the stream ends early without one. The fault came with 0.12.0.
  Shadowsocks 2022 is not affected. The fix,
  [#507](https://github.com/aimalygin/xray-rust/pull/507), is planned for 0.13.1.
- With dozens of parallel uploads over XHTTP H2 on iOS, one or two sometimes wait
  for about five seconds before they go on. 0.12.0 had slow bursts about as often.
  Two bursts of the candidate took 35.8 s and 10.2 s. The cause is not known. The
  [report](device-results/2026-12-30-v0130-candidate/README.md#slow-bursts-of-parallel-uploads) has the
  measurements.
- The TUN takes 128 DNS queries at once on the phone profiles, 64 on `LowMemory`,
  and answers SERVFAIL past that. Safari sends three for each name, so about 42 new
  names fit at once when the tunnel answers from `dns.servers` itself.
- WireGuard and MASQUE carry up to 256 TCP flows on `Mobile` and `MobilePlus` instead
  of 64. `LowMemory` keeps 32. With all 256 receiving, their buffers may hold 16 MiB
  instead of 4, and as much again if applications read slowly. The iPhone ran 96 at
  once over WireGuard. The Samsung ran at most 32, and MASQUE was not loaded on a
  phone.
- On the Samsung, exchanges over XHTTP H3 could still fail 10 to 15 s after Wi-Fi
  returned, as with 0.12.0. The slowest Hysteria2 drop took 12.5 s until both TCP and
  UDP had passed, and 0.12.0 has no Hysteria2 result to compare with. The iPhone had
  no failed exchange after its switches.
- On the phone profiles, a few parallel XHTTP H2 downloads on a fast, distant path get
  smaller windows than in 0.12.0, about 2 MiB each for three.
- XHTTP over HTTP/1.1 downloads cost about 19% more instructions per GiB than
  Xray-core v26.12.22. v0.12.0 costs the same in this campaign. Its release page
  gave 15% against v26.11.9.

## Preparation

- [x] Publish `xray-smoltcp` 0.14.4 and `xray-quinn-proto` 0.11.1901 from
  `a587341d` and pin their [SHA-256 values](../scripts/check-vendored-published.sh).
- [x] Prepare the checker, the workflow, the performance contract and the
  fixtures in [#504](https://github.com/aimalygin/xray-rust/pull/504).
- [x] Merge the release commit in [#505](https://github.com/aimalygin/xray-rust/pull/505).
- [x] Pin the candidate in SDK [#76](https://github.com/aimalygin/xray-rust-mobile/pull/76)
  with ABI 1.20 and the `v013` evidence profile.
- [x] Pass the [five-engine gate](v013-release-evidence.md) on the candidate:
  48 rows gated, 95 recorded.
- [x] Pass the device campaign on both phones, with the Android transitions above
  omitted. The [report](device-results/2026-12-30-v0130-candidate/README.md) has the runs and the
  [attempts outside the counts](device-results/2026-12-30-v0130-candidate/failed/README.md).

## Publication

To be filled in after the tag.
