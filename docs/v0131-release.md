# 0.13.1 release preparation

A patch release with two fixes on top of [0.13.0](v0130-release.md). It is not
published. The core and the SDK follow the [release process](release-process.md),
then the KMP library is released and the README examples, the
[status](status.md) and the [roadmap](roadmap.md) move to 0.13.1. This page holds
what is specific to this release.

The candidate is the merge of the pull request that adds this page. Every later
step binds to its commit and tree.

## Scope

The core reference stays Xray-core v26.12.22 (`cb0b20ee`) and the C ABI 1.20. No
configuration field and no C, Swift or Kotlin function changes. The comments on the
network-change call do, in the C header and in the Swift and Kotlin sources, so the
SDK takes those files again and the SDK and KMP pin a new header checksum.

- **Return of the network over QUIC**
  ([#509](https://github.com/aimalygin/xray-rust/pull/509)). Flows over Hysteria
  and XHTTP over HTTP/3 come back soon after the network does, once the host has
  reported the change. Before, they could go on failing for many seconds. MASQUE
  and XDRIVE over HTTP/3 take the same changes, but MASQUE still waits for a tunnel
  the server has dropped. An XHTTP flow over HTTP/3 also follows the server to
  another address. The pull request has the causes and the measurements.
- **Classic Shadowsocks AEAD**
  ([#507](https://github.com/aimalygin/xray-rust/pull/507)). A download no longer
  breaks when a read stops inside a record of one or two bytes. The fault came
  with 0.12.0.
- **Fork.** `xray-quinn-proto` 0.11.1902, which has a part of #509, was published
  on 2026-12-31 from `5ee5ecff`
  ([#511](https://github.com/aimalygin/xray-rust/pull/511)).

What changes for hosts: report a change of the network once it has settled, not on
every path update. Each report starts a QUIC connection that is still being dialed
over, up to eight times for one dial. See [FFI](ffi.md#network-changes).

## Qualification

- [ ] Full CI on the candidate.
- [ ] The [performance gate](v013-release-evidence.md) on the candidate. Its
  previous release is now 0.13.0.
- [ ] The device evidence of the `v013` profile. Which runs are made again and
  which are carried over from the
  [0.13.0 campaign](device-results/2026-12-30-v0130-candidate/README.md) is the
  owner's decision.

What the two fixes touch on a phone:

| Change | Checks that exercise it |
| --- | --- |
| #509, the return of the network | On the iPhone, `wifi-cellular-wifi` of Hysteria2 and `xhttp-h3-network-change`. On the Samsung, which has no cellular service, Wi-Fi off and on under the VPN, which the archive does not require |
| #509, every QUIC connection | The `hysteria2`, `xhttp-h3` and `masque` cases of `legacy-regression` and the other `hysteria2` transitions, on both phones. All of them dial through the changed code and the new fork |
| #507 | The `shadowsocks-aead` case of `legacy-regression`, as a check that nothing else broke. Unit tests cover the cut record itself |

Before this page, a build of `main` with both fixes went through the Wi-Fi drops
over XHTTP/3 and Hysteria2 on the Samsung. The results are in #509. They do not
stand in for the candidate's own runs.

Not checked so far:

- on any phone: the iPhone with the fixes, a move between Wi-Fi and cellular with
  them, a server whose address differs between two networks, and classic
  Shadowsocks AEAD with its fix;
- on a phone or a host: MASQUE and XDRIVE over HTTP/3 after an outage. No scenario
  of the archive covers it.

## Known limits

The [limits of 0.13.0](v0130-release.md#scope) stay, except the two this release
is about: the broken Shadowsocks AEAD downloads, and the XHTTP H3 and Hysteria2
exchanges that failed or waited after Wi-Fi returned on the Samsung. What #509
leaves as it was in 0.13.0:

- Hysteria, and MASQUE and an XDRIVE storage over HTTP/3, go on with a connection
  to the server's old address until it times out.
- After an outage longer than the idle timeout, 30 seconds by default, new flows
  over MASQUE on HTTP/3 wait for the old tunnel to time out.
- The time a phone sleeps does not count towards that timeout. After a long sleep
  new flows may be given a connection the server has dropped, until the rest of the
  timeout has passed.
