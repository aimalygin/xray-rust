# v0.12 evidence collection: the performance gate

The [0.12.0 campaign](device-results/2026-12-17-v0120-candidate/README.md)
passed 48 gated rows and recorded 95 on the measured core commit.
The first complete A/A campaign on 2026-12-07 set the thresholds.
Six classes are in mode `gate`. Throughput, latency and peak footprint
remain in mode `record`. The device part of the
v0.12 profile retains 0.11's scenarios for [0.12.0](v0120-release.md#candidate-and-evidence).
If an Android scenario omits a network change allowed by the
[device policy](v0110-release.md), the archive's `known-limitations` must
name Android and each omitted transition (`wifi-cellular-wifi` or
`xhttp-h3-network-change`). A run on one backend covers only that backend.

0.12 replaces two parts of the 0.11 evidence: the release comparison against the
previous release (`run-v011-release-comparison.py`), and the three measurements
against Xray-core (`run-v08-protocol-comparison.py --suite v011`). Both
measured too little to see slow growth:

- memory was the sampled peak RSS of one flow. Most of what grew between 0.9
  and 0.11 was clean code pages, which RSS counts and the iOS footprint does not;
- each release was compared with the one before it, so a budget of 110 % allowed
  10 % more every release, and a regression only had to be named;
- every release compared a different set of protocols with Xray-core's client.

This page describes 0.12 as it was collected. Its contract is now the frozen
`scripts/perf-gate-contract-v012.json`; `scripts/perf-gate-contract.json` is
[0.13's](v013-release-evidence.md).

## What the campaign measures

One campaign on the release Mac runs five clients ("engines"), in an order that
rotates every round:

| engine | what it is |
| --- | --- |
| `cand` | the candidate |
| `copy` | a byte-identical copy of the candidate: the A/A control that measures the noise of this campaign |
| `anchor` | a build of the published `v0.9.0` tag |
| `prev` | a build of the published `v0.11.0` tag |
| `xray` | the pinned Xray-core v26.11.9 client |

Each round starts a fresh pinned Xray-core server with fresh keys.

**Throughput and CPU (family T)**, one SOCKS flow per case, 5 rounds:

- protocols: socks, Shadowsocks AEAD, Shadowsocks 2022, VMess, Trojan, VLESS
  with REALITY, XHTTP over HTTP/1.1, HTTP/2 and HTTP/3, Hysteria2, WireGuard,
  mKCP and MASQUE as the device fixtures configure them; VLESS over WebSocket
  and over gRPC with TLS for instructions only;
- download and upload: instructions per GiB and MiB/s;
- full duplex: MiB/s, peak footprint, instructions (recorded);
- 1000 TCP echoes of 1 KiB: p95 (recorded for XHTTP over HTTP/1.1 and mKCP,
  whose latency is a pacing constant);
- 1000 UDP echoes of 1200 bytes: instructions per round trip.

The harness reads the client's exact counters around the transfer window
(`"counters": true` in a `protocol-run` request): instructions, cycles, system
calls, context switches, footprint and its lifetime peak, and the time spent on
each class of core.

**Memory (family M)**, 3 rounds, read from outside the process
(`proc_pid_rusage` footprint and lifetime peak; live heap by `heap -s`):

- idle: a typical client config (SOCKS and HTTP inbounds, a REALITY outbound,
  routing and DNS), 5 s after start;
- held flows: 100, then 1000 idle flows in one process, SOCKS to freedom and
  SOCKS to VLESS over TLS; footprint per flow at 1000;
- bursts, then the flows held open 15 s: freedom 48 × 256 MiB down; XHTTP H2
  packet-up 1 × 256 MiB up with the real `scMaxEachPostBytes` default; Hysteria2
  8 × 64 MiB up; WireGuard 8 × 16 MiB up. Peak footprint and live heap;
- the held freedom flows and the bursts again with `XRAY_TUN_PROFILE=mobile`, for
  `cand` and `prev` (recorded: 0.9.0 has no such memory class).

Footprint 15 s after a burst's flows close is recorded, not judged: the
macOS allocator returns freed pages late and at random.

The contract (`scripts/perf-gate-contract.json`) lists every row, its class and
its reference. Linux records and gates nothing in 0.12.

## The command

```bash
python3 scripts/run-perf-gate.py --campaign <dir> --build \
  --reference <pinned xray> --go <go tool> --output <new dir>
```

`--build` makes the four isolated builds (`build-isolated-release.py`: the
candidate, v0.9.0, v0.11.0 and the candidate's `xray-bench`) when the campaign
directory lacks them. `--go` names the `go` tool that reads the reference's
build identity. The run refuses to start beside a leaked engine.

An ambient compiler (the collector's list, including `ANECompilerService`,
the system's Neural Engine compiler) spoils a sample, not the campaign. A run
whose only fault is a compiler seen during it is discarded: it gives no
sample, stays in `manifest.json` marked `discarded` with what was seen, and
its files are renamed `NAME.discarded-N`. The same case, engine and round
then runs again once the ambient check has seen no compiler for 20 s in a
row. A compiler seen before the first run or before a round waits the same
way. Bounds: 5 attempts per run, 60 discarded attempts per campaign, and 15
minutes of waiting for a quiet machine; past any of them the campaign fails.
Any other fault (a non-zero exit, a leaked or surviving process, a bad
value, the reference server exiting) ends the campaign at once, also when a
compiler was seen too.

It writes `perf-gate.json` and prints the checker's verdicts. The archive is
`release` scope only for a complete run (every row, the contract's rounds,
1000 held flows, no `--smoke`), however many attempts were discarded on the
way; the manifest's `discarded_attempts` counts them and the collector prints
the count at the end. Anything else is `diagnostic` and is never release
evidence. A complete campaign takes about 2 h 15 min of a quiet Mac
(estimate: T 5 rounds of about 13 min, M 3 rounds of about 22 min), plus
any repeated runs and waits for a quiet machine.

`--family`, `--protocol`, `--traffic`, `--rounds`, `--held-flows`, `--smoke`
and `--keep-going` exist for diagnosis.

## How a row is judged

`python3 scripts/check-perf-gate.py <perf-gate.json>` (the collector runs it):

- The reference of a row is the better of `anchor` and `prev`. Total drift from
  0.9.0 is bounded by one threshold, and an improvement since 0.9.0 cannot be
  given back at once. A row 0.9.0 cannot run (mKCP, MASQUE) is judged against
  `prev` alone. So is every UDP row: the family's `engines` in the contract
  leave the anchor out. The 0.9.0 build hangs past the 120-second limit on
  UDP now and then: in three runs of five over XHTTP on HTTP/2, and in one
  of 26 over the other transports in the third campaign (VLESS with
  REALITY), while 0.11.0 and the candidate hung in none. A failed run ends a
  campaign, so UDP is not run at 0.9.0 at all. The contract's `rowOverrides`
  can take a single row off the anchor the same way (`"anchor": "prev"`);
  none is set.
- A/A = |median(copy) / median(cand) − 1|. A row fails when the candidate is
  worse than its reference by more than max(floor, 2 × A/A). An A/A above the
  class cap marks it noisy (re-run) unless the candidate is better by more than
  2 × A/A.
- A class in mode `record` prints what it would say; a class in mode `gate`
  fails the run. A `gate` class without a floor and a cap is refused, and a
  row of a `gate` class that has no A/A control or no reference is MISSING,
  never a pass.
- A row may carry a factor N or an absolute ceiling, both positive numbers.
  A factor needs `prev`: at most 1/N of it where lower is better (the
  release's "several times better"), at least N times it where higher is
  better. A ceiling is an absolute bound in the row's own unit (for
  `burst-held-heap`, the live heap of the whole process in KiB, not per
  flow) and applies to lower-is-better rows only. Both bind in every mode.
- A row the contract names but the archive lacks fails, and so does a row
  with fewer rounds than the contract's minimum for any engine, Xray-core
  included. Samples must be finite numbers between 1e-6 and 1e12.
- A row behind Xray-core's client by more than its limit, in a `gate` class,
  must be named in the release's known limitations. The check is a substring
  match on the row id.
- The contract itself is checked: the direction (`lower` or `higher`), class
  names, protocol sets, overrides (only `factor`, `ceiling` and `class`, and
  only for rows that exist).

The v0.12 evidence checker (`check-v012-release-evidence.py`) runs the same
checker on the archive's `perf-gate` artifact. It uses the repository's contract
and exceptions, never numbers from the archive, and requires `release` scope,
this candidate and this contract. It also checks the archive's `engines`:
`anchor` and `prev` built from the contract's revisions, `cand` from the
release commit, `copy` byte-identical to `cand`, `xray` from the pinned
commit. The collector runs the same identity check on a release archive before
it writes it.

## A failing row

The release checker judges one archive, and only a complete campaign writes a
release archive. A failing row is cleared in one of two ways:

1. a new campaign in which the row passes (after a fix, or on a quieter
   machine if the failure was noise); or
2. an exception in `scripts/perf-gate-exceptions.json`: the row id, the
   release it is for (the contract's `release`), the reason, the pull request
   or decision it refers to, who decided, and one bound: the worst percent of
   the reference it accepts (`maxPercentOfReference`) or the worst median
   (`worstValue`). It excuses a FAIL within that bound for that release only;
   NOISY and MISSING are never excused. An exception whose row passes is stale
   and fails a release run, so it has to be removed.

A targeted re-measure of one failing row, merged into the release archive, is
not there yet: `--family`, `--protocol`, `--traffic` and `--rounds` give a
diagnostic archive that helps decide, but is not evidence.

## Setting thresholds from an A/A campaign

Before the first release campaign, run the same command on `main` while the
Mac is quiet. For each class, take the largest A/A median seen on its rows; set
`floorPercent` to at least that, `capPercent` to the A/A beyond which a
campaign is too noisy to judge, and the mode to `gate`. Set each burst row's
`ceiling` (live heap, KiB) from the measured post-fix level plus that margin.

### The first campaign (2026-12-07)

Collector and contract at `bceb64b9`; candidate and its copy built from
`b60501da`, whose product code is main `74471c25`; release scope, 143 rows,
2 h 35 min. The Mac was in use the whole time (load 3 to 7); three attempts
were discarded for a compiler seen beside them and repeated. A/A is per row,
in percent.

| Class | Rows | A/A median | A/A largest | Mode | Floor / cap |
| --- | --- | --- | --- | --- | --- |
| `instr-stream` | 20 | 0.40 | 2.05 | gate | 2.5 / 3 |
| `instr-quic` | 6 | 0.35 | 0.80 | gate | 2 / 5 |
| `instr-other` | 15 | 0.32 | 0.79 | gate | 2 / 5 |
| `per-flow` | 2 | 0.26 | 0.42 | gate | 2 / 1 |
| `idle-footprint` | 1 | 0.89 | 0.89 | gate | 3 / 3 |
| `residue` | 4 | 0.03 | 0.04 | gate | 2 / 1 |
| `peak-footprint` | 17 | 1.63 | 5.61 | record | |
| `throughput` | 39 | 1.21 | 9.03 | record | |
| `latency` | 11 | 5.37 | 18.69 | record | |

- `mkcp-ul-instructions` had an A/A of 7.0 %, nine times the next row of its
  class. A row override moves it to the `recorded` class; it is the 16th row
  of `instr-other` and is not in the table.
- Each burst row's held heap has a `ceiling` about 10 % above the measured
  level, on the mobile rows too (a ceiling binds in any class):

  | Row | Measured (KiB) | Ceiling (KiB) | Reference (KiB) |
  | --- | --- | --- | --- |
  | `freedom-burst-held-heap` | 288.0 | 320 | 5,448 (0.11.0) |
  | `xhttp-h2-packet-up-burst-held-heap` | 455.1 | 500 | 2,620 (0.9.0) |
  | `hysteria2-burst-held-heap` | 379.0 | 420 | 1,328 (0.9.0) |
  | `wireguard-burst-held-heap` | 321.5 | 355 | 19,828 (0.9.0) |

- No row has a `factor`: what improvement a release must show against the
  previous one is a product decision, not a measurement.
- Peak footprint, throughput and latency stay in mode `record`: their A/A on
  this Mac would need floors of 6, 9 and 19 %, which would judge nothing. A
  campaign on a quiet Mac may set them.
- With `instr-stream` in mode `gate`, a row behind the Xray-core client by
  more than its limit must be named in the release's `known-limitations`.
  The campaign has one: `xhttp-h1-dl-instructions` (9,665 million
  instructions per GiB against 7,961; 0.11.0 took 10,468).
- The archive of this campaign judged by this contract: 48 rows pass, 95 are
  recorded, none fails.

## CLI code size in CI

The `apple` job measures the release CLI for `aarch64-apple-darwin` with the
workspace's usual ThinLTO and symbol stripping. The job summary shows the
15 largest modules and dependencies. Download `cli-code-size-<commit>`
for the full `cli-code-size.json`. Size changes are informational. A missing
or unreadable report fails the job.

To compare two downloaded reports on any host, run

```bash
python3 scripts/report-code-size.py compare before/cli-code-size.json after/cli-code-size.json
```

The comparison includes additions and removals and shows the 15 largest
changes by absolute byte count. Use matching Rust and Xcode versions. Both
versions and the revision are in each report.

To collect a report locally on macOS, run the following from a clean checkout.
Use a different target directory for each checkout. Keep the map alongside
the build since Cargo can skip a link when its inputs are unchanged.

```bash
export MACOSX_DEPLOYMENT_TARGET=11.0
cargo rustc --locked --release -p xray-cli --bin xray-rust --target aarch64-apple-darwin \
  -- -C link-arg=-Wl,-map,"$PWD/target/cli.map"
python3 scripts/report-code-size.py collect target/cli.map \
  --revision "$(git rev-parse HEAD)" --output target/cli-code-size.json
```

`textBytes` is the size of the Mach-O `__TEXT,__text` section in the link
map. Only live symbols in that range count. Aliases share one range.
`modules` groups the bytes by the first Rust path in the symbol, down to
the first module for `xray_*` crates. Drop glue uses the type's path where
available. Native objects use the enclosing Rust archive. `other` groups
unrecognized symbols and `unmappedBytes` covers gaps such as alignment.
The module counts plus the gaps sum to `textBytes`.

Attribution is approximate. Inlining charges code to its caller, and
generic functions can appear under `core` or `tokio` even when a change
in a workspace crate caused the growth. The section size measures linked
code. Resident pages and the iOS process footprint require separate
measurements.

## Mobile checks before the release campaign

The host campaign does not exercise the phone's TUN. The following checks
run separately. See the [device results](device-results/2026-12-17-v0120-candidate/README.md)
for the coverage and limitations of this release. The archive checker still uses the
[0.11 device scenarios](v0110-release.md#evidence-contract).

### XHTTP over HTTP/2 on iPhone

Check the download memory budget ([#454](https://github.com/aimalygin/xray-rust/pull/454))
and latency under load ([#461](https://github.com/aimalygin/xray-rust/pull/461))
together. Record the core commit and the linked framework's hash for each
build. Development builds may report the same version as the previous release.

1. Compare with 0.11.0 on the same phone, network, profile and test server.
   Confirm that the download uses HTTP/2 and the mobile memory profile.
   Leave [`h2StreamReceiveWindow`](config-compatibility.md#http2-stream-receive-window)
   unset on both carriers, including any effective `extra` settings. A fixed
   window would skip the behavior under test.
2. Run repeated multi-connection speed tests without restarting the tunnel
   between runs. Record each run's throughput, idle and loaded latency,
   and any disconnect. Keep the time series so that stalls within one run
   remain visible.
3. Record the extension's peak footprint and its recovery between runs when
   available. Check for a new provider process or a memory termination after
   a disconnect. Report missing measurements explicitly. The CLI's memory
   usage on macOS cannot establish how much room the extension has on iOS.

### TUN settings

Compare MTUs 1500 and 4000 with two and six runtime workers on the same
device. Keep each Android backend separate. Match the interface MTU to the
core through the adapter and record the effective values. Hold the transfer
size, profile, server and flow count constant across settings. Include a
single flow and 64 concurrent uploads to check queue pressure. Report both
MiB/s and CPU ms/GiB for the tunnel process, along with peak memory and
failed transfers. These trials leave the shipping defaults unchanged.

### Collecting the TUN trials

Use a private Wi-Fi network, the verified release builds of `xray-ffi`
and the Debug device apps. Keep both phones on external power. Run only
one transfer workload at a time. The synthetic destination `198.51.100.7`
routes through a local Xray-core v26.11.9 server to a bounded loopback
service. Start it from the core checkout with the Go tool on `PATH`.

```bash
python3 scripts/run-v012-tun-fixture.py --bind "$LAN_IP" \
  --reference-binary "$XRAY" --output "$TRIAL" --seconds 1800 --mode resources
```

The standard fixture uses VLESS over XHTTP H2 with TLS and `stream-up`.
Each stage moves 32 MiB. A single upload and 64 parallel uploads precede
eight parallel downloads. Each upload must earn an acknowledgement after
byte verification. Each client verifies the download. The fixture contains
ephemeral credentials. Share only the redacted results. Stop the fixture
after the run to remove the keys.

**Android.** Build `devicehost` and `deviceprobe` with
`-PdeviceGateApplicationIdSuffix=.v012trial`. Install both on the phone
named by `ANDROID_SERIAL`, unlock it and approve the system VPN prompt.
Only the probe UID enters the VPN. With USB debugging enabled, run

```bash
python3 scripts/run-v012-android-trials.py --fixture "$TRIAL/v07-probe.json" \
  --output "$RESULTS"
python3 scripts/summarize-v012-tun-trial.py "$RESULTS"/*.txt
```

Use a fresh directory per attempt. The driver accepts repeated `--backend`
and `--setting` filters. Keep each `.txt` with its matching `.csv`. CPU time
is read in the VPN service process and interpolated at the probe's transfer
boundaries using the same elapsed realtime clock. The RSS peak is sampled
at approximately 300 ms intervals and includes the host app.

**iOS.** Install the signed Debug XrayClient. Before each launch copy
`v07-probe.json` to the app's `Documents` directory. The probe deletes
the file on completion. Launch with `XRAY_V07_DEVICE_PROBE=1` and
`XRAY_V012_TRIAL` set to one of `1500-6`, `4000-2`, `1500-2` or `4000-6`.
Capture the console output. For example, with `UDID` and `APP_ID` set,

```bash
xcrun devicectl device copy to --device "$UDID" --domain-type appDataContainer \
  --domain-identifier "$APP_ID" --source "$TRIAL/v07-probe.json" \
  --destination Documents/v07-probe.json
DEVICECTL_CHILD_XRAY_V07_DEVICE_PROBE=1 DEVICECTL_CHILD_XRAY_V012_TRIAL=1500-6 \
  xcrun devicectl device process launch --device "$UDID" --terminate-existing \
    --console "$APP_ID" > ios-1500-6.log
python3 scripts/summarize-v012-tun-trial.py ios-1500-6.log
```

Wait for the final `complete` event and removal of the test VPN before
ending the console session. The phone repeats the download three times.
Each latency probe opens a fresh connection and times a small exchange.
The first idle probe can include a cold connection. CPU time and the kernel's
lifetime footprint peak belong to the extension. A missing peak is `null`.
If the extension process was reused, its peak may include an earlier run.

**High concurrency on iOS.** Start a second fixture with `--stream-one`
and set `DEVICECTL_CHILD_XRAY_V012_FANOUT=1` on launch. This substitutes
three 96-way downloads of 1 MiB per flow, using the same VPN session.
This TLS test isolates stream pressure. Record a separate real-network
Speedtest for the affected profile and keep failed launches alongside
the successful logs. Include summarized trials in the `benchmark-raw`
artifact of the exact candidate.

## Not there yet

These parts of the design are not built:

- the resident pages of the engine's own `__TEXT` (clean code);
- on Linux, a stand-in for the peak footprint and the `Rss` of the engine's
  `r-xp` mappings; the harness reads only `RssAnon + VmSwap` and context
  switches there, and Linux runs no campaign;
- the time per class of core printed next to a failing time-based verdict:
  the shares are recorded in the run manifest only;
- the live heap per held flow: the held rows judge footprint per flow, and
  the live heap is recorded per step only;
- a targeted re-measure of one row (above).

## What the gate does not catch

- Changes smaller than a threshold (e.g. about 90 KiB more per active
  download is a few percent of a one-flow peak).
- The phone: TUN path, Android RSS, the iOS footprint itself. This is the host
  footprint only, and the 0.9.0 anchor lacks the CLI's chained fixups (about
  0.5 MiB at idle).
- Linux-only code such as splice.
- Mux, HTTPUpgrade, the speed and memory of VLESS over WebSocket and gRPC
  (only their instructions are measured), connection setup, lossy or
  high-latency paths (everything runs on loopback).
- Freed pages the allocator has not returned.
- Defects present in both 0.9.0 and 0.11.0 that no ceiling or Xray-core
  comparison covers.
