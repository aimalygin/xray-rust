# Three-engine measurements for xray-rust 0.12.0

On 2026-12-17 UTC the release Mac ran ten localhost workloads. We took
five samples for each supported combination, giving 27 series and 135
accepted runs. The machine was an Apple M6 (Mac18,5, 12 cores, 32 GB)
running macOS 27.2.1. These are process measurements on one machine.
The [release performance gate](../../../v012-release-evidence.md)
uses its own reference releases, workloads, counters and thresholds.

## Results

Each value is a median of five runs. For latency and setup, each run
contributes its median. Memory is the peak sampled resident set size.
The geodata setup chart shows the CONNECT phase alone, whereas the
table includes the TCP handshake and SOCKS negotiation.

| Scenario (↑ means higher is better) | xray-rust | Xray-core | sing-box |
| --- | ---: | ---: | ---: |
| Idle RSS, MiB | 5.2 | 27.9 | 30.8 |
| 100 idle SOCKS flows, MiB | 7.3 | 35.2 | 38.3 |
| 1,000 idle SOCKS flows, MiB | 17.4 | 79.1 | 76.0 |
| RSS with real geodata, MiB | 8.9 | 34.5 | unsupported |
| VLESS + REALITY + Vision bulk, Gbps ↑ | 17.5 | 16.1 | omitted |
| VLESS + REALITY + Vision CPU, ms/GiB | 470 | 640 | omitted |
| TCP round trip, µs | 34 | 36 | 34 |
| UDP round trip, µs | 28 | 40 | 29 |
| REALITY Vision XUDP round trip, µs | 73 | 89 | omitted |
| Plain TCP bulk through SOCKS, Gbps ↑ | 71.6 | 57.6 | 78.4 |
| Plain TCP CPU, ms/GiB | 144 | 190 | 127 |
| Reconnect burst setup, µs | 1,203 | 954 | 1,235 |
| Total setup with geodata, µs | 913 | 660 | unsupported |

At 1,000 idle flows xray-rust used about 22% of Xray-core's RSS.
For plain TCP, sing-box had the highest throughput and the lowest CPU
cost per GiB. Xray-core had the shortest reconnect time. The clients
acknowledge SOCKS CONNECT at different points in routing and dialing.
See [benchmark methodology](../../../benchmarks.md).

The two REALITY workloads omit sing-box v1.14.4 at the
[documented client compatibility boundary](../2026-10-30-v26.10.21-three-engine/README.md).
The routed geodata workload uses a topology outside this harness's
sing-box support. No missing value is counted as zero.

## Repetition and exclusions

The 1,000-flow cases were spaced 90 seconds apart and all three engines
completed. The first reconnect group stopped while opening an Xray-core
SOCKS connection with macOS error 49 (address unavailable). The earlier
xray-rust series in that same group is excluded. After waiting for ports
to clear, we reran the complete group in a fresh directory and waited
90 seconds before the remaining workloads.

## Inputs

| Binary | Source | SHA-256 |
| --- | --- | --- |
| xray-rust | `166e1537fc4fe1bd0e7a54f09a10cb5963c751bc` | `0d9857c15c98bd69d360d0b57838be0954db938281e5a8600465720ef4a687a3` |
| xray-bench | `166e1537fc4fe1bd0e7a54f09a10cb5963c751bc` | `adfd1f4c33023219aabace5848bae216fdc540e5f75043682ed14c15776ee48a` |
| Xray-core | v26.11.9 `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` | `d79f88c264fc0bde087d7b5506aaa69b2fa8e741a63fc6c24859cf1df446f555` |
| sing-box | v1.14.4 `c005f35300ce76427dc285481ec5695f5b179cd2` | `b163d69ea5a31bdffc40e2d49415330d383ca6399d6b19c1935eb7cb896577b5` |

[commands.sh](commands.sh) records the accepted command sequence,
build tags and geodata checksums. For a replay, set `CANDIDATE` to
the clean checkout, `REV` to its commit, `REF` to the pinned Xray-core
executable, `REL` to the campaign root with isolated builds in `perf/`
and `COMPARATORS` to the frozen sing-box checkout, binary and geodata
parent. The Xray-core binary is outside its checkout. Its provenance
uses the pinned executable hash and the Go build identity.

[inventory.json](inventory.json) maps original summary digests to the
published [chart inputs](chart-inputs/) after local path substitution.
Regenerate the figures from these files with
`HARNESS=/path/to/xray-bench bash render.sh /path/to/output`.

## Charts

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/memory-rss-dark.svg">
  <img alt="Peak RSS in MiB for 0, 100 and 1,000 idle connections. xray-rust 5.2, 7.3, 17.4. Xray-core 27.9, 35.2, 79.1. sing-box 30.8, 38.3, 76.0." src="media/memory-rss-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/reality-throughput-dark.svg">
  <img alt="VLESS REALITY Vision bulk throughput in Gbps. xray-rust 17.5 and Xray-core 16.1." src="media/reality-throughput-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/geo-memory-dark.svg">
  <img alt="Peak RSS with geodata in MiB. xray-rust 8.9 and Xray-core 34.5." src="media/geo-memory-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/latency-dark.svg">
  <img alt="Round trips for TCP, UDP and REALITY XUDP. Lower is better." src="media/latency-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/throughput-dark.svg">
  <img alt="Plain TCP throughput through SOCKS in Gbps. xray-rust 71.6, Xray-core 57.6 and sing-box 78.4." src="media/throughput-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/cpu-per-gib-dark.svg">
  <img alt="Plain TCP CPU cost in ms/GiB. xray-rust 144, Xray-core 190 and sing-box 127." src="media/cpu-per-gib-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="media/geo-setup-latency-dark.svg">
  <img alt="SOCKS CONNECT time with routing and geodata. This phase excludes the initial TCP connection and method negotiation." src="media/geo-setup-latency-light.svg">
</picture>
