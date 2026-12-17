# XrayClient under concurrent XHTTP downloads

On 2026-12-16 we compared the parent of #461 (`a44b3bbf`) with
`72c1f857` on an iPhone 17 Pro Max. The only change after #461 in
`72c1f857` was an FFI test. Both used the same reference app instrumentation
from #464 and ARM64 release libraries with identical FFI headers. These
exploratory runs predate the candidate.

We used the Mobile profile, the file descriptor backend, MTU 1500 and six
workers. A Wi-Fi Mac hosted Xray-core v26.11.9 and the synthetic transfer
endpoint. VLESS used REALITY with XHTTP mode `auto`. Neither client set a
fixed receive window. The server allowed only local synthetic destinations.
A periodic ping to the LAN gateway kept the Mac's Wi-Fi active during both
tests.

For each build we started three separate VPN sessions. In each session we
ran three successive batches of 96 concurrent 1 MiB downloads. During a
batch, the app opened a new TCP connection for each latency sample and
timed a small request and response. It waited 300 ms between samples.
The runs with #461 preceded the control runs. Wi-Fi conditions and the
order of the runs may have affected the comparison.

| Metric | Before #461 | With #461 |
| --- | ---: | ---: |
| Completed batches | 9/9 | 9/9 |
| Median download, MiB/s | 6.915 | 15.778 |
| Range, MiB/s | 2.459–22.398 | 12.914–28.422 |
| Highest extension lifetime footprint, MiB | 19.64 | 16.27 |
| TUN drops | 0 | 0 |
| Failed exchanges | 0 | 0 |
| Loaded samples | 315 | 86 |
| Loaded median, ms | 24.33 | 67.05 |
| Loaded p95, ms | 1128.52 | 1085.92 |
| Loaded maximum, ms | 4065.63 | 1162.00 |
| Loaded samples above 1 s | 19/315 | 9/86 |

Throughput is the median across nine batches. The latency percentiles pool
individual exchanges, with p95 at the nearest rank. Longer batches supply
more samples. The higher median throughput and lower maximum delay coexist
with a higher median delay and a larger fraction of samples above one second.
This comparison cannot establish that the latency problem is resolved.
It uses a test REALITY profile in XrayClient. It does not cover the affected
profile and network, Ookla Multi or the third-party app.
