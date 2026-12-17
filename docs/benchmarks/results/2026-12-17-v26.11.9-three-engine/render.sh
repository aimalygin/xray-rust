#!/usr/bin/env bash
set -euo pipefail
: "${HARNESS:?Set HARNESS to the release xray-bench binary}"
here=$(cd "$(dirname "$0")" && pwd)
chart_args=()
for group in idle many-idle-flows-100 many-idle-flows-1000 tcp-freedom udp-freedom \
  reconnect-burst reality-vision-xudp tcp-bulk-throughput reality-vision-bulk-throughput \
  routed-tcp-freedom; do
  chart_args+=(--group "$here/chart-inputs/$group")
done
"$HARNESS" chart "${chart_args[@]}" \
  --date 2026-12-17 \
  --hardware 'Apple M6 (Mac18,5, 12 cores, 32 GB), macOS 27.2.1' \
  --xray-rust-version 166e1537 \
  --xray-core-version v26.11.9 \
  --sing-box-version v1.14.4 \
  --geodata-version 'geoip b71d1999439d; geosite d6787cf3d08b' \
  --omit-sing-box-reality \
  --out-dir "${1:-$here/media}"
