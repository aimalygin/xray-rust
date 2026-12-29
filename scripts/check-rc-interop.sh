#!/usr/bin/env bash
set -euo pipefail

readonly EXPECTED_XRAY_CORE_REVISION="cb0b20ee851d7fd68a903756b0c6ae3cd6486349"
readonly WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

if [[ -z "${XRAY_CORE_CHECKOUT:-}" ]]; then
  echo "XRAY_CORE_CHECKOUT must point at the pinned Xray-core checkout" >&2
  exit 1
fi

XRAY_CORE_CHECKOUT="$(cd "$XRAY_CORE_CHECKOUT" && pwd -P)"
export XRAY_CORE_CHECKOUT

actual_revision="$(git -C "$XRAY_CORE_CHECKOUT" rev-parse --verify HEAD)"
if [[ "$actual_revision" != "$EXPECTED_XRAY_CORE_REVISION" ]]; then
  echo "Xray-core checkout is $actual_revision; expected $EXPECTED_XRAY_CORE_REVISION" >&2
  exit 1
fi

echo "RC interop Xray-core revision: $actual_revision"
go version
rustc --version

rc_interop_tmp="$(mktemp -d "${TMPDIR:-/tmp}/xray-rust-rc-interop.XXXXXX")"
trap 'rm -rf -- "$rc_interop_tmp"' EXIT
xray_core_binary="$rc_interop_tmp/xray"

env \
  -u GOFLAGS \
  -u GOEXPERIMENT \
  -u GOTOOLCHAIN \
  GOENV=off \
  GOWORK=off \
  CGO_ENABLED=0 \
  go -C "$XRAY_CORE_CHECKOUT" build -o "$xray_core_binary" ./main

# Keep the configuration semantics tied to the same pinned Go reference as
# the live interoperability suite. The Rust parser test asserts the model
# produced from this exact document.
"$xray_core_binary" run -test -format json \
  < "$WORKSPACE_ROOT/tests/fixtures/configs/v05_phase2_oracle.json"

# XMC and half of XDRIVE still speak the protocols of Xray-core v26.11.9, so only
# check-xmc-interop.sh and check-xdrive-interop.sh, with that checkout, run them.
# The encryption/download/v0.8 carrier suites require extra local oracle processes and run
# in the blocking go-oracles job through their dedicated guarded scripts.
# A test that needs a smaller helper builds it from this checkout when its
# own script has not: the WARP stand-in (check-masque-interop.sh) and the
# proxy carriers' REALITY origin (check-v08-carrier-interop.sh).
# scripts/tests/interop-gate-helpers.py holds this gate to that.
# Keep the tag gate representative but bounded: hybrid REALITY browser profiles,
# reduced burst concurrency, and an XHTTP slice spanning all modes plus
# H1/H2/H3. The ignored suite still exercises every supported stream family.
export XRAY_REALITY_INTEROP_FINGERPRINTS="chrome,hellochrome_131"
export XRAY_REALITY_INTEROP_BURST_FINGERPRINTS="chrome"
export XRAY_REALITY_INTEROP_BURST_FLOWS="8"
export XRAY_XHTTP_INTEROP_CASES="h1-none-packet-up,h1-tls-stream-up,h2-tls-stream-one,h2-reality-packet-up,h3-tls-stream-up"

env \
  -u XRAY_CORE_EXPECTED_REVISION \
  -u XRAY_REMOTE_XHTTP_CONFIG \
  -u XRAY_REMOTE_XHTTP_PROBE_HOST \
  -u XRAY_REMOTE_XHTTP_PROBE_PORT \
  -u XRAY_REMOTE_XHTTP_HOLD_TOKEN_FILE \
  cargo test --locked -p xray-core-rs \
  --test local_xray_interop_tests \
  -- \
  --ignored \
  --skip rust_socks_client_reaches_target_through_remote_xhttp_profile \
  --skip vless_encryption:: --skip xhttp_download:: --skip v08_carriers:: \
  --skip xmc:: --skip xdrive:: \
  --nocapture \
  --test-threads=1

cargo build --locked --release -p xray-cli --bin xray-rust
xray_rust_binary="${CARGO_TARGET_DIR:-target}/release/xray-rust"

# The process-level harness runs the same bounded UDP workload through the
# Rust core and the exact Xray-core binary. Together these cover VLESS UDP and
# mux.cool XUDP without pretending that throughput samples are benchmarks.
for workload in udp-vless udp-xudp; do
  cargo run --locked --release -p xray-bench -- \
    compare \
    --workload "$workload" \
    --xray-rust-bin "$xray_rust_binary" \
    --xray-core-bin "$xray_core_binary" \
    --no-auto-build \
    --runs 1 \
    --connections 1 \
    --iterations 16 \
    --payload-size 256 \
    --out-dir "$rc_interop_tmp/$workload"
done

# DNS outbound has no compatible external process boundary in the current
# harness. Make its end-to-end TUN/SOCKS/HTTP policy slice an explicit RC gate
# while the Go semantic oracle remains covered by migration fixtures/tests.
cargo test --locked -p xray-core-rs \
  --test runtime_data_path_tests \
  dns_outbound \
  -- \
  --nocapture \
  --test-threads=1

# Protocol-library oracles make the Phase 2 DNS wire contract explicit: TLS
# length framing, HTTP/2 POST semantics, DoQ ALPN/stream framing, bootstrap
# failover, negative caching, singleflight, and bounded stale refresh.
cargo test --locked -p xray-transport --lib \
  dns_over_ \
  -- \
  --nocapture \
  --test-threads=1
cargo test --locked -p xray-transport --lib \
  caching_dns_ \
  -- \
  --nocapture \
  --test-threads=1
cargo test --locked -p xray-transport --lib \
  configured_dns_ \
  -- \
  --nocapture \
  --test-threads=1
cargo test --locked -p xray-core-rs --lib \
  managed_dns_over_ \
  -- \
  --nocapture \
  --test-threads=1
