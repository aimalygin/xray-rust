#!/usr/bin/env bash
set -euo pipefail

readonly WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly CHECKOUT="$(cd "${XRAY_CORE_CHECKOUT:-"$WORKSPACE_ROOT/Xray-core"}" && pwd -P)"
readonly TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEST_ROOT"' EXIT

python3 - "$WORKSPACE_ROOT" "$CHECKOUT" <<'PY'
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "oracle_verification", Path(sys.argv[1]) / "scripts/verify-oracle-fixtures.py"
)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
module.verify_xray_core_checkout(Path(sys.argv[2]))
PY

# Xray-core v26.12.22 rewrote the XDRIVE slot wire protocol (XDRVSL07/08
# selective acknowledgements) and its Google Drive backend. xray-rust keeps
# the v26.10.31 WAL/slot implementation that the fixtures below pin, so the
# legacy Go oracle replay and Google Drive slot live tests are not run here;
# the local, S3 and template live paths still cross the pinned binary.

cd "$WORKSPACE_ROOT"
cargo test --locked -p xray-proxy --lib go_url
cargo test --locked -p xray-transport --lib xdrive::
cargo test --locked -p xray-config --lib parser::xdrive
cargo test --locked -p xray-config --test xdrive_tests
cargo test --locked -p xray-core-rs --lib outbound::xdrive
cargo test --locked -p xray-core-rs --test core_lifecycle_tests xdrive

# Every recorded verdict of the config corpus, rechecked with `xray run -test`.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" build -mod=readonly -o "$TEST_ROOT/xray" ./main
python3 scripts/check-config-verdicts.py \
  "$TEST_ROOT/xray" tests/fixtures/xdrive/config-verdicts.json

# The storage stand-ins: an S3 bucket that checks every SigV4 signature and a
# REST store for a template, each over HTTP and HTTPS, standard library only;
# and Xray-core's own fakeDrive on Google Drive's real paths, over TLS and
# HTTP/3, built from the overlay in the checkout.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C tools/xdrive-oracle/standin build -mod=readonly -o "$TEST_ROOT/xdrive-standin" .
# VLESS with encryption and Mux over XDRIVE against Xray-core's own XDRIVE
# server: in a local folder, TCP and UDP of both families, parallel flows,
# X25519 and ML-KEM-768 authentication, small segments; then in the
# stand-in's bucket and REST store, Xray-core over HTTP/1.1 and this client
# over HTTPS and HTTP/2 through the stream's address and port.
XRAY_VLESS_FULL_BINARY="$TEST_ROOT/xray" XRAY_CORE_CHECKOUT="$CHECKOUT" \
  XDRIVE_STANDIN_BINARY="$TEST_ROOT/xdrive-standin" \
  cargo test --locked -p xray-core-rs --test local_xray_interop_tests xdrive:: \
    -- --ignored --nocapture --test-threads=1 \
    --skip xdrive_google_drive_meets_xray_in_slots \
    --skip xdrive_google_drive_over_http3_through_a_noise_mask \
    --skip xdrive_google_drive_over_http3_parrots_chrome
