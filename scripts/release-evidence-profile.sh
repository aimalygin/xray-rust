#!/usr/bin/env bash
set -euo pipefail

# Output is a fixed allowlisted artifact/workflow prefix, safe to use in CI.
[[ "${1:-}" =~ ^v?0\.(6|7|8|9|10|11|12|13)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]] || {
  echo "unsupported release evidence version: ${1:-missing}" >&2; exit 1;
}
case "${1:-}" in
  0.6.*|v0.6.*) echo v06 ;;
  0.7.*|v0.7.*) echo v07 ;;
  0.8.*|v0.8.*) echo v08 ;;
  0.9.*|v0.9.*) echo v09 ;;
  0.10.*|v0.10.*) echo v010 ;;
  0.11.*|v0.11.*) echo v011 ;;
  0.12.*|v0.12.*) echo v012 ;;
  0.13.*|v0.13.*) echo v013 ;;
  *) echo "unsupported release evidence version: ${1:-missing}" >&2; exit 1 ;;
esac
