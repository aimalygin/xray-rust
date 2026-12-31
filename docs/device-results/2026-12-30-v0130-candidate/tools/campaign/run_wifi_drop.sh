#!/usr/bin/env bash
# usage: run_wifi_drop.sh <name> <case>...   (supplementary; results/android-extra/<name>/attempt-N)
set -u
name=$1; shift
O=<release-dir>
P=$O/phones
export ANDROID_SERIAL=<android-serial> ADB_MDNS=0 ADB=$HOME/Library/Android/sdk/platform-tools/adb
export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:$HOME/sdk/go1.27.3/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
umask 077
cd "$O/candidate" || exit 1
[ "$(git rev-parse 'HEAD^{tree}')" = b8030b03fabdffbaf2e9a8723833665baee6daca ] || exit 1
n=1; while [ -e "$P/results/android-extra/$name/attempt-$n" ]; do n=$((n+1)); done
out=$P/results/android-extra/$name/attempt-$n; mkdir -p "$out"
date -u +"started=%FT%TZ cases=$*" > "$out/command.txt"
python3 scripts/run-v08-android-protocol-fixture.py --bind "$(ipconfig getifaddr en1)" --reference-binary "$O/references/xray-v26.12.22" \
  --output "$out/fixture" --seconds 1800 --suite legacy-v010 > "$out/fixture.log" 2>&1 &
fixture=$!
trap 'kill -INT $fixture 2>/dev/null; wait $fixture' EXIT
for _ in $(seq 1 60); do [ -f "$out/fixture/v07-probe.json" ] && break; sleep 1; done
args=(); for c in "$@"; do args+=(--case "$c"); done
python3 "$P/tools/wifi_drop_v013.py" "${args[@]}" --fixture "$out/fixture/v07-probe.json" --work-dir "$out/device" > "$out/driver.log" 2>&1
rc=$?; echo "driver exit=$rc" | tee "$out/outcome.txt"; exit $rc
