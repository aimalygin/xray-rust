#!/bin/bash
# Android LAN runs of candidate 0.13.0 (docs/v011-release-evidence.md "Android"), then the 0.10 legacy runs and the
# shared scenarios as in 0.10.1. android-xicmp needs the VPS (wan_run.sh). Each run goes through attempt.sh. The queue
# stops at the first non-zero outcome so a failure is looked at before anything else runs. With arguments it runs
# only the named runs, in queue order.
O=<stand>; T=$O/tools
export ANDROID_SERIAL=<android-serial> ADB_MDNS=0 ADB=$HOME/Library/Android/sdk/platform-tools/adb
last() { ls -d "$O/results/android/$1"/attempt-* 2>/dev/null | sort -V | tail -1; }
r() { local run=$1 want=$2; shift 2; echo "### $(date -u +%T) $run"; "$@" 2>&1 | tail -2
      local a; a=$(last "$run"); local got; got=$(cat "$a/outcome.txt" 2>/dev/null || echo none)
      echo "### $(date -u +%T) $run ${a##*/}: $got"
      [ "$got" = "$want" ] || { echo "### STOP: $run ${a##*/} is '$got', expected '$want'"; exit 1; }
      # resources_v011.py exits 0 when a case's resources recover even if its traffic failed (602501cb's Hysteria2
      # UDP burst): stop on any case whose traffic did not pass.
      if grep -q '"kind": "resource-case-complete"' "$a/device/events.jsonl" 2>/dev/null; then
        grep '"kind": "resource-case-complete"' "$a/device/events.jsonl" | grep -q '"trafficPassed": false' \
          && { echo "### STOP: $run ${a##*/} has a case whose traffic failed"; exit 1; }
        echo "### $run ${a##*/}: every resource case passed traffic"
      fi; }
want() { [ "$#" -eq 0 ] && return 0; return 1; }
sel=" $* "; want() { [ "$sel" = "  " ] || [[ "$sel" == *" $1 "* ]]; }
A="$T/attempt.sh android"; R=$T/run_android_v011.sh; C=$T/run_collector_v011.sh
# Full set without wifi-cellular-wifi: the matrix with --lock-wake on both backends.
want android-reality && r android-reality "driver exit=0" $A android-reality $R --suite reality-v011 -- --lock-wake
want android-v07 && r android-v07 "driver exit=0" $A android-v07 $R --suite v07 -- --lock-wake
# Sniffing and import.
want android-sniff && r android-sniff "driver exit=0" $A android-sniff $R --suite v011 --protocol sniff-v011
want android-import && r android-import "driver exit=0" $A android-import $R --suite v011 --protocol import-v011
# cancel-active-flow and resource-recovery in separate runs, as in 0.9.0 and 0.10.
want android-cancel-reality && r android-cancel-reality "collector exit=0" $A android-cancel-reality $C local_cancel_v011.py -- --suite reality-v011
want android-cancel-v07 && r android-cancel-v07 "collector exit=0" $A android-cancel-v07 $C local_cancel_v011.py -- --suite v07
want android-resources-reality && r android-resources-reality "collector exit=0" $A android-resources-reality $C resources_v011.py -- --suite reality-v011
want android-resources-v07 && r android-resources-v07 "collector exit=0" $A android-resources-v07 $C resources_v011.py -- --suite v07
# WireGuard's idle restart: seven idle minutes per backend after the lock-wake step.
want android-wg-idle && r android-wg-idle "driver exit=0" $A android-wg-idle $R --suite v011 --protocol wireguard-idle -- --lock-wake --wireguard-sources @FIXTURE@/wireguard-sources.jsonl
# Legacy: the 0.10 LAN runs.
want android-v010 && r android-v010 "driver exit=0" $A android-v010 $R --suite v010 --protocol v010
want android-smoke-v010 && r android-smoke-v010 "driver exit=0" $A android-smoke-v010 $R --suite v010 --protocol smoke-v010 --previous-reference-binary <release-dir>/references/xray-v26.11.9
want android-legacy-v010 && r android-legacy-v010 "driver exit=0" $A android-legacy-v010 $R --suite legacy-v010
# Shared scenarios, as in 0.10.1.
want android-shared && r android-shared "collector exit=0" $A android-shared $T/shared/run_android_shared.sh
want android-cancel-tcp-v09 && r android-cancel-tcp-v09 "collector exit=0" $A android-cancel-tcp-v09 $C shared/local_cancel_v09.py -- --suite v09 --protocol v09
want android-cancel-udp-v09 && r android-cancel-udp-v09 "collector exit=0" $A android-cancel-udp-v09 $C shared/udp_cancel_v09.py --suite v09 -- --suite v09 --protocol v09 --udp-delay-seconds 3
echo "### $(date -u +%T) queue done"
