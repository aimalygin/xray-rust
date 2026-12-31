#!/bin/bash
# diag-ab.sh <first> <last>: interleaves the current and the previous reference server under the upload trial; not evidence.
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid>
for i in $(seq $1 $2); do for kind in new old; do
  export DIAG_LOG=$P/results/diag-ab-$kind-$i.jsonl; [ $kind = old ] && export DIAG_REFERENCE=$P/../references/xray-v26.11.9 || unset DIAG_REFERENCE
  LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios diag-tls-$kind-$i $T/run_apple_v011.sh $T/diag-tun-fixture.py --mode resources | tail -1; done; done
