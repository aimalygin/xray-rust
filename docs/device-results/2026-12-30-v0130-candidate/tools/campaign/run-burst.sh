#!/bin/bash
# run-burst.sh <app name>:<first>:<last> ...: installs the diagnostic app and runs 8 bursts of 64 uploads per launch.
R=<release-dir>; P=$R/phones; T=$P/tools
export IPHONE_UDID=<iphone-udid> DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
L=${LABEL:-burst}
for spec in "$@"; do IFS=: read -r n a b <<< "$spec"
  xcrun devicectl device install app --device $IPHONE_UDID $R/diag/XrayClient-$n.app > $P/results/install-$n.log 2>&1 || { echo "install $n failed"; tail -3 $P/results/install-$n.log; exit 1; }
  for i in $(seq $a $b); do export DIAG_LOG=$P/results/$L-$n-$i.jsonl
    LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios $L-$n-$i $T/run_apple_v011.sh $T/diag-tun-fixture.py --mode resources | tail -1
    [ $n = v0120 ] || xcrun devicectl device copy from --device $IPHONE_UDID --domain-type appDataContainer --domain-identifier org.texforge.XrayClient.Tunnel --source tmp/diag.pcap --destination $P/results/$L-$n-$i.pcap > /dev/null 2>&1
    python3 - $P/results/ios/$L-$n-$i/attempt-1/result.json $n-$i <<'PY'
import json,sys
print(sys.argv[2],[round(r['seconds'],1) for r in json.load(open(sys.argv[1])) if r['event']=='tun-result'],'peak MiB',max([r['after'].get('peakFootprint',0) for r in json.load(open(sys.argv[1])) if r['event']=='tun-result'] or [0])//2**20)
PY
  done; done
