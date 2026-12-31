#!/bin/bash
P=$1; T=$P/tools; cd $P/../../.. || exit 1
DIAG_SLOW=0.1 LABEL=slow bash $T/run-burst.sh pcap:1:1 v0120:1:1
(cd $P && shasum -a 256 -c phone-SHA256SUMS 2>&1 | grep -v ': OK$'; [ ${PIPESTATUS[0]} = 0 ]) && xcrun devicectl device install app --device $IPHONE_UDID $P/apple/XrayClient.app > $P/results/install-candidate.log 2>&1 && echo "candidate app installed" || { echo "candidate install failed"; exit 1; }
bash $T/run-page.sh 1
DIAG_LOG=$P/results/slow-cand-1.jsonl DIAG_SLOW=0.1 LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios slow-cand-1 $T/run_apple_v011.sh $T/diag-tun-fixture.py --mode resources | tail -1
python3 - $P/results/ios/slow-cand-1/attempt-1/result.json <<'PY'
import json,sys
for r in json.load(open(sys.argv[1])):
    if r['event']=='tun-result': print('cand',{k:(round(v,1) if isinstance(v,float) else v) for k,v in r.items() if k in('direction','flows','seconds','stage','result')},'peak MiB',r['after'].get('peakFootprint',0)//2**20)
PY
