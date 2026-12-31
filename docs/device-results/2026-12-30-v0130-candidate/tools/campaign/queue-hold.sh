#!/bin/bash
# queue-hold.sh <P> <app>...: three downloads held for 60 s, on each diagnostic app in turn; then the candidate app goes back.
P=$1; shift; T=$P/tools; R=$P/..; export IPHONE_UDID=<iphone-udid> DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
while ps -p $WAIT_PID > /dev/null 2>&1; do sleep 2; done
for n in "$@"; do app=${n%-*}
  xcrun devicectl device install app --device $IPHONE_UDID $R/diag/XrayClient-$app.app > $P/results/install-$app.log 2>&1 || { echo "install $app failed"; continue; }
  RUN_SECONDS=200 LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6","XRAY_DIAG_HOLD":"1"}' $T/attempt.sh ios diag-$n $T/run_apple_v011.sh run-v012-tun-fixture.py --mode resources | tail -1
  python3 - $n $P/results/ios/diag-$n/attempt-1/result.json $P/results/ios/diag-$n/attempt-1/result.partial.json <<'PY'
import json,sys,os
f=next(x for x in sys.argv[2:] if os.path.exists(x)); r=json.load(open(f)); e=lambda n:[x for x in r if x.get('event')==n]
p=e('hold-ping'); lat=sorted(x['latency'] for x in p)
print(sys.argv[1],'held',[(round(x['at'],1),x['ok']) for x in e('hold-flow')],'| pings',len(p),'failed',sum(not x['ok'] for x in p),'median',round(lat[len(lat)//2],3) if lat else None,'max',round(lat[-1],2) if lat else None,'over 1 s at',[round(x['at'],1) for x in p if x['latency']>1][:10])
print('   others',[(round(x['at']),round(x['seconds'],1),x['ok']) for x in e('hold-other')],'end',[{k:(round(v/2**20,1) if k in('footprint','peak') else v) for k,v in x.items() if k in('footprint','peak','dropped','sameRuntime','seconds')} for x in e('hold-end')])
PY
done
(cd $P && [ -z "$(shasum -a 256 -c phone-SHA256SUMS 2>&1 | grep -v ': OK$')" ]) && xcrun devicectl device install app --device $IPHONE_UDID $P/apple/XrayClient.app > $P/results/install-candidate.log 2>&1 && echo "candidate app is back"
