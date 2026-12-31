#!/bin/bash
# diag-upload.sh <first> <last>: the XHTTP H2 upload trial against the logging server; not evidence.
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid>
for i in $(seq $1 $2); do export DIAG_LOG=$P/results/diag-upload-$i.jsonl
  LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios diag-tls-$i $T/run_apple_v011.sh $T/diag-tun-fixture.py --mode resources | tail -1; done
