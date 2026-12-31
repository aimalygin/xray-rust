#!/bin/bash
# repro-upload.sh <first> <last> [fixture args]: repeats the XHTTP H2 upload trial for a diagnosis; not evidence.
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid>; a=$1; b=$2; shift 2
for i in $(seq $a $b); do LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios repro-tls-$i $T/run_apple_v011.sh run-v012-tun-fixture.py --mode resources "$@" | tail -1; done
