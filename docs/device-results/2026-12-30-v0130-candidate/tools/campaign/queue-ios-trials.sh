#!/bin/bash
# iPhone load trials, the settings of the 0.12.0 report (docs/v012-release-evidence.md "Collecting the TUN trials"):
# 1 and 64 uploads and 8 downloads of 32 MiB in all over XHTTP H2, then three rounds of 96 downloads.
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid>
GW=$(route -n get default | awk '/gateway:/{print $2}'); ping -i 0.1 "$GW" > "$P/results/trial-ios-ping-$(date -u +%H%M%S).txt" 2>&1 & ka=$!; trap 'kill -INT $ka 2>/dev/null' EXIT
rc=0
LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios trial-tls-1500-6 $T/run_apple_v011.sh run-v012-tun-fixture.py --mode resources || rc=1
LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6","XRAY_V012_FANOUT":"1"}' $T/attempt.sh ios trial-tls-fanout-1500-6 $T/run_apple_v011.sh run-v012-tun-fixture.py --mode resources --stream-one || rc=1
echo "### trials finished rc=$rc"; exit $rc
