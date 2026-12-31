#!/bin/bash
# WireGuard under the same load: 1 and 64 uploads, 8 downloads, then three rounds of 96 downloads (0.13 lets the phone profiles carry 256 flows).
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid>
GW=$(route -n get default | awk '/gateway:/{print $2}'); ping -i 0.1 "$GW" > "$P/results/trial-ios-ping-$(date -u +%H%M%S).txt" 2>&1 & ka=$!; trap 'kill -INT $ka 2>/dev/null' EXIT
rc=0
LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios wgtrial-1500-6 $T/run_apple_v011.sh $T/wg-tun-fixture.py --mode resources || rc=1
LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6","XRAY_V012_FANOUT":"1"}' $T/attempt.sh ios wgtrial-fanout-1500-6 $T/run_apple_v011.sh $T/wg-tun-fixture.py --mode resources || rc=1
echo "### wg trials finished rc=$rc"; exit $rc
