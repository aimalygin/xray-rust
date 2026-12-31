#!/usr/bin/env bash
# The same Wi-Fi drops with the released 0.12.0 Device Gate, then the candidate's application again.
set -u
O=<release-dir>; P=$O/phones
A="$HOME/Library/Android/sdk/platform-tools/adb -s <android-serial>"; export ADB_MDNS=0
want=0790bcb86881125ea6a9925e3bfdfbb300baa2d3d6ec6147238771caeb032778
old=$(shasum -a 256 "$O/diag/android-v0120/devicehost-debug.apk" | cut -d' ' -f1)
installed() { $A shell 'sha256sum $(pm path org.xrayrust.devicehost.v012trial | cut -d: -f2)' | cut -d' ' -f1; }
restore() { $A install -r -t "$P/android/devicehost-debug.apk" >/dev/null; [ "$(installed)" = "$want" ] && echo "candidate app restored" || echo "CHECK THE CANDIDATE APP"; }
trap restore EXIT
$A install -r -t "$O/diag/android-v0120/devicehost-debug.apk" > /dev/null || exit 1
[ "$(installed)" = "$old" ] || { echo "0.12.0 app is not installed"; exit 1; }
"$P/tools/run_wifi_drop.sh" v0120 "$@"
