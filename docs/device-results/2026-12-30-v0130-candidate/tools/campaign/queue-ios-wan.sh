#!/bin/bash
# The owner's iPhone runs over the VPS, one after another: each stops the two 53053 test services and puts them back.
# Stops at the first run that does not pass. usage: queue-ios-wan.sh [run ...]
P=<stand>
export PHONE=$P CANDIDATE=$P/../candidate REV=$(cat $P/../candidate-revision) ANDROID_SERIAL=<android-serial> IPHONE_UDID=<iphone-udid>
[ $# -gt 0 ] || set -- ios-wan-reality ios-wan-hysteria2 ios-wan-xhttp-h3 ios-wan-wireguard-idle
for run in "$@"; do echo "### $(date -u +%T) $run"; bash $P/tools/wan_local.sh $run > $P/results/wan-$run-$(date -u +%H%M%S).log 2>&1; rc=$?
  got=$(cat "$(ls -d $P/results/ios/$run/attempt-* | sort -V | tail -1)/outcome.txt" 2>/dev/null || echo none); echo "### $(date -u +%T) $run: $got rc=$rc"
  [ "$got" = done:passed ] && [ $rc = 0 ] || { echo "### STOP at $run"; exit 1; }; done
echo "### wan queue finished"
