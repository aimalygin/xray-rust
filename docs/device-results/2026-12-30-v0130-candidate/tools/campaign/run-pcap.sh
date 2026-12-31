#!/bin/bash
# run-pcap.sh <first> <last>: upload trials with the packet-recording app; keeps each run's pcap. Diagnosis only.
P=<stand>; T=$P/tools
export IPHONE_UDID=<iphone-udid> DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
for i in $(seq $1 $2); do export DIAG_LOG=$P/results/diag-pcap-$i.jsonl
  LAUNCH_ENV='{"XRAY_V07_DEVICE_PROBE":"1","XRAY_V012_TRIAL":"1500-6"}' $T/attempt.sh ios diag-tls-pcap-$i $T/run_apple_v011.sh $T/diag-tun-fixture.py --mode resources | tail -1
  xcrun devicectl device copy from --device $IPHONE_UDID --domain-type appDataContainer --domain-identifier org.texforge.XrayClient.Tunnel --source tmp/diag.pcap --destination $P/results/diag-pcap-$i.pcap > /dev/null 2>&1; ls -la $P/results/diag-pcap-$i.pcap; done
