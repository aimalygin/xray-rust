#!/bin/bash
# run-page.sh <attempt>: candidate app holds an XHTTP H2 tunnel in `transitions` mode while Safari runs the page
# (DNS burst, then three videos paused for a minute). Not a campaign run: the extra checks 2 and 3 of 0.13.
set -u
R=<release-dir>; P=$R/phones; T=$P/tools
export IPHONE_UDID=<iphone-udid> DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:$HOME/sdk/go1.27.3/bin:$PATH"
D=$P/results/ios/${PAGE_RUN:-page-check}/attempt-$1; [ -e $D ] && { echo "$D exists"; exit 1; }; mkdir -p $D
B=$(ipconfig getifaddr en1); dc() { xcrun devicectl device "$1" "$2" --device $IPHONE_UDID --timeout 30 "${@:3}"; }
cd $R/candidate || exit 1
PAGE_VIDEO=$T/page/video.mp4 PAGE_LOG=$D/page.jsonl python3 $T/page-fixture.py --bind $B --reference-binary $R/references/xray-v26.12.22 \
  --output $D/fixture --seconds 400 --mode transitions ${PAGE_ARGS:-} > $D/fixture.log 2>&1 & f=$!; trap 'kill -INT $f 2>/dev/null; wait $f' EXIT
for i in $(seq 1 40); do [ -f $D/fixture/v07-probe.json ] && break; sleep 0.5; done
port=$(python3 -c "import json;print(json.load(open('$D/fixture/v07-probe.json'))['tcpPort'])") || exit 1
dc copy to --source $D/fixture/v07-probe.json --destination Documents/v07-probe.json --domain-type appDataContainer --domain-identifier org.texforge.XrayClient > $D/copy.log 2>&1 || exit 1
dc process launch --terminate-existing --environment-variables '{"XRAY_V07_DEVICE_PROBE":"1"}' org.texforge.XrayClient > $D/launch.log 2>&1 || exit 1
for i in $(seq 1 30); do sleep 2; dc copy from --source Documents/v07-result.json --destination $D/probe.json --domain-type appDataContainer --domain-identifier org.texforge.XrayClient >/dev/null 2>&1
  grep -q action-required $D/probe.json 2>/dev/null && break; done; grep -q action-required $D/probe.json || { echo "tunnel did not come up"; tail -c 600 $D/probe.json; exit 1; }
dc process launch --terminate-existing --payload-url "http://198.51.100.7:$port/?names=${NAMES:-40}&pause=${PAUSE:-60}&videos=${VIDEOS:-3}&play=${PLAY:-12}" com.apple.mobilesafari > $D/safari.log 2>&1 || { tail -3 $D/safari.log; exit 1; }
for i in $(seq 1 75); do grep -q '"report"' $D/page.jsonl && break; sleep 2; [ $i = 6 ] && xcrun devicectl device capture screenshot --device $IPHONE_UDID --destination $D/page.png >/dev/null 2>&1; done
grep '"report"' $D/page.jsonl || { echo "no report"; exit 1; }
dc copy from --source Library/Caches/XrayRustLogs/xray-error.log --destination $D/xray-error.log --domain-type appDataContainer --domain-identifier org.texforge.XrayClient.Tunnel > /dev/null 2>&1
dc copy from --source Documents/v07-result.json --destination $D/probe.json --domain-type appDataContainer --domain-identifier org.texforge.XrayClient >/dev/null 2>&1; ls $D
