#!/usr/bin/env bash
# All builds of candidate fbe58be6, one after another: Android (build-android.sh, installs on the Samsung),
# iOS (build-ios.sh, installs on the iPhone), the iOS host-adapter projection app (the candidate's sources plus
# tools/ios-projection-build-v011.patch, built against the same XCFramework, not installed: queue-ios-projection.sh
# installs it and puts the main app back), then the three isolated perf builds (docs/v011-release-evidence.md).
set -euo pipefail
O=<stand>
P=<perf>
C=$O/candidate
FULL=fbe58be6056c8ab8417e651dd7fef9e4ffdfbbbb
export ANDROID_SERIAL=<samsung-serial> IPHONE_UDID=<iphone-udid>
step() { echo "### $(date -u +%T) $1"; }
step android; bash "$O/tools/build-android.sh" > "$O/build-tmp/build-android.log" 2>&1 || echo "### ANDROID STEP FAILED"; tail -1 "$O/build-tmp/build-android.log"
step ios; bash "$O/tools/build-ios.sh" > "$O/build-tmp/build-ios.log" 2>&1 || echo "### IOS STEP FAILED"; tail -1 "$O/build-tmp/build-ios.log"

step projection
S=$O/build-tmp/projection-src
rm -rf "$S"; mkdir -p "$S"
( cd "$C" && git archive HEAD ) | tar -x -C "$S"
cp "$C/platform/apple/XrayClient/Config/Local.xcconfig" "$S/platform/apple/XrayClient/Config/"
cp "$C/platform/apple/XrayClient/dat/geoip.dat" "$C/platform/apple/XrayClient/dat/geosite.dat" "$S/platform/apple/XrayClient/dat/"
mkdir -p "$S/target/mobile/apple"
cp -R "$C/target/mobile/apple/XrayRust.xcframework" "$S/target/mobile/apple/"
cd "$S"
git init -q && git add -A && git -c user.name=stand -c user.email=stand@localhost commit -q -m base
git apply "$O/tools/ios-projection-build-v011.patch"
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild -project platform/apple/XrayClient/XrayClient.xcodeproj \
  -scheme XrayClient -configuration Debug -destination 'generic/platform=iOS' -derivedDataPath "$O/build-tmp/proj-dd" \
  -allowProvisioningUpdates build > "$O/build-tmp/build-projection.log" 2>&1
rm -rf "$O/apple/XrayClient-projection.app"
cp -R "$O/build-tmp/proj-dd/Build/Products/Debug-iphoneos/XrayClient.app" "$O/apple/XrayClient-projection.app"
( cd "$O/apple" && shasum -a 256 "$O/apple/XrayClient-projection.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib" > projection-SHA256SUMS )
echo PROJECTION-BUILD-DONE

step perf
cd "$C"
export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:$HOME/sdk/go1.27.3/bin:$PATH"
{
  python3 scripts/build-isolated-release.py --rev v0.10.1 --name baseline --campaign "$P"
  python3 scripts/build-isolated-release.py --rev "$FULL" --name candidate --campaign "$P"
  python3 scripts/build-isolated-release.py --rev "$FULL" --name harness --campaign "$P" --package xray-bench --binary xray-bench
} > "$P/builds.log" 2>&1
shasum -a 256 "$P"/bin/*
git status --short | grep -v '^??' && { echo "clone not clean"; exit 1; } || true
step ALL-BUILDS-DONE
