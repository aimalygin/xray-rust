#!/bin/bash
# build-app.sh <name> <libxray_ffi.a>: the diagnostic app around an already built core.
set -euo pipefail
D=<release-dir>/diag; n=$1
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer; cd $D/src-$n
rm -rf target/mobile/apple/XrayRust.xcframework; mkdir -p target/mobile/apple
xcodebuild -create-xcframework -library $2 -headers crates/xray-ffi/include -output target/mobile/apple/XrayRust.xcframework
xcodebuild -project platform/apple/XrayClient/XrayClient.xcodeproj -scheme XrayClient -configuration Debug -destination 'generic/platform=iOS' -derivedDataPath $D/derived-$n -allowProvisioningUpdates build
rm -rf $D/XrayClient-$n.app; ditto $D/derived-$n/Build/Products/Debug-iphoneos/XrayClient.app $D/XrayClient-$n.app
