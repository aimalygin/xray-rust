#!/bin/bash
# build.sh <name>: signed Debug XrayClient with a release core from diag/src-<name>. Diagnosis only.
set -euo pipefail
R=<release-dir>; D=$R/diag; n=$1; C=$D/src-$n
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer IPHONEOS_DEPLOYMENT_TARGET=15.0 CARGO_TARGET_DIR=$D/target-$n
[ -d $D/target-$n ] || cp -c -R $R/phones/build/ios $D/target-$n
cd $C; cargo build -j ${JOBS:-5} --locked --release --package xray-ffi --target aarch64-apple-ios
mkdir -p target/mobile/apple; rm -rf target/mobile/apple/XrayRust.xcframework
unset IPHONEOS_DEPLOYMENT_TARGET
xcodebuild -create-xcframework -library $CARGO_TARGET_DIR/aarch64-apple-ios/release/libxray_ffi.a -headers crates/xray-ffi/include -output target/mobile/apple/XrayRust.xcframework
xcodebuild -project platform/apple/XrayClient/XrayClient.xcodeproj -scheme XrayClient -configuration Debug -destination 'generic/platform=iOS' -derivedDataPath $D/derived-$n -allowProvisioningUpdates build
rm -rf $D/XrayClient-$n.app; ditto $D/derived-$n/Build/Products/Debug-iphoneos/XrayClient.app $D/XrayClient-$n.app
