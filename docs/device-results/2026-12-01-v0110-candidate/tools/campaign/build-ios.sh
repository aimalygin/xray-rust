#!/usr/bin/env bash
# iOS device build of candidate fbe58be6: release xray-ffi for aarch64-apple-ios, an XCFramework with
# that one slice at the path Package.swift names, then the Debug XrayClient app (automatic signing,
# Config/Local.xcconfig copied into the git-ignored path of the clone), installed on the iPhone.
set -euxo pipefail
O=<stand>
C=$O/candidate
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer IPHONEOS_DEPLOYMENT_TARGET=15.0
export CARGO_TARGET_DIR=$O/build-tmp/ios-cargo
cd "$C"
[ "$(git rev-parse 'HEAD^{tree}')" = 5fe9cb7f17b93ada2caaea4a497fc09f1b98d35b ]
cargo build --locked -p xray-ffi --target aarch64-apple-ios --release
mkdir -p target/mobile/apple/ios-device
cp "$CARGO_TARGET_DIR/aarch64-apple-ios/release/libxray_ffi.a" target/mobile/apple/ios-device/
rm -rf target/mobile/apple/XrayRust.xcframework
xcodebuild -create-xcframework -library target/mobile/apple/ios-device/libxray_ffi.a \
  -headers crates/xray-ffi/include -output target/mobile/apple/XrayRust.xcframework
xcodebuild -project platform/apple/XrayClient/XrayClient.xcodeproj -scheme XrayClient \
  -configuration Debug -destination 'generic/platform=iOS' -derivedDataPath "$O/build-tmp/ios-dd" \
  -allowProvisioningUpdates build
APP="$O/build-tmp/ios-dd/Build/Products/Debug-iphoneos/XrayClient.app"
rm -rf "$O/apple/XrayClient.app"; cp -R "$APP" "$O/apple/XrayClient.app"
cp target/mobile/apple/ios-device/libxray_ffi.a "$O/apple/libxray_ffi.a"
( cd "$O/apple" && shasum -a 256 libxray_ffi.a $(find XrayClient.app -name 'Tunnel.debug.dylib' -o -name 'XrayClient.debug.dylib' | sort) > SHA256SUMS )
git status --short | grep -v '^??' && { echo "clone not clean"; exit 1; } || true
xcrun devicectl device install app --device "${IPHONE_UDID:?}" "$O/apple/XrayClient.app"
echo IOS-BUILD-DONE
