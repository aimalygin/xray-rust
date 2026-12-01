#!/usr/bin/env bash
# Android build of candidate fbe58be6: release xray-ffi for the four ABIs (build-android-libs.sh),
# then :devicehost and :deviceprobe Debug with -PdeviceGateApplicationIdSuffix=.v011, installed on the phone.
set -euxo pipefail
O=<stand>
C=$O/candidate
export JAVA_HOME="$(/usr/libexec/java_home -v 17)" ANDROID_HOME="$HOME/Library/Android/sdk"
ADB=$ANDROID_HOME/platform-tools/adb
cd "$C"
[ "$(git rev-parse 'HEAD^{tree}')" = 5fe9cb7f17b93ada2caaea4a497fc09f1b98d35b ]
CARGO_TARGET_DIR=$O/build-tmp/android-cargo OUT_DIR=$O/android/ffi bash scripts/build-android-libs.sh
cd platform/android
XRAY_FFI_ANDROID_DIR=$O/android/ffi ./gradlew --no-daemon :devicehost:assembleDebug :deviceprobe:assembleDebug -PdeviceGateApplicationIdSuffix=.v011
cp devicehost/build/outputs/apk/debug/*.apk deviceprobe/build/outputs/apk/debug/*.apk "$O/android/"
cd "$O/android" && shasum -a 256 *.apk ffi/jniLibs/*/libxray_ffi.so > SHA256SUMS
cd "$C"; git status --short | grep -v '^??' && { echo "clone not clean"; exit 1; } || true
for apk in "$O"/android/*.apk; do "$ADB" -s "${ANDROID_SERIAL:?}" install -r -g "$apk"; done
echo ANDROID-BUILD-DONE
