#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and verify the clean-room native Android APK for nknopen using only
# local JDK 11 + Android SDK build-tools (zero Gradle / zero network fetches).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_DIR="$REPO_ROOT/android"
DIST_DIR="$REPO_ROOT/dist"
OUT_APK="$DIST_DIR/nknopen-android.apk"
DEBUG_KEYSTORE="$DIST_DIR/.debug.keystore"

ANDROID_SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-${HOME}/Library/Android/sdk}}"
PLATFORM_JAR="$ANDROID_SDK/platforms/android-35/android.jar"
BUILD_TOOLS="$ANDROID_SDK/build-tools/34.0.0"

AAPT2="$BUILD_TOOLS/aapt2"
D8="$BUILD_TOOLS/d8"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"

for tool in javac java keytool zip "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER"; do
    if ! command -v "$tool" >/dev/null 2>&1 && [[ ! -x "$tool" ]]; then
        echo "ERROR: required tool not found: $tool" >&2
        exit 1
    fi
done
if [[ ! -f "$PLATFORM_JAR" ]]; then
    echo "ERROR: android.jar not found at $PLATFORM_JAR" >&2
    exit 1
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nknopen-apk-build.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

mkdir -p "$DIST_DIR" "$BUILD_DIR/host-classes" "$BUILD_DIR/android-classes" "$BUILD_DIR/gen" "$BUILD_DIR/dex"

echo "==> [1/6] Compiling & running pure-Java host JVM protocol tests"
PROTO_SRCS=()
while IFS= read -r f; do
    PROTO_SRCS+=("$f")
done < <(find "$ANDROID_DIR/src/org/nknopen/android/proto" -name '*.java' | sort)

TEST_SRCS=()
while IFS= read -r f; do
    TEST_SRCS+=("$f")
done < <(find "$ANDROID_DIR/test" -name '*.java' | sort)

javac --release 11 -encoding UTF-8 -Xlint:all \
    -d "$BUILD_DIR/host-classes" \
    "${PROTO_SRCS[@]}" "${TEST_SRCS[@]}"

java -cp "$BUILD_DIR/host-classes" org.nknopen.android.proto.NknsProtocolTest
java -cp "$BUILD_DIR/host-classes" org.nknopen.android.proto.Z8CamControllerTest

echo "==> [2/6] Compiling & linking Android resources with aapt2 (bundling all SAPP payloads)"
mkdir -p "$BUILD_DIR/assets/sapp"
SAPP_ASSET_COUNT=0
for sf in "$DIST_DIR"/nknboot-*-SAPPLED.BIN; do
    if [[ -f "$sf" ]]; then
        cp "$sf" "$BUILD_DIR/assets/sapp/$(basename "$sf")"
        SAPP_ASSET_COUNT=$((SAPP_ASSET_COUNT + 1))
    fi
done
echo "    bundled ${SAPP_ASSET_COUNT} SAPP payloads into APK assets/sapp/"

"$AAPT2" compile --dir "$ANDROID_DIR/res" -o "$BUILD_DIR/res.zip"
"$AAPT2" link \
    -I "$PLATFORM_JAR" \
    --manifest "$ANDROID_DIR/AndroidManifest.xml" \
    -A "$BUILD_DIR/assets" \
    --java "$BUILD_DIR/gen" \
    --min-sdk-version 26 \
    --target-sdk-version 35 \
    --version-code 1 \
    --version-name 1.0.0 \
    -o "$BUILD_DIR/unsigned-unaligned.apk" \
    "$BUILD_DIR/res.zip"

echo "==> [3/6] Compiling Android Java sources against android-35/android.jar"
ANDROID_SRCS=()
while IFS= read -r f; do
    ANDROID_SRCS+=("$f")
done < <(find "$ANDROID_DIR/src" "$BUILD_DIR/gen" -name '*.java' | sort)

javac -source 11 -target 11 -encoding UTF-8 -Xlint:deprecation \
    -classpath "$PLATFORM_JAR" \
    -d "$BUILD_DIR/android-classes" \
    "${ANDROID_SRCS[@]}"

echo "==> [4/6] Dexing class files with d8 (min-api 26)"
CLASS_FILES=()
while IFS= read -r f; do
    CLASS_FILES+=("$f")
done < <(find "$BUILD_DIR/android-classes" -name '*.class' | sort)

"$D8" --release --min-api 26 \
    --lib "$PLATFORM_JAR" \
    --output "$BUILD_DIR/dex" \
    "${CLASS_FILES[@]}"

echo "==> [5/6] Packaging DEX + arm64 CLI binary, zipaligning, and signing APK"
(
    cd "$BUILD_DIR/dex"
    zip -q -u "$BUILD_DIR/unsigned-unaligned.apk" classes.dex
)
if [[ -f "$DIST_DIR/nknopen-android-arm64" ]]; then
    mkdir -p "$BUILD_DIR/native/lib/arm64-v8a"
    cp "$DIST_DIR/nknopen-android-arm64" "$BUILD_DIR/native/lib/arm64-v8a/libnknopen.so"
    chmod 0755 "$BUILD_DIR/native/lib/arm64-v8a/libnknopen.so"
    (
        cd "$BUILD_DIR/native"
        zip -q -0 -u "$BUILD_DIR/unsigned-unaligned.apk" lib/arm64-v8a/libnknopen.so
    )
    echo "    bundled dist/nknopen-android-arm64 -> lib/arm64-v8a/libnknopen.so"
else
    echo "    note: dist/nknopen-android-arm64 absent; run scripts/build_android.sh first to bundle CLI"
fi

"$ZIPALIGN" -f -p 4 "$BUILD_DIR/unsigned-unaligned.apk" "$BUILD_DIR/aligned.apk"

if [[ ! -f "$DEBUG_KEYSTORE" ]]; then
    keytool -genkeypair -noprompt \
        -keystore "$DEBUG_KEYSTORE" \
        -storetype PKCS12 \
        -alias nknopen-debug \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -storepass android \
        -keypass android \
        -dname "CN=nknopen Debug, OU=nknopen, O=nknopen, L=Local, ST=Local, C=US"
fi

"$APKSIGNER" sign \
    --ks "$DEBUG_KEYSTORE" \
    --ks-key-alias nknopen-debug \
    --ks-pass pass:android \
    --key-pass pass:android \
    --out "$OUT_APK" \
    "$BUILD_DIR/aligned.apk"

echo "==> [6/6] Verifying APK signature and manifest badging"
"$APKSIGNER" verify --verbose --print-certs "$OUT_APK"
"$AAPT2" dump badging "$OUT_APK" | head -n 30

# Ensure zero compiled/binary leftovers inside android/ source directory
LEFTOVERS="$(find "$ANDROID_DIR" \( -name '*.class' -o -name '*.dex' -o -name '*.apk' -o -name '*.keystore' -o -name '*.png' \) | wc -l | tr -d ' ')"
if [[ "$LEFTOVERS" != "0" ]]; then
    echo "ERROR: found $LEFTOVERS unexpected binary/build artifacts under $ANDROID_DIR" >&2
    exit 1
fi

ls -lh "$OUT_APK"
echo "BUILD SUCCESS: $OUT_APK"
