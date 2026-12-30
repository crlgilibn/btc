#!/usr/bin/env bash
# build_btc_apk.sh — Zero-Gradle build of standalone "btc" Android APK (de.ibz.btc, API 26..34, Android 17 safe)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_SDK_ROOT:-/home/ibz/dev/tools/android-sdk}"
JAVA_HOME="${JAVA_HOME:-/home/ibz/dev/tools/jdk-21.0.12.1+1}"
export PATH="$JAVA_HOME/bin:$PATH"
BT="$SDK/build-tools/34.0.0"
PLATFORM="$SDK/platforms/android-34/android.jar"
STAGE="$ROOT/build/stage"
OUT_APK="$ROOT/build/btc.apk"

rm -rf "$STAGE"
mkdir -p "$STAGE/classes" "$STAGE/dex"

javac -source 1.8 -target 1.8 -bootclasspath "$PLATFORM" \
    -d "$STAGE/classes" \
    "$ROOT"/src/de/ibz/btc/*.java

python3 - "$STAGE/classes" <<'PY'
import sys
from pathlib import Path
for p in Path(sys.argv[1]).rglob("*.class"):
    b = p.read_bytes()
    if b"\x00\x10MethodParameters" in b:
        p.write_bytes(b.replace(b"\x00\x10MethodParameters", b"\x00\x10MethodParameterX"))
PY

jar cf "$STAGE/classes.jar" -C "$STAGE/classes" .
"$BT/d8" --min-api 26 --lib "$PLATFORM" --output "$STAGE/dex" "$STAGE/classes.jar"

"$BT/aapt2" compile --dir "$ROOT/res" -o "$STAGE/res.zip"
"$BT/aapt2" link \
    -I "$PLATFORM" \
    --manifest "$ROOT/AndroidManifest.xml" \
    -A "$ROOT/assets" \
    --min-sdk-version 26 --target-sdk-version 34 \
    -o "$STAGE/unaligned.apk" "$STAGE/res.zip"

(cd "$STAGE/dex" && zip -q "$STAGE/unaligned.apk" classes.dex)
if [ -d "$ROOT/libs/arm64-v8a" ] && [ -n "$(ls -A "$ROOT/libs/arm64-v8a" 2>/dev/null)" ]; then
    mkdir -p "$STAGE/lib/arm64-v8a"
    cp -a "$ROOT/libs/arm64-v8a/"*.so "$STAGE/lib/arm64-v8a/"
    (cd "$STAGE" && zip -q -0 "$STAGE/unaligned.apk" lib/arm64-v8a/*.so)
fi
"$BT/zipalign" -f -p 4 "$STAGE/unaligned.apk" "$OUT_APK"
KEYSTORE="$ROOT/build/btc.keystore"
if [ ! -f "$KEYSTORE" ]; then
    keytool -genkeypair -v -keystore "$KEYSTORE" -storepass btc1234 -keypass btc1234 \
        -alias btckey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=btc,O=ibz,C=DE" >/dev/null 2>&1
fi
"$BT/apksigner" sign \
    --ks "$KEYSTORE" \
    --ks-key-alias btckey \
    --ks-pass pass:btc1234 \
    --key-pass pass:btc1234 \
    "$OUT_APK"

"$BT/apksigner" verify "$OUT_APK"
(cd "$ROOT/build" && sha256sum "$(basename "$OUT_APK")" > "$(basename "$OUT_APK").sha256")
rm -rf "$STAGE"
ls -lh "$OUT_APK" "${OUT_APK}.sha256"
