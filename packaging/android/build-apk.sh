#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/27.0.12077973}"
BT="$SDK/build-tools/35.0.0"
PLATFORM="$SDK/platforms/android-35/android.jar"
JDK17="${JAVA_HOME:-$HOME/.local/opt/jdk17}"
BUILD_DIR="$ROOT/target/android"
ABI="${ABI:-arm64-v8a}"
RUST_TARGET="${RUST_TARGET:-aarch64-linux-android}"

if [[ "$ABI" == "x86_64" ]]; then
  RUST_TARGET="x86_64-linux-android"
fi

mkdir -p "$BUILD_DIR/apk" "$BUILD_DIR/gen"

export ANDROID_HOME="$SDK"
export ANDROID_SDK_ROOT="$SDK"
export ANDROID_NDK_HOME="$NDK"
export ANDROID_NDK_ROOT="$NDK"
export ANDROID_JAR="$PLATFORM"
export ANDROID_PLATFORM="android-35"
export JAVA_HOME="$JDK17"
export PATH="$JDK17/bin:$BT:$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android24-clang"
export CC_aarch64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
export CC_x86_64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android24-clang"
export CXX_x86_64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android24-clang++"
export AR_x86_64_linux_android="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"

echo "==> Building native library ($ABI / $RUST_TARGET)"
cargo ndk -t "$ABI" -P 24 -- build --release --lib --target "$RUST_TARGET"

LIB_SRC="$ROOT/target/$RUST_TARGET/release/libvoidvault.so"
test -f "$LIB_SRC"

echo "==> Preparing APK structure"
rm -rf "$BUILD_DIR/apk"
mkdir -p "$BUILD_DIR/apk/lib/$ABI"
cp "$LIB_SRC" "$BUILD_DIR/apk/lib/$ABI/libvoidvault.so"

echo "==> Compiling resources"
"$BT/aapt2" compile --dir "$ROOT/android/app/src/main/res" -o "$BUILD_DIR/res.zip"
"$BT/aapt2" link \
  -I "$PLATFORM" \
  --manifest "$ROOT/android/app/src/main/AndroidManifest.xml" \
  --java "$BUILD_DIR/gen" \
  -o "$BUILD_DIR/voidvault-${ABI}-unaligned.apk" \
  "$BUILD_DIR/res.zip"

echo "==> Packaging native lib"
cd "$BUILD_DIR/apk"
zip -qur "$BUILD_DIR/voidvault-${ABI}-unaligned.apk" lib/

echo "==> Aligning"
cd "$ROOT"
"$BT/zipalign" -f 4 "$BUILD_DIR/voidvault-${ABI}-unaligned.apk" "$BUILD_DIR/voidvault-${ABI}-unsigned.apk"

echo "==> Signing (debug keystore)"
KS="$BUILD_DIR/debug.keystore"
if [[ ! -f "$KS" ]]; then
  keytool -genkeypair -v \
    -keystore "$KS" -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=VoidVault Debug,O=VoidVault,C=RU" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$BUILD_DIR/voidvault-${ABI}.apk" "$BUILD_DIR/voidvault-${ABI}-unsigned.apk"
"$BT/apksigner" verify --print-certs "$BUILD_DIR/voidvault-${ABI}.apk" | head -5

echo "==> APK ready: $BUILD_DIR/voidvault-${ABI}.apk"
ls -lh "$BUILD_DIR/voidvault-${ABI}.apk"
