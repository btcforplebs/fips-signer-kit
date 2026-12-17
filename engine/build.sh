#!/usr/bin/env bash
#
# Builds the built-in engine (libfips_signer_engine.so) for Android into
# ../kotlin/fipssigner/src/main/jniLibs/<abi>/. The .so files are not
# committed; run this before building the Kotlin library.
#
# Usage: ./build.sh [abi ...]   (default: arm64-v8a x86_64)
#
# Needs rustup (rust-toolchain.toml pins the compiler), cargo-ndk and
# Android NDK $NDK_VERSION.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$SCRIPT_DIR"

NDK_VERSION="28.2.13676358"
MIN_SDK=26
OUT="$ROOT/kotlin/fipssigner/src/main/jniLibs"

TARGETS=(
    "aarch64-linux-android:arm64-v8a"
    "x86_64-linux-android:x86_64"
    "armv7-linux-androideabi:armeabi-v7a"
)
DEFAULT_ABIS=(arm64-v8a x86_64)
JNI_SYMBOLS=(nativeStart nativeDial nativeStatusJson nativeControl nativeStop)

export CARGO_INCREMENTAL=0
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$SCRIPT_DIR=/engine"

find_ndk() {
    local candidate
    for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-}/ndk/$NDK_VERSION" "${ANDROID_SDK_ROOT:-}/ndk/$NDK_VERSION" \
        "$HOME/Android/Sdk/ndk/$NDK_VERSION" "$HOME/Library/Android/sdk/ndk/$NDK_VERSION"; do
        [ -n "$candidate" ] && [ -f "$candidate/source.properties" ] || continue
        if grep -q "Pkg.Revision *= *$NDK_VERSION" "$candidate/source.properties"; then
            echo "$candidate"
            return
        fi
    done
    echo "Android NDK $NDK_VERSION not found (sdkmanager \"ndk;$NDK_VERSION\")" >&2
    exit 1
}

check_symbols() {
    local lib="$1" exports
    exports="$("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-nm -D "$lib")"
    for sym in "${JNI_SYMBOLS[@]}"; do
        if [[ "$exports" != *"Java_com_btcforplebs_fipssigner_engine_EngineNative_$sym"* ]]; then
            echo "Missing JNI symbol $sym in $lib" >&2
            exit 1
        fi
    done
}

command -v cargo-ndk > /dev/null || { echo "cargo-ndk not found (cargo install cargo-ndk)" >&2; exit 1; }
ANDROID_NDK_HOME="$(find_ndk)"
export ANDROID_NDK_HOME

wanted=("$@")
[ ${#wanted[@]} -gt 0 ] || wanted=("${DEFAULT_ABIS[@]}")
for entry in "${TARGETS[@]}"; do
    target="${entry%%:*}" abi="${entry##*:}"
    [[ " ${wanted[*]} " == *" $abi "* ]] || continue
    echo "==> Android $abi ($target)"
    rustup target list --installed | grep -qx "$target" || rustup target add "$target"
    cargo ndk -t "$target" --platform "$MIN_SDK" -o "$OUT" build --release --locked --lib
    check_symbols "$OUT/$abi/libfips_signer_engine.so"
done

find "$OUT" -type f -name '*.so' -exec shasum -a 256 {} + | sort -k2
