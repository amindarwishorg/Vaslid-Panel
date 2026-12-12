#!/usr/bin/env bash
# Build the Vaslid charon helper (strongSwan charon + libipsec + our IPC
# bridge, GPLv2+) for the app's ABIs and put it into the app's jniLibs:
#   android/app/src/main/jniLibs/<abi>/{libvaslidcharon.so (executable),
#     libstrongswan.so, libcharon.so, libipsec.so}
#
#   android/charon/build.sh [ABI...]      (default: arm64-v8a armeabi-v7a x86_64)
#
# Needs ANDROID_NDK_HOME (or ANDROID_HOME with an NDK), curl, make, perl.
# Sources are pinned by SHA-256 (release signatures verified when the pins
# were set, see README.md). Output and downloads stay in android/charon/build
# (not committed).
set -euo pipefail

SWAN_VERSION=6.1.0
SWAN_SHA256=fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4
OSSL_VERSION=3.5.10
OSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
B=$HERE/build
OUT=$ROOT/android/app/src/main/jniLibs
ABIS=("$@")
[ ${#ABIS[@]} -gt 0 ] || ABIS=(arm64-v8a armeabi-v7a x86_64)

NDK=${ANDROID_NDK_HOME:-}
if [ -z "$NDK" ]; then
  NDK=$(ls -d "${ANDROID_HOME:?set ANDROID_HOME or ANDROID_NDK_HOME}"/ndk/* 2>/dev/null | sort -V | tail -1)
fi
[ -x "$NDK/ndk-build" ] || { echo "charon: no NDK at '$NDK'" >&2; exit 1; }
case "$(uname -s)" in
  Darwin) HOST=darwin-x86_64 ;;
  Linux) HOST=linux-x86_64 ;;
  *) echo "charon: unsupported build host" >&2; exit 1 ;;
esac
TOOLS=$NDK/toolchains/llvm/prebuilt/$HOST/bin
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
fetch() { # fetch URL FILE SHA256
  local url=$1 f=$B/dl/$2 want=$3
  mkdir -p "$B/dl"
  if [ ! -f "$f" ] || [ "$(sha256 "$f")" != "$want" ]; then
    curl -fsSL --retry 3 -o "$f.part" "$url"
    mv "$f.part" "$f"
  fi
  [ "$(sha256 "$f")" = "$want" ] || { echo "charon: checksum mismatch for $2" >&2; rm -f "$f"; exit 1; }
}

fetch "https://download.strongswan.org/strongswan-$SWAN_VERSION.tar.bz2" "strongswan-$SWAN_VERSION.tar.bz2" "$SWAN_SHA256"
fetch "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VERSION/openssl-$OSSL_VERSION.tar.gz" "openssl-$OSSL_VERSION.tar.gz" "$OSSL_SHA256"

SWAN=$B/src/strongswan-$SWAN_VERSION
if [ ! -f "$SWAN/.vaslid-ok" ]; then
  rm -rf "$SWAN"; mkdir -p "$B/src"
  tar -xjf "$B/dl/strongswan-$SWAN_VERSION.tar.bz2" -C "$B/src"
  touch "$SWAN/.vaslid-ok"
fi

ossl_target() {
  case "$1" in
    arm64-v8a) echo android-arm64 ;;
    armeabi-v7a) echo android-arm ;;
    x86_64) echo android-x86_64 ;;
    *) echo "charon: unknown ABI $1" >&2; exit 1 ;;
  esac
}

for abi in "${ABIS[@]}"; do
  dst=$B/ossl/$abi
  [ -f "$dst/lib/libcrypto.a" ] && continue
  src=$B/src/openssl-$OSSL_VERSION-$abi
  rm -rf "$src"; mkdir -p "$src"
  tar -xzf "$B/dl/openssl-$OSSL_VERSION.tar.gz" -C "$src" --strip-components=1
  ( cd "$src"
    export ANDROID_NDK_ROOT=$NDK PATH=$TOOLS:$PATH
    ./Configure "$(ossl_target "$abi")" -D__ANDROID_API__=26 no-shared no-module no-tests \
      no-apps no-docs no-engine no-dso no-ui-console --prefix="$dst" --libdir=lib >/dev/null
    make -j"$JOBS" build_libs >/dev/null
    make install_dev >/dev/null )
  rm -rf "$src"
done

"$NDK/ndk-build" -j"$JOBS" -C "$HERE" \
  NDK_PROJECT_PATH="$B/ndk" NDK_OUT="$B/ndk/obj" NDK_LIBS_OUT="$B/ndk/libs" \
  APP_BUILD_SCRIPT="$HERE/jni/Android.mk" NDK_APPLICATION_MK="$HERE/jni/Application.mk" \
  VASLID_ABI="${ABIS[*]}" VASLID_SWAN="$SWAN" VASLID_OSSL="$B/ossl" >"$B/ndk-build.log" 2>&1 \
  || { tail -40 "$B/ndk-build.log" >&2; exit 1; }

for abi in "${ABIS[@]}"; do
  mkdir -p "$OUT/$abi"
  for l in libstrongswan.so libcharon.so libipsec.so; do
    install -m 0644 "$B/ndk/libs/$abi/$l" "$OUT/$abi/$l"
  done
  # an executable named lib*.so: installed (extracted) with the app's
  # native libraries, the only place an app may execute files from
  install -m 0755 "$B/ndk/libs/$abi/vaslidcharon" "$OUT/$abi/libvaslidcharon.so"
done
echo "charon: strongSwan $SWAN_VERSION, OpenSSL $OSSL_VERSION -> $OUT (${ABIS[*]})"
