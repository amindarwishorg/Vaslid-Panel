#!/usr/bin/env bash
# Build the Vaslid VPN app: the Go engine AAR (gomobile), then the signed
# direct APK and the Play AAB, with an SBOM (CycloneDX), the licence notices,
# the signer fingerprint and SHA256SUMS, into dist/android.
#
# usage: scripts/android/build.sh VERSION        (e.g. 1.0.0)
#   env: ANDROID_HOME (default ~/Library/Android/sdk or ~/Android/Sdk),
#        ANDROID_NDK_HOME (default: newest NDK under $ANDROID_HOME/ndk),
#        VASLID_SIGNING (signing properties; default ~/.config/vaslid/android-signing.properties)
set -euo pipefail
V="${1:?usage: build.sh VERSION}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "invalid version '$V'" >&2; exit 1; }
cd "$(dirname "$0")/../.."
ROOT="$PWD"
: "${ANDROID_HOME:=$( [ -d "$HOME/Library/Android/sdk" ] && echo "$HOME/Library/Android/sdk" || echo "$HOME/Android/Sdk")}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  for d in "$ANDROID_HOME"/ndk/*; do [ -f "$d/meta/platforms.json" ] && ANDROID_NDK_HOME="$d"; done
fi
[ -n "${ANDROID_NDK_HOME:-}" ] || { echo "no usable NDK under $ANDROID_HOME/ndk" >&2; exit 1; }
export ANDROID_HOME ANDROID_NDK_HOME
command -v gomobile >/dev/null || PATH="$(go env GOPATH)/bin:$PATH"
command -v gomobile >/dev/null || { echo "gomobile missing: go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest" >&2; exit 1; }
SIGN="${VASLID_SIGNING:-$HOME/.config/vaslid/android-signing.properties}"
[ -f "$SIGN" ] || { echo "signing properties not found ($SIGN): refusing to build an unsigned release" >&2; exit 1; }

# engine
mkdir -p android/app/libs
(cd android/engine && go test ./... && GOFLAGS=-mod=mod gomobile bind -target=android/arm64,android/arm,android/amd64 \
  -androidapi 26 -javapkg com.vaslid -trimpath -ldflags="-s -w -buildid= -checklinkname=0" -o ../app/libs/vaslid-engine.aar .)

# app
# third-party notices shown in the app (Account -> Open-source licences)
mkdir -p android/app/src/main/assets
bash scripts/android/notices.sh android/app/src/main/assets/third_party_notices.txt
(cd android && ./gradlew --no-daemon clean :app:assembleDirectRelease :app:bundlePlayRelease -Pvaslid.version="$V")

OUT="$ROOT/dist/android"
rm -rf "$OUT"; mkdir -p "$OUT"
cp android/app/build/outputs/apk/direct/release/app-direct-release.apk "$OUT/Vaslid-VPN-$V.apk"
cp android/app/build/outputs/bundle/playRelease/app-play-release.aab "$OUT/Vaslid-VPN-$V-play.aab"
BT=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
"$BT/apksigner" verify --print-certs "$OUT/Vaslid-VPN-$V.apk" | grep -E 'SHA-256' | head -1 > "$OUT/Vaslid-VPN-SIGNER.txt"
# SBOM (engine modules compiled in + release runtime classpath) and the
# licence notices the app shows
T=$(mktemp -d)
(cd android/engine && go list -deps -json ./... > "$T/go.json")
(cd android && ./gradlew --no-daemon -q :app:dependencies --configuration directReleaseRuntimeClasspath -Pvaslid.version="$V" > "$T/gradle.txt")
python3 -I scripts/android/sbom.py "$V" "$T/go.json" "$T/gradle.txt" > "$OUT/Vaslid-VPN-$V.sbom.cdx.json"
rm -rf "$T"
cp android/app/src/main/assets/third_party_notices.txt "$OUT/Vaslid-VPN-$V-THIRD_PARTY_NOTICES.txt"
(cd "$OUT" && sha256sum -- *.apk *.aab *.json *.txt > Vaslid-VPN-SHA256SUMS)
echo "built $OUT:"; ls -la "$OUT"; cat "$OUT/Vaslid-VPN-SIGNER.txt"
