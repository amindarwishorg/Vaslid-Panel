#!/usr/bin/env bash
# notices.sh OUT : third-party notices of Vaslid VPN for Android.
# The Go engine part lists exactly the modules linked into the Android
# engine (go list -deps for GOOS=android) with each module's own license and
# notice files; Go's license; the Android libraries (all Apache-2.0) with the
# Apache-2.0 text. Runs with bash 3.2 (macOS) and GNU bash.
set -euo pipefail
OUT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT/android/engine"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

{
  echo "Vaslid VPN for Android - third-party software"
  echo
  echo "Source code of this app and of its engine: https://github.com/amindarwishorg/Vaslid-Panel"
  echo "(directories android/app and android/engine). Xray-core is distributed under the"
  echo "Mozilla Public License 2.0; its source code is available at"
  echo "https://github.com/XTLS/Xray-core (version listed below)."
  echo
} > "$OUT"

# modules linked into the Android engine (not the main module, not std)
GOOS=android GOARCH=arm64 CGO_ENABLED=1 GOFLAGS=-mod=readonly \
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' . \
  | sort -u | grep -v '^$' > "$tmp/mods"
n=0
echo "== Go modules in the engine ==" >> "$OUT"
echo >> "$OUT"
while IFS='|' read -r path ver dir; do
  [ -n "$dir" ] || continue
  n=$((n+1))
  echo "-- $path $ver" >> "$OUT"
  found=0
  for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/license* "$dir"/PATENTS; do
    [ -f "$f" ] || continue
    found=1
    echo >> "$OUT"
    sed 's/\r$//' "$f" >> "$OUT"
    echo >> "$OUT"
  done
  if [ $found = 0 ]; then
    echo "   (no license file in the module root; see the module's source)" >> "$OUT"
  fi
  echo >> "$OUT"
done < "$tmp/mods"
[ $n -gt 10 ] || { echo "notices: only $n modules found" >&2; exit 1; }

{
  echo "== Go standard library and runtime ($(go env GOVERSION)) =="
  echo
  gl=""
  for f in "$(go env GOROOT)/LICENSE" "$(go env GOROOT)/../LICENSE"; do [ -f "$f" ] && { gl=$f; break; }; done
  if [ -n "$gl" ]; then sed 's/\r$//' "$gl"; else echo "BSD-3-Clause, https://go.dev/LICENSE"; fi
  echo
  echo "== Android libraries (Apache License 2.0) =="
  echo
  echo "AndroidX (core, activity, appcompat, core-splashscreen, lifecycle), Jetpack Compose"
  echo "(ui, material3), Kotlin standard library and kotlinx.coroutines:"
  echo "Copyright The Android Open Source Project; Copyright JetBrains s.r.o. and Kotlin"
  echo "Programming Language contributors. Licensed under the Apache License, Version 2.0:"
  echo
} >> "$OUT"
# the Apache-2.0 text from a linked module that carries it verbatim
apache=$(grep -l 'TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION' $(cut -d'|' -f3 "$tmp/mods" | sed 's#$#/LICENSE#') 2>/dev/null | head -1 || true)
if [ -n "$apache" ]; then
  sed 's/\r$//' "$apache" >> "$OUT"
else
  echo "https://www.apache.org/licenses/LICENSE-2.0" >> "$OUT"
fi
# the IPsec helper (android/charon): strongSwan + OpenSSL, GPLv2+
{
  echo
  echo "== IPsec helper (IKEv2 PSK + EAP, IPsec XAuth) =="
  echo
  echo "lib/<abi>/libvaslidcharon.so, libstrongswan.so, libcharon.so, libipsec.so:"
  echo "strongSwan 6.1.0 (https://www.strongswan.org) with a bridge to the app,"
  echo "licensed under the GNU General Public License version 2 or later."
  echo "Copyright (C) the strongSwan Project and its contributors; bridge"
  echo "Copyright (C) 2026 Vaslid contributors. Statically linked with OpenSSL 3.5.10"
  echo "(Apache License 2.0, https://www.openssl.org). Complete corresponding source:"
  echo "https://github.com/amindarwishorg/Vaslid-Panel (android/charon: bridge, build"
  echo "script, pinned upstream archives and their SHA-256), the upstream archives at"
  echo "https://download.strongswan.org/strongswan-6.1.0.tar.bz2 and"
  echo "https://github.com/openssl/openssl/releases/tag/openssl-3.5.10, and attached"
  echo "to every app release on GitHub."
  echo
  sed 's/\r$//' "$ROOT/android/charon/COPYING"
} >> "$OUT"

# fonts bundled in the app (res/font): Vazirmatn, SIL Open Font License 1.1
{
  echo
  echo "== Fonts =="
  echo
  echo "Vazirmatn v33.003 (res/font/vazirmatn.ttf, converted from the panel's"
  echo "internal/brand/files/fonts/Vazirmatn-Variable.woff2 to TTF)"
  echo
  sed 's/\r$//' "$ROOT/internal/brand/files/fonts/OFL-Vazirmatn.txt"
} >> "$OUT"
echo "notices: $n Go modules -> $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"
