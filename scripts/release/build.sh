#!/usr/bin/env bash
# Build a complete Vaslid release into ./dist: panel and node bundles for
# amd64/arm64 (Xray and Hysteria2 compiled from pinned upstream source), the
# four installers with embedded sha256 pins, SHA256SUMS and release notes.
#
# Used by .github/workflows/release.yml and for local test releases, so a
# test install exercises exactly the release artifacts.
#
# usage: scripts/release/build.sh VERSION [REPO]
#   env: ARCHES="amd64 arm64"  SKIP_WEB=1 (reuse an existing web build)
set -euo pipefail
V="${1:?usage: build.sh VERSION [REPO]}"
REPO="${2:-amindarwishorg/Vaslid-Panel}"
[[ "$V" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "invalid version '$V'" >&2; exit 1; }
# Xray-core v26.11.9 (tag commit 676eaf66; the release tags are not valid Go
# module versions, so the pseudo-version of that commit, as in the app engine).
# v1.4.0: up from v26.3.27 for the security releases in between (v26.10.21:
# compromised root certificates removed; v26.10.31: MPTCP off by default,
# Linux IPv4 MPTCP remote root) and GO-2026-6651 (known gaps 60).
XRAY_MODULE_VERSION="${XRAY_MODULE_VERSION:-v1.260327.1-0.20261109052709-676eaf66f8f0}"
XRAY_RELEASE="${XRAY_RELEASE:-v26.11.9}"
# Security updates of Xray's dependencies on top of the pinned release
# (govulncheck, v1.3.0): gRPC server panic / HTTP/2 memory exhaustion
# (GO-2026-6443, -6348, -6061), compress and brotli decoders (GO-2026-6865,
# -6888), websocket mask PRNG (GO-2026-6278), golang.org/x/net, crypto and
# text fixes (all at or above what v26.11.9's go.mod requires: nothing is
# downgraded).
XDEPS="golang.org/x/net@v0.63.0 golang.org/x/crypto@v0.60.0 golang.org/x/text@v0.44.0"
XRAY_DEP_PINS="${XRAY_DEP_PINS:-google.golang.org/grpc@v1.85.0 github.com/klauspost/compress@v1.20.5 github.com/andybalholm/brotli@v1.3.0 github.com/gorilla/websocket@v1.5.4-0.20240701034025-d67f41855da4 $XDEPS}"
# the same for Hysteria v2.14.0 (newest release; its go.mod lags behind)
HYSTERIA_DEP_PINS="${HYSTERIA_DEP_PINS:-github.com/klauspost/compress@v1.20.5 github.com/andybalholm/brotli@v1.3.0 $XDEPS}"
HYSTERIA_TAG="${HYSTERIA_TAG:-app/v2.14.0}"
# the commit the tag pointed to when it was reviewed: a moved tag (taken-over
# repository or account) must fail the build, not ship as a pinned bundle
HYSTERIA_COMMIT="${HYSTERIA_COMMIT:-c2b181e0b0e72b077e4b0b7297735af14d1f9929}"
ARCHES="${ARCHES:-amd64 arm64}"
cd "$(dirname "$0")/../.."
ROOT="$PWD"
C="$(git rev-parse --short HEAD 2>/dev/null || echo "${COMMIT:-unknown}")"
PKG=github.com/amindarwishorg/vaslid-panel/internal/version
OUT="$ROOT/out"
rm -rf dist "$OUT/node-"* "$OUT/panel-"*
mkdir -p dist "$OUT"

if [ "${SKIP_WEB:-0}" != 1 ]; then make web; fi

# --- data planes from pinned source ------------------------------------
XRAY_STAMP="$XRAY_MODULE_VERSION $XRAY_DEP_PINS"
if [ ! -d "$OUT/src" ] || [ "$(cat "$OUT/src/.pins" 2>/dev/null)" != "$XRAY_STAMP" ]; then
  rm -rf "$OUT/src"; mkdir -p "$OUT/src"
  # shellcheck disable=SC2086
  (cd "$OUT/src" && go mod init vaslid-xray-build >/dev/null 2>&1 && go get "github.com/xtls/xray-core/main@${XRAY_MODULE_VERSION}" $XRAY_DEP_PINS)
  echo "$XRAY_STAMP" > "$OUT/src/.pins"
fi
if [ ! -d "$OUT/hysteria" ]; then
  git clone -q --depth 1 --branch "${HYSTERIA_TAG}" https://github.com/apernet/hysteria "$OUT/hysteria"
fi
# dependency security updates on the reviewed commit (go.mod only)
git -C "$OUT/hysteria" checkout -q -- app/go.mod app/go.sum
# shellcheck disable=SC2086
(cd "$OUT/hysteria/app" && go get $HYSTERIA_DEP_PINS >/dev/null 2>&1 && go mod tidy >/dev/null 2>&1) || { echo "hysteria dependency update failed" >&2; exit 1; }
HY_VER="${HYSTERIA_TAG#app/}"
HY_COMMIT="$(git -C "$OUT/hysteria" rev-parse HEAD)"
if [ "$HY_COMMIT" != "$HYSTERIA_COMMIT" ]; then
  echo "hysteria tag $HYSTERIA_TAG is at $HY_COMMIT, expected $HYSTERIA_COMMIT - refusing to build" >&2
  exit 1
fi
for a in $ARCHES; do
  mkdir -p "$OUT/node-$a/systemd"
  (cd "$OUT/src" && CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -buildid=" -o "$OUT/node-$a/xray" github.com/xtls/xray-core/main)
  # hysteria reads its version from ldflags like its own build script does
  HYPKG=github.com/apernet/hysteria/app/v2/cmd
  (cd "$OUT/hysteria/app" && CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath \
    -ldflags "-s -w -buildid= -X $HYPKG.appVersion=$HY_VER -X $HYPKG.appCommit=$HY_COMMIT -X $HYPKG.appType=release -X $HYPKG.appPlatform=linux -X $HYPKG.appArch=$a" \
    -o "$OUT/node-$a/hysteria" .)
done

# --- geo data: pinned release and sha256 (reproducible; a substituted
# "latest" file is refused) -------------------------------------------------
GEO_TAG=202611232203
# (a function, not an associative array: the script also runs on macOS's bash 3.2)
geo_pin() {
  case "$1" in
    geoip.dat) echo d4ec4c5e5d5a38c1399964ea9fd8c94288426a3b31b483904b67819fc07f4466 ;;
    geosite.dat) echo 2750ac87489925b493cdfe16a5478b332ecc7e748fc017f9f1a3c63ae30e25ba ;;
  esac
}
for f in geoip.dat geosite.dat; do
  if [ ! -f "$OUT/$f" ] || ! echo "$(geo_pin "$f")  $OUT/$f" | sha256sum -c - >/dev/null 2>&1; then
    curl -fsSL --retry 5 --retry-delay 15 --retry-all-errors -o "$OUT/$f" "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/$GEO_TAG/$f"
    echo "$(geo_pin "$f")  $OUT/$f" | sha256sum -c - || { echo "geo data $f does not match its pin"; exit 1; }
  fi
done

# PPTP was removed in v1.2.0: node bundles no longer carry pptpd packages.
for a in $ARCHES; do mkdir -p "$OUT/node-$a"; done

sha() { sha256sum "$1" | awk '{print $1}'; }
# --- node bundles + node installers ----------------------------------------
for a in $ARCHES; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X $PKG.Version=$V -X $PKG.Commit=$C -X $PKG.Repo=$REPO" -o "$OUT/node-$a/vaslid-agent" ./cmd/vaslid-agent
  cp scripts/node/systemd/*.service "$OUT/node-$a/systemd/"
  cp scripts/node/sysctl.conf "$OUT/geoip.dat" "$OUT/geosite.dat" "$OUT/node-$a/"
  tar -C "$OUT/node-$a" --owner=0 --group=0 -czf "dist/vaslid-node-linux-$a.tar.gz" .
done
pin() { # KEY=sha for every built arch; absent arches get an impossible pin
  local kind="$1" a u
  for a in amd64 arm64; do
    u="$(echo "$a" | tr a-z A-Z)"
    if [ -f "dist/vaslid-$kind-linux-$a.tar.gz" ]; then
      echo "SHA_$(echo "$kind" | tr a-z A-Z)_$u=$(sha "dist/vaslid-$kind-linux-$a.tar.gz")"
    else
      echo "SHA_$(echo "$kind" | tr a-z A-Z)_$u=unavailable"
    fi
  done
}
# shellcheck disable=SC2046
scripts/release/render.sh scripts/install-node.sh dist/install-node.sh VERSION="$V" REPO="$REPO" $(pin node)
# shellcheck disable=SC2046
scripts/release/render.sh scripts/update-node.sh dist/update-node.sh VERSION="$V" REPO="$REPO" $(pin node)
NI=$(sha dist/install-node.sh); NU=$(sha dist/update-node.sh)

# --- panel bundles + panel installers ----------------------------------------
for a in $ARCHES; do
  mkdir -p "$OUT/panel-$a"
  CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X $PKG.Version=$V -X $PKG.Commit=$C -X $PKG.Repo=$REPO -X $PKG.NodeInstallerSHA256=$NI -X $PKG.NodeUpdaterSHA256=$NU" -o "$OUT/panel-$a/vaslid-panel" ./cmd/vaslid-panel
  tar -C "$OUT/panel-$a" --owner=0 --group=0 -czf "dist/vaslid-panel-linux-$a.tar.gz" .
done
# shellcheck disable=SC2046
scripts/release/render.sh scripts/install.sh dist/install.sh VERSION="$V" REPO="$REPO" $(pin panel)
# shellcheck disable=SC2046
scripts/release/render.sh scripts/update-panel.sh dist/update-panel.sh VERSION="$V" REPO="$REPO" $(pin panel)
(cd dist && sha256sum -- * > SHA256SUMS)

# --- release notes with the four pinned commands ----------------------------
one() { # pinned one-liner: download, verify, run
  echo "( f=\$(mktemp) || exit 1; if ! curl -fsSL --proto '=https' --tlsv1.2 https://github.com/$REPO/releases/download/$V/$1 -o \"\$f\"; then echo 'Vaslid: could not download $1' >&2; r=1; elif ! echo \"$(sha "dist/$1")  \$f\" | sha256sum -c - >/dev/null 2>&1; then echo 'Vaslid: $1 checksum mismatch - not running it' >&2; r=1; else bash \"\$f\" $2; r=\$?; fi; rm -f \"\$f\"; exit \$r )"
}
onepriv() { # private repository: the token is read from /etc/vaslid/github-token (asked once, never echoed or on a command line)
  # temp files live in one directory removed on exit (also when interrupted);
  # a token GitHub rejects (expired/revoked) is removed so the next run asks again
  echo "( umask 077; install -d -m 700 /etc/vaslid; [ -s /etc/vaslid/github-token ] || { read -rsp 'GitHub token (fine-grained, Contents: read): ' T </dev/tty; printf '%s' \"\$T\" > /etc/vaslid/github-token; T=; echo; }; d=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$d\"' EXIT; IFS= read -r t < /etc/vaslid/github-token; printf 'Authorization: Bearer %s\\n' \"\$t\" > \"\$d/h\"; t=; c=\$(curl -sS --proto '=https' --tlsv1.2 -o \"\$d/r\" -w '%{http_code}' -H @\"\$d/h\" https://api.github.com/repos/$REPO/releases/tags/$V); if [ \"\$c\" = 401 ]; then rm -f /etc/vaslid/github-token; echo 'Vaslid: GitHub rejected the token (expired or revoked); run the command again and enter a new one' >&2; exit 1; elif [ \"\$c\" != 200 ]; then echo \"Vaslid: release $V not reachable with the token (HTTP \$c; needs Contents: read on $REPO)\" >&2; exit 1; fi; id=\$(python3 -c 'import json,sys; print(next(str(a[\"id\"]) for a in json.load(sys.stdin)[\"assets\"] if a[\"name\"]==\"$1\"))' < \"\$d/r\") || exit 1; curl -fsSL --proto '=https' --tlsv1.2 -H @\"\$d/h\" -H 'Accept: application/octet-stream' -o \"\$d/f\" https://api.github.com/repos/$REPO/releases/assets/\$id || exit 1; rm -f \"\$d/h\"; if echo \"$(sha "dist/$1")  \$d/f\" | sha256sum -c - >/dev/null 2>&1; then bash \"\$d/f\" $2; else echo 'Vaslid: $1 checksum mismatch - not running it' >&2; exit 1; fi )"
}
PRE=""
case "$V" in *-*) PRE="> **Pre-release** — not production-ready until every gate in docs/release-readiness.md is green." ;; esac
# the CHANGELOG section of this version ("## [0.1.0-alpha.4] ...") up to the next version
section() { awk -v v="## [$1]" 'index($0, v) == 1 {on=1; next} on && /^## \[/ {exit} on && !/^\[[^]]+\]: / {print}' CHANGELOG.md 2>/dev/null || true; }
CHANGES="$(section "${V#v}")"
# a pre-release without its own section shows the section of the version it leads to
if [ -z "$CHANGES" ] && [ "${V#*-}" != "$V" ]; then CHANGES="$(section "$(echo "${V#v}" | cut -d- -f1)")"; fi
cat > "$OUT/notes.md" <<NOTES
# Vaslid Panel $V
$PRE

Commit: \`$C\` · Xray-core ${XRAY_RELEASE} (${XRAY_MODULE_VERSION}) · Hysteria ${HYSTERIA_TAG}

## What's new
${CHANGES:-See CHANGELOG.md.}

## 1) Install the panel (Ubuntu Server 24.04, run as root — asks only for the domain)
\`\`\`bash
$(one install.sh "")
\`\`\`

### Restore a backup on a new server (instead of step 1)
Copy the backup (Settings → Backup, or \`vaslid-panel backup FILE\`) to the new server as \`/root/vaslid-backup.tar.gz\`, point the panel domain's A record to the new server, then:
\`\`\`bash
$(one install.sh "--restore /root/vaslid-backup.tar.gz")
\`\`\`
Users, nodes, settings, admins (same passwords), the secret panel path and the certificate are kept; enrolled nodes keep trusting the panel.

## 2) Install a node
Panel → Nodes → select node → **Install command** (contains a one-time token), or **SSH → Auto install**.
Template (token comes from the panel):
\`\`\`bash
$(one install-node.sh "--panel https://PANEL_DOMAIN --token TOKEN --port 62050 --version $V")
\`\`\`

## 3) Update the panel
\`\`\`bash
$(one update-panel.sh "")
\`\`\`

## 4) Update a node (or Panel → Nodes → SSH → Update)
\`\`\`bash
$(one update-node.sh "--version $V")
\`\`\`

## Private repository
If this repository is private, create a fine-grained GitHub token with **Contents: read** on this repository only. The commands below ask for it once and keep it in \`/etc/vaslid/github-token\` (root, mode 600); it is never echoed, never on a command line and never sent to the panel or the nodes' VPN services. Panel and nodes keep working without GitHub after installation; remove the file whenever you like.
\`\`\`bash
# panel install / update
$(onepriv install.sh "")
$(onepriv update-panel.sh "")
# node update (node install: the panel's install command, after placing the token file on the node)
$(onepriv update-node.sh "--version $V")
\`\`\`
"Update via agent" from the panel downloads from the public release URL; for a private repository update nodes with SSH → Update or the command above.

SHA256SUMS is attached; every installer pins the sha256 of the bundles of this release.
Each command above verifies its installer before running it; nothing is downloaded from outside this release except Ubuntu packages.

## After installing
1. Log in with the URL, username and password printed on the install terminal (recovery: \`vaslid-panel admin reset-password admin\`).
2. Nodes → add a node → install it (command or SSH with the host-key fingerprint).
3. Cores → create the protocols and tick the nodes: the hosts are created automatically and start **Ungrouped** (usable by nobody); in Hosts make them **Public** or assign them to groups.
4. Users → create users and share the subscription link.

Guides: [Persian admin guide](https://github.com/$REPO/blob/$V/docs/admin-guide-fa.md) · [README](https://github.com/$REPO/blob/$V/README.md) · [Known gaps](https://github.com/$REPO/blob/$V/docs/known-gaps.md) · [Changelog](https://github.com/$REPO/blob/$V/CHANGELOG.md)
NOTES
echo "release $V built in dist/ (notes: out/notes.md)"
ls -l dist
