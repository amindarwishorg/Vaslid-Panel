#!/usr/bin/env bash
# Vaslid node updater: replaces the agent and data-plane binaries of this
# release, keeps enrolment and state, and rolls back if the agent fails.
set -Eeuo pipefail

VERSION="@VERSION@"
REPO="@REPO@"
GH_TOKEN_FILE="/etc/vaslid/github-token"
SHA_AMD64="@SHA_NODE_AMD64@"
SHA_ARM64="@SHA_NODE_ARM64@"
WANT="" BUNDLE=""
while [ $# -gt 0 ]; do case "$1" in --version) WANT="${2:-}"; shift 2 ;; --bundle) BUNDLE="${2:-}"; shift 2 ;; --github-token-file) GH_TOKEN_FILE="${2:-}"; shift 2 ;; *) shift ;; esac; done

c_red=$'\e[31m' c_grn=$'\e[32m' c_rst=$'\e[0m'
info() { printf '%s\n' "${c_grn}Vaslid:${c_rst} $*"; }
die() { printf '%s\n' "${c_red}Vaslid error:${c_rst} $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
case "$VERSION" in @*) die "unreleased template" ;; esac
[ -z "$WANT" ] || [ "$WANT" = "$VERSION" ] || die "updater $VERSION does not match requested $WANT"
BIN=/usr/local/lib/vaslid/bin
[ -x "$BIN/vaslid-agent" ] || die "Vaslid node is not installed"
[ -f /etc/vaslid-agent/agent.json ] || die "node is not enrolled; use the install command from the panel"
case "$(uname -m)" in x86_64|amd64) ARCH=amd64; SHA="$SHA_AMD64" ;; aarch64|arm64) ARCH=arm64; SHA="$SHA_ARM64" ;; *) die "unsupported arch" ;; esac

# progress meter only on a terminal (panel SSH jobs and logs get errors only)
if [ -t 2 ]; then CURL_PROGRESS=--progress-bar; else CURL_PROGRESS=-sS; fi

# --- private repositories -------------------------------------------------
# With a GitHub token (fine-grained, "Contents: read" on this repository
# only) in /etc/vaslid/github-token (root, mode 600) or --github-token-file,
# release assets are fetched through the GitHub API. The token never appears
# on a command line, in a URL or in the output: a shell builtin reads it into
# a mode-600 header file that curl reads (-H @file), and curl does not send
# it on to the storage host the API redirects to. The sha256 pin below still
# decides whether anything is installed.
fetch_asset() { # NAME OUT
  local name="$1" out="$2" hdr meta code id t=""
  if [ ! -s "$GH_TOKEN_FILE" ]; then
    curl -fL $CURL_PROGRESS --proto '=https' --tlsv1.2 --retry 3 -o "$out" "https://github.com/$REPO/releases/download/$VERSION/$name"
    return
  fi
  command -v python3 >/dev/null || die "python3 is required to download from a private repository"
  case "$(stat -c '%a %U' "$GH_TOKEN_FILE" 2>/dev/null)" in
    "600 root"|"400 root") ;;
    *) echo "Vaslid: $GH_TOKEN_FILE must belong to root with mode 600 (chown root:root, chmod 600)" >&2; return 1 ;;
  esac
  # inside the temp directory the EXIT trap removes: an interrupted run
  # leaves no copy of the token behind
  hdr="$tmp/.gh-auth"; meta="$tmp/.gh-release.json"
  ( umask 077; : > "$hdr" )
  IFS= read -r t < "$GH_TOKEN_FILE" || [ -n "$t" ]
  printf 'Authorization: Bearer %s\n' "$t" > "$hdr"; t=""
  code="$(curl -sS --proto '=https' --tlsv1.2 -o "$meta" -w '%{http_code}' -H @"$hdr" -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPO/releases/tags/$VERSION" 2>/dev/null)" || code=000
  case "$code" in
    200) ;;
    401) rm -f "$hdr"; echo "Vaslid: GitHub rejected the token in $GH_TOKEN_FILE (expired or revoked): create a new fine-grained token (Contents: read on $REPO only) and replace the file" >&2; return 1 ;;
    403|404) rm -f "$hdr"; echo "Vaslid: release $VERSION not found with the token (HTTP $code): the token needs Contents: read on $REPO, or the version does not exist" >&2; return 1 ;;
    *) rm -f "$hdr"; echo "Vaslid: GitHub API not reachable (HTTP $code)" >&2; return 1 ;;
  esac
  id="$(python3 -c 'import json,sys; n=sys.argv[1]; print(next((str(a["id"]) for a in json.load(sys.stdin).get("assets",[]) if a.get("name")==n),""))' "$name" < "$meta" 2>/dev/null)" || id=""
  if [ -z "$id" ]; then rm -f "$hdr"; echo "Vaslid: release $VERSION has no asset $name" >&2; return 1; fi
  curl -fL $CURL_PROGRESS --proto '=https' --tlsv1.2 --retry 3 -H @"$hdr" -H 'Accept: application/octet-stream' -o "$out" "https://api.github.com/repos/$REPO/releases/assets/$id"
  local rc=$?; rm -f "$hdr"; return $rc
}
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if [ -n "$BUNDLE" ]; then
  cp "$BUNDLE" "$tmp/node.tgz" || die "bundle not found: $BUNDLE"
else
  fetch_asset "vaslid-node-linux-$ARCH.tar.gz" "$tmp/node.tgz" || die "download failed"
fi
echo "$SHA  $tmp/node.tgz" | sha256sum -c - >/dev/null 2>&1 || die "checksum mismatch - aborting"
tar -xzf "$tmp/node.tgz" -C "$tmp"
"$tmp/vaslid-agent" version >/dev/null || die "new agent does not run on this system"

# Packages added by newer releases (idempotent; already installed ones are kept).
# needrestart (Ubuntu) flooded the terminal with progress bars on a fresh
# server and may ask about services; services are handled by this script.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l
need=""
for p in wireguard-tools strongswan-swanctl charon-systemd libcharon-extra-plugins libstrongswan-extra-plugins xl2tpd ppp iptables nftables conntrack kmod; do
  dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"
done
modinfo l2tp_ppp >/dev/null 2>&1 || need="$need linux-modules-extra-$(uname -r)"
if [ -n "$need" ]; then
  info "installing missing packages:$need"
  apt-get update -qq || true
  # shellcheck disable=SC2086
  apt-get install -y -qq $need >/dev/null 2>&1 || echo "Vaslid: some packages could not be installed:$need" >&2
  systemctl disable --now strongswan-starter >/dev/null 2>&1 || true
fi
# PPTP was removed in v1.2.0 (insecure). A pptpd that an older Vaslid
# installed and configured is stopped and its packages removed; a pptpd the
# administrator configured (no Vaslid marker) is left alone. The agent also
# stops a Vaslid pptpd and deletes its configuration at its first apply.
if dpkg -s pptpd >/dev/null 2>&1 && { [ ! -f /etc/pptpd.conf ] || grep -q "Managed by vaslid-agent" /etc/pptpd.conf; }; then
  info "removing pptpd (PPTP is no longer offered by Vaslid) ..."
  systemctl disable --now pptpd >/dev/null 2>&1 || true
  apt-get purge -y -qq pptpd bcrelay >/dev/null 2>&1 || echo "Vaslid: pptpd could not be removed" >&2
fi

info "current: $("$BIN/vaslid-agent" version)"
PORT="$(sed -n 's/.*"listen_port": *\([0-9]*\).*/\1/p' /etc/vaslid-agent/agent.json)"; PORT="${PORT:-62050}"
xray_was_active=0; systemctl is-active --quiet vaslid-xray && xray_was_active=1

# healthy: the agent stays active for 8 s without being restarted by systemd
# and listens on its port (a crash-looping agent is "active" between crashes).
healthy() {
  local n0
  for _ in $(seq 1 20); do systemctl is-active --quiet vaslid-agent && break; sleep 1; done
  n0="$(systemctl show -p NRestarts --value vaslid-agent)"
  sleep 8
  systemctl is-active --quiet vaslid-agent || return 1
  [ "$(systemctl show -p NRestarts --value vaslid-agent)" = "$n0" ] || return 1
  ss -ltn "sport = :$PORT" | grep -q LISTEN
}
restart_planes() {
  systemctl try-restart vaslid-xray >/dev/null 2>&1 || true
  for u in $(systemctl list-units --plain --no-legend 'vaslid-hysteria@*' | awk '{print $1}'); do systemctl try-restart "$u" || true; done
}
UNITS_PREV=/var/lib/vaslid-agent/units.prev
rollback() {
  trap - ERR
  echo "Vaslid: $1, rolling back to the previous binaries" >&2
  rm -rf "$BIN"; mv "$BIN.prev" "$BIN"
  # the previous units too (a release may change ExecStart for new binaries)
  if [ -d "$UNITS_PREV" ]; then
    cp -a "$UNITS_PREV"/*.service /etc/systemd/system/ 2>/dev/null || true
    systemctl daemon-reload || true
  fi
  systemctl restart vaslid-agent
  restart_planes
  die "rolled back; the node keeps running $("$BIN/vaslid-agent" version)"
}

rm -rf "$BIN.prev"; cp -a "$BIN" "$BIN.prev"
rm -rf "$UNITS_PREV"; mkdir -p "$UNITS_PREV"
cp -a /etc/systemd/system/vaslid-*.service "$UNITS_PREV"/ 2>/dev/null || true
# any failure from here on (disk full, failed install) rolls back
trap 'rollback "update step failed"' ERR
for f in vaslid-agent xray hysteria; do install -m 755 "$tmp/$f" "$BIN/$f"; done
for f in geoip.dat geosite.dat; do [ -f "$tmp/$f" ] && install -m 644 "$tmp/$f" "$BIN/$f"; done
install -m 644 "$tmp/systemd/"*.service /etc/systemd/system/
systemctl daemon-reload
systemctl restart vaslid-agent
healthy || rollback "the new agent is not healthy"
# Data planes must run the new binaries (re-applied by the agent).
restart_planes
if [ "$xray_was_active" = 1 ]; then
  sleep 3
  systemctl is-active --quiet vaslid-xray || rollback "xray failed with the new binary"
fi
trap - ERR
rm -rf "$UNITS_PREV"
info "node updated to $("$BIN/vaslid-agent" version)"
