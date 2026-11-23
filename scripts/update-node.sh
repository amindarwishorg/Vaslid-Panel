#!/usr/bin/env bash
# Vaslid node updater: replaces the agent and data-plane binaries of this
# release, keeps enrolment and state, and rolls back if the agent fails.
set -Eeuo pipefail

VERSION="@VERSION@"
REPO="@REPO@"
SHA_AMD64="@SHA_NODE_AMD64@"
SHA_ARM64="@SHA_NODE_ARM64@"
WANT="" BUNDLE=""
while [ $# -gt 0 ]; do case "$1" in --version) WANT="${2:-}"; shift 2 ;; --bundle) BUNDLE="${2:-}"; shift 2 ;; *) shift ;; esac; done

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
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if [ -n "$BUNDLE" ]; then
  cp "$BUNDLE" "$tmp/node.tgz" || die "bundle not found: $BUNDLE"
else
  curl -fL $CURL_PROGRESS --proto '=https' --tlsv1.2 --retry 3 -o "$tmp/node.tgz" "https://github.com/$REPO/releases/download/$VERSION/vaslid-node-linux-$ARCH.tar.gz" || die "download failed"
fi
echo "$SHA  $tmp/node.tgz" | sha256sum -c - >/dev/null 2>&1 || die "checksum mismatch - aborting"
tar -xzf "$tmp/node.tgz" -C "$tmp"
"$tmp/vaslid-agent" version >/dev/null || die "new agent does not run on this system"

# Packages added by newer releases (idempotent; already installed ones are kept).
# needrestart (Ubuntu) flooded the terminal with progress bars on a fresh
# server and may ask about services; services are handled by this script.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l
need=""
for p in wireguard-tools strongswan-swanctl charon-systemd libcharon-extra-plugins libstrongswan-extra-plugins xl2tpd ppp iptables kmod; do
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
if ! dpkg -s pptpd >/dev/null 2>&1 && ls "$tmp"/debs/*.deb >/dev/null 2>&1; then
  info "installing pptpd from the release bundle ..."
  apt-get install -y -qq "$tmp"/debs/*.deb >/dev/null 2>&1 || echo "Vaslid: pptpd could not be installed" >&2
  systemctl is-active --quiet pptpd || systemctl disable pptpd >/dev/null 2>&1 || true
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
rollback() {
  echo "Vaslid: $1, rolling back to the previous binaries" >&2
  rm -rf "$BIN"; mv "$BIN.prev" "$BIN"
  systemctl restart vaslid-agent
  restart_planes
  die "rolled back; the node keeps running $("$BIN/vaslid-agent" version)"
}

rm -rf "$BIN.prev"; cp -a "$BIN" "$BIN.prev"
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
info "node updated to $("$BIN/vaslid-agent" version)"
