#!/usr/bin/env bash
# Vaslid Panel installer for Ubuntu Server 24.04.
#
# Released as a GitHub release asset; @PLACEHOLDERS@ are filled in by the
# release workflow (version, repository, sha256 of the panel bundles), so
# this script pins exactly the binaries of its own release.
#
# Usage: bash install.sh [--domain panel.example.com] [--email you@example.com]
#                        [--port 443] [--restore backup.tar.gz] [--yes] [--force]
#                        [--bundle vaslid-panel-linux-ARCH.tar.gz]
# --bundle installs from a local copy of this release's bundle (offline
# install); it must still match the sha256 pinned below.
set -Eeuo pipefail

VERSION="@VERSION@"
REPO="@REPO@"
GH_TOKEN_FILE="/etc/vaslid/github-token"
SHA_AMD64="@SHA_PANEL_AMD64@"
SHA_ARM64="@SHA_PANEL_ARM64@"

DOMAIN="" EMAIL="" PORT="443" RESTORE="" YES=0 FORCE=0 BUNDLE=""
c_red=$'\e[31m' c_grn=$'\e[32m' c_ylw=$'\e[33m' c_rst=$'\e[0m'
info() { printf '%s\n' "${c_grn}Vaslid:${c_rst} $*"; }
warn() { printf '%s\n' "${c_ylw}Vaslid:${c_rst} $*" >&2; }
die() { printf '%s\n' "${c_red}Vaslid error:${c_rst} $*" >&2; exit 1; }
trap 'die "unexpected failure at line $LINENO (the installer can be run again safely)"' ERR

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --restore) RESTORE="${2:-}"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --force) FORCE=1; shift ;;
    --bundle) BUNDLE="${2:-}"; shift 2 ;;
    --github-token-file) GH_TOKEN_FILE="${2:-}"; shift 2 ;;
    *) die "unknown option: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root (sudo -i)"
case "$VERSION" in @*) die "this is an unreleased template; use install.sh from a GitHub release" ;; esac

# --- environment checks -------------------------------------------------
# Read os-release in a subshell: it defines VERSION, which would overwrite
# the release version of this script (and break the download URL).
read -r OS_ID OS_VERSION_ID < <(. /etc/os-release 2>/dev/null; echo "${ID:-unknown} ${VERSION_ID:-unknown}") || true
OS_PRETTY="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
if [ "${OS_ID:-}" != "ubuntu" ] || [ "${OS_VERSION_ID:-}" != "24.04" ]; then
  [ "$FORCE" = 1 ] || die "Ubuntu Server 24.04 is required (found $OS_PRETTY); use --force to try anyway"
  warn "unsupported OS $OS_PRETTY, continuing because of --force"
fi
command -v systemctl >/dev/null || die "systemd is required"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64; SHA="$SHA_AMD64" ;;
  aarch64|arm64) ARCH=arm64; SHA="$SHA_ARM64" ;;
  *) die "unsupported CPU architecture $(uname -m)" ;;
esac
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "invalid --port"

info "installing prerequisites ..."
# needrestart (Ubuntu) flooded the terminal with progress bars on a fresh
# server and may ask about services; services are handled by this script.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l
apt-get update -qq || warn "apt-get update failed; continuing with the current package lists"
apt-get install -y -qq curl ca-certificates tar coreutils iproute2 >/dev/null

public_ip() {
  local ip
  for u in https://api.ipify.org https://ipv4.icanhazip.com; do
    ip="$(curl -4 -fsS --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')" || continue
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && { echo "$ip"; return; }
  done
}
PUBLIC_IP="$(public_ip || true)"
[ -n "$PUBLIC_IP" ] || warn "could not detect the public IPv4 address (no internet?)"

valid_domain() { [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; }
resolves_here() { getent ahostsv4 "$1" | awk '{print $1}' | sort -u | grep -qx "$PUBLIC_IP"; }

# --- ask for the domain (the only question) ------------------------------
while :; do
  if [ -z "$DOMAIN" ]; then
    [ "$YES" = 1 ] && die "--domain is required with --yes"
    printf 'Panel domain (A record -> %s) / دامنه پنل: ' "${PUBLIC_IP:-this server}"
    read -r DOMAIN </dev/tty || die "no input"
  fi
  DOMAIN="$(echo "$DOMAIN" | tr 'A-Z' 'a-z' | tr -d '[:space:]')"
  if ! valid_domain "$DOMAIN"; then warn "'$DOMAIN' is not a valid domain name"; DOMAIN=""; continue; fi
  if [ -n "$PUBLIC_IP" ] && ! resolves_here "$DOMAIN"; then
    # no A record yet (getent exits 2): show the hint, do not abort (set -E/pipefail)
    current="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)"
    warn "DNS: $DOMAIN points to [${current:-nothing}] but this server is $PUBLIC_IP."
    warn "Create an A record '$DOMAIN -> $PUBLIC_IP' (disable CDN proxy), wait a minute, then try again."
    [ "$YES" = 1 ] && exit 1
    DOMAIN=""; continue
  fi
  break
done
info "DNS OK: $DOMAIN -> ${PUBLIC_IP:-?}"

# --- ports ----------------------------------------------------------------
for p in 80 "$PORT"; do
  owner="$(ss -Hltnp "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2 || true)"
  if [ -n "$owner" ] && [ "$owner" != "vaslid-panel" ]; then
    die "TCP port $p is used by '$owner'. Stop it (needed for HTTPS and the free certificate) and run again."
  fi
done

# --- download and verify ----------------------------------------------------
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
url="https://github.com/$REPO/releases/download/$VERSION/vaslid-panel-linux-$ARCH.tar.gz"
if [ -n "$BUNDLE" ]; then
  [ -f "$BUNDLE" ] || die "bundle not found: $BUNDLE"
  info "using local bundle $BUNDLE"
  cp "$BUNDLE" "$tmp/panel.tgz"
else
  info "downloading $url"
  fetch_asset "vaslid-panel-linux-$ARCH.tar.gz" "$tmp/panel.tgz" || die "download failed (check internet access to github.com)"
fi
echo "$SHA  $tmp/panel.tgz" | sha256sum -c - >/dev/null 2>&1 || die "checksum mismatch for the panel bundle - aborting"
tar -xzf "$tmp/panel.tgz" -C "$tmp"
[ -x "$tmp/vaslid-panel" ] || die "bundle is missing the vaslid-panel binary"

# --- install (idempotent; keeps data and admins on re-run) ------------------
args=(setup --domain "$DOMAIN" --port "$PORT" --yes)
[ -n "$EMAIL" ] && args+=(--email "$EMAIL")
[ -n "$RESTORE" ] && args+=(--restore "$RESTORE")
"$tmp/vaslid-panel" "${args[@]}"

cat >/etc/sysctl.d/90-vaslid-panel.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
sysctl -q --system >/dev/null 2>&1 || true
info "done. Version $VERSION installed."
