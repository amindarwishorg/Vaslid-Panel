#!/usr/bin/env bash
# Vaslid panel updater: backup -> replace binary -> migrate -> health check,
# with automatic rollback (binary + database) when anything fails.
set -Eeuo pipefail

VERSION="@VERSION@"
REPO="@REPO@"
GH_TOKEN_FILE="/etc/vaslid/github-token"
SHA_AMD64="@SHA_PANEL_AMD64@"
SHA_ARM64="@SHA_PANEL_ARM64@"

c_red=$'\e[31m' c_grn=$'\e[32m' c_rst=$'\e[0m'
info() { printf '%s\n' "${c_grn}Vaslid:${c_rst} $*"; }
die() { printf '%s\n' "${c_red}Vaslid error:${c_rst} $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
case "$VERSION" in @*) die "unreleased template; use update-panel.sh from a GitHub release" ;; esac
BUNDLE=""
while [ $# -gt 0 ]; do case "$1" in --bundle) BUNDLE="${2:-}"; shift 2 ;; --github-token-file) GH_TOKEN_FILE="${2:-}"; shift 2 ;; *) shift ;; esac; done
BIN=/usr/local/bin/vaslid-panel
[ -x "$BIN" ] || die "Vaslid panel is not installed (use install.sh)"
case "$(uname -m)" in x86_64|amd64) ARCH=amd64; SHA="$SHA_AMD64" ;; aarch64|arm64) ARCH=arm64; SHA="$SHA_ARM64" ;; *) die "unsupported arch" ;; esac

CUR="$($BIN version | awk '{print $2}')"
info "current version $CUR, target $VERSION"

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
  cp "$BUNDLE" "$tmp/panel.tgz" || die "bundle not found: $BUNDLE"
else
  fetch_asset "vaslid-panel-linux-$ARCH.tar.gz" "$tmp/panel.tgz" || die "download failed"
fi
echo "$SHA  $tmp/panel.tgz" | sha256sum -c - >/dev/null 2>&1 || die "checksum mismatch - aborting"
tar -xzf "$tmp/panel.tgz" -C "$tmp"
"$tmp/vaslid-panel" version >/dev/null || die "new binary does not run on this system"

ts="$(date +%Y%m%d-%H%M%S)"
install -d -m 700 /var/lib/vaslid/backups
BACKUP="/var/lib/vaslid/backups/pre-update-$CUR-$ts.tar.gz"
info "backup -> $BACKUP"
$BIN backup "$BACKUP"
cp -a "$BIN" "$BIN.prev"

# the panel's port (the restore below must keep it; setup defaults to 443)
PORT="$(grep -oE 'VASLID_LISTEN=.*:([0-9]+)' /etc/vaslid/panel.env 2>/dev/null | grep -oE '[0-9]+$' || echo 443)"

rollback() {
  trap - ERR
  echo "Vaslid: update failed, rolling back to $CUR ..." >&2
  systemctl stop vaslid-panel || true
  cp -a "$BIN.prev" "$BIN"
  if "$BIN" setup --restore "$BACKUP" --port "$PORT" --yes --skip-dns-check >/dev/null 2>&1; then
    die "rolled back to $CUR; database restored from $BACKUP"
  fi
  systemctl restart vaslid-panel || true
  die "rolled back the binary to $CUR, but restoring the database failed; restore it with: $BIN setup --restore $BACKUP --port $PORT"
}
# any failure from here on (disk full, failed install) rolls back
trap rollback ERR

systemctl stop vaslid-panel
install -m 755 "$tmp/vaslid-panel" "$BIN"
"$BIN" migrate-db || rollback
systemctl start vaslid-panel
for _ in $(seq 1 30); do
  if curl -fsSk --max-time 3 "https://127.0.0.1:$PORT/api/health" 2>/dev/null | grep -q ok; then
    info "panel $VERSION is healthy. Nodes keep working; update them from Nodes -> SSH -> Update (or update-node.sh)."
    trap - ERR
    find /var/lib/vaslid/backups -name 'pre-update-*' -mtime +30 -delete 2>/dev/null || true
    exit 0
  fi
  sleep 1
done
rollback
