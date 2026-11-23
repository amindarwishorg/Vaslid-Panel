#!/usr/bin/env bash
# Static checks of the installers for regressions found on real servers.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail=0
bad() { echo "FAIL: $*" >&2; fail=1; }
for f in scripts/install.sh scripts/install-node.sh scripts/update-node.sh; do
  # needrestart flooded a fresh Ubuntu 24.04 terminal and may prompt (session 5)
  grep -q 'NEEDRESTART_SUSPEND=1' "$f" || bad "$f: apt runs without NEEDRESTART_SUSPEND=1"
  # /etc/os-release VERSION overwrote the release version (session 2)
  if grep -qE '^\s*(\.|source) /etc/os-release' "$f"; then bad "$f: sources /etc/os-release in the main shell"; fi
done
for f in scripts/install.sh scripts/install-node.sh scripts/update-node.sh scripts/update-panel.sh; do
  grep -q 'sha256sum -c' "$f" || bad "$f: bundle checksum not verified"
  # a progress meter in a panel SSH job hid the rest of the output (session 6)
  if grep -E "curl -fL --proto" "$f" | grep -vq 'CURL_PROGRESS'; then bad "$f: bundle download prints a progress meter outside a terminal"; fi
  grep -q 'if \[ -t 2 \]; then CURL_PROGRESS' "$f" || bad "$f: CURL_PROGRESS not chosen by terminal"
done
# xray must not splice: spliced connections are charged only when they close (session 6)
grep -q '^Environment=XRAY_BUF_SPLICE=disable' scripts/node/systemd/vaslid-xray.service || bad "vaslid-xray.service: splice not disabled (quota bypass)"
# the release notes offer a ready restore command (session 5)
grep -q -- '--restore /root/vaslid-backup.tar.gz' scripts/release/build.sh || bad "release notes lack the restore command"
[ "$fail" = 0 ] && echo "installer checks passed"
exit "$fail"
