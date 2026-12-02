#!/usr/bin/env bash
# Start a throw-away panel for the UI tests (plain HTTP on 127.0.0.1:18080,
# owner admin / Test-Pass-123) in a fresh temporary directory.
#   tests/ui/start-panel.sh [path/to/vaslid-panel]
# Prints the state directory; the PID is in $DIR/panel.pid, the log in $DIR/panel.log.
set -euo pipefail
BIN=${1:-bin/vaslid-panel}
DIR=$(mktemp -d "${TMPDIR:-/tmp}/vaslid-ui.XXXXXX")
export VASLID_ETC=$DIR/etc VASLID_DATA=$DIR/data VASLID_TLS=off VASLID_LISTEN=${VASLID_LISTEN:-127.0.0.1:18080}
VASLID_OWNER_PASSWORD=${VASLID_PASSWORD:-Test-Pass-123} "$BIN" admin create-owner "${VASLID_USER:-admin}" >/dev/null
nohup "$BIN" run >"$DIR/panel.log" 2>&1 &
echo $! >"$DIR/panel.pid"
for _ in $(seq 1 50); do
  if curl -fsS "http://$VASLID_LISTEN/api/health" >/dev/null 2>&1; then echo "$DIR"; exit 0; fi
  sleep 0.2
done
echo "panel did not start:" >&2
cat "$DIR/panel.log" >&2
exit 1
