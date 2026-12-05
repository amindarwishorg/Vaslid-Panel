#!/usr/bin/env bash
# run on the client host: egress_test.sh NAME SUB_URL -> one line per proxy config: name -> TCP egress, UDP egress
# ECHO: the egress observer (another host than the node under test); FILTER: regex of links to test

# XFER="DOWN UP" (bytes): after the probes, download DOWN and upload UP
# bytes through the same path (observer GET /bytes, POST /sink) and print
# what the observer saw: used by the accounting tests.
# REVOKE=UID (API key in /root/.vt-apikey, test panel): a 2 MB/s download
# runs; after 6 s the user is disabled through the panel API; prints how
# long the transfer still ran after the disable returned, then re-enables.
revoke() { # curl options for the path...
  [ -n "${REVOKE:-}" ] || return 0
  local k t0 t1 n
  k=$(cat /root/.vt-apikey)
  # a cut tunnel drops packets silently (no reset): curl stops after 2 s
  # without data and the 2 s are subtracted (resolution about 1 s)
  ( ${RVRUN:-} curl -s --max-time 120 --speed-limit 1000 --speed-time 2 --limit-rate 2M "$@" -o /dev/null "http://$ECHO:18080/bytes?n=200000000"; rc=$?; t=$(date +%s.%N); [ $rc = 28 ] && t=$(echo "$t - 2" | bc); echo $t > /tmp/vt-rv.end ) &
  sleep 6
  curl -s -o /dev/null -H "Authorization: Bearer $k" -H 'Content-Type: application/json' -X POST --data '{"status":"disabled"}' "https://${PANEL_HOST:-paneltest.vaslid.com}/api/users/$REVOKE/status"
  t0=$(date +%s.%N)
  wait
  t1=$(cat /tmp/vt-rv.end); rm -f /tmp/vt-rv.end
  printf '   REVOKE cut %.2f s after the disable returned\n' "$(echo "$t1 - $t0" | bc)"
  curl -s -o /dev/null -H "Authorization: Bearer $k" -H 'Content-Type: application/json' -X POST --data '{"status":"active"}' "https://${PANEL_HOST:-paneltest.vaslid.com}/api/users/$REVOKE/status"
}

xfer() { # curl options for the path...
  [ -n "${XFER:-}" ] || return 0
  set -- "$@"; local d=${XFER% *} u=${XFER#* } got sent
  got=$(curl -s --max-time 300 "$@" -o /dev/null -w '%{size_download}' "http://$ECHO:18080/bytes?n=$d")
  head -c "$u" /dev/urandom > /tmp/vt-up.bin
  sent=$(curl -s --max-time 300 "$@" -X POST --data-binary @/tmp/vt-up.bin "http://$ECHO:18080/sink" | tr -d '\n'); rm -f /tmp/vt-up.bin
  printf '   XFER down=%s up=%s\n' "${got:-0}" "${sent:-0}"
}
H=${HIDDIFY:-/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core}; ECHO=${ECHO:?set ECHO to an observer host that is not the node under test (finding 106: tunnel clients cannot reach the node itself)}
name=$1; sub=$2; dir=$(mktemp -d); cd $dir
curl -s -A 'HiddifyNext/2.5.7 (linux)' "$sub" | base64 -d > links.txt 2>/dev/null
i=0
while read -r l || [ -n "$l" ]; do
  case "$l" in vless*|vmess*|trojan*|hysteria2*|hy2*|ss*) ;; *) continue;; esac
  echo "$l" | grep -q -E "${FILTER:-.}" || continue
  i=$((i+1)); port=$((21000+i)); tag=$(printf '%s' "$l" | sed 's/.*#//' | python3 -c 'import sys,urllib.parse; print(urllib.parse.unquote(sys.stdin.read().strip()))' | sed 's/^[^·]* · //' | cut -c1-40)
  printf '%s\n' "$l" > one$i.txt
  timeout ${HTIME:-30} $H run -c one$i.txt --in-proxy-port $port > h$i.log 2>&1 &
  pid=$!
  for k in $(seq 1 30); do sleep 0.3; ss -ltn | grep -q ":$port " && break; done
  tcp=$(curl -s --max-time 10 -x socks5h://127.0.0.1:$port http://$ECHO:18080/ | tr -d '\n')
  udp=$(timeout 12 python3 /opt/vaslid-test/socks5udp.py $port $ECHO 18054 2>/dev/null)
  printf '%-8s %-36s TCP=%-15s UDP=%s\n' "$name" "$tag" "${tcp:-FAIL}" "${udp:-none}"
  xfer -x socks5h://127.0.0.1:$port
  revoke -x socks5h://127.0.0.1:$port
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
done < links.txt
rm -rf $dir
