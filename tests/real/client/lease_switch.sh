#!/usr/bin/env bash
# lease_switch.sh FILTER_A FILTER_B ECHO MIB_A MIB_B : stdin = subscription URL.
# Byte lease v2 (v1.3.0 §13) on real nodes: download MIB_A through the first
# link matching FILTER_A (node A, which then holds the user's lease), then at
# once MIB_B through FILTER_B (node B). Prints node B's progress every 0.5 s
# for the first 10 s: with lease v1 node B had only a small seed until A's
# lease expired (up to 15 min); with v2 B must reach full speed in about a
# round trip.
#
# hiddify-core listens on a fixed control port (127.0.0.1:17078), so two
# instances cannot run at once: A is stopped when its download ends and B
# is started then. "gap" is the time from the end of A's download to the
# start of B's (B's start-up); it must stay below the 30 s activity window,
# so that A is still the user's active node when B starts.
# RATE (env, curl --limit-rate, e.g. 2500k) limits B like a slower client.
# If B's download is cut (its node holds the user until a top-up arrives),
# "recover_s" is the time from the cut until a new 4 MiB download through B
# succeeds (-1: not within 30 s).
# ECHO is the echo observer's address (http://ECHO:18080/bytes?n=N) or a URL
# prefix to which the byte count is appended (contains "://"). It must not
# run on node A or B: traffic to a node's own address stays on its loopback
# interface and bypasses its shaper and counters' realistic path.
# Last line: "A <bytes> <s> gap <s> B <bytes> <s> first_MiB_s <s> curl_rc <rc>
# recover_s <s>".
set -u
read -r SUB
H=${HIDDIFY:-/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core}
ECHO=$3
case $ECHO in *://*) URL=$ECHO ;; *) URL="http://$ECHO:18080/bytes?n=" ;; esac
d=$(mktemp -d); px=""; trap 'kill $px 2>/dev/null; rm -rf "$d"' EXIT
curl -s -A HiddifyNext "$SUB" | base64 -d > "$d/all.txt"
grep -m1 -E -- "$1" "$d/all.txt" > "$d/a.txt"; grep -m1 -E -- "$2" "$d/all.txt" > "$d/b.txt"
[ -s "$d/a.txt" ] && [ -s "$d/b.txt" ] || { echo "no link for A or B"; exit 1; }

# start LINKFILE: run hiddify on port 21991 and wait until it carries traffic
start() {
  (cd "$d" && exec timeout 900 "$H" run -c "$1" --in-proxy-port 21991 >/dev/null 2>&1) & px=$!
  for i in $(seq 1 60); do
    curl -sf --max-time 3 -x socks5h://127.0.0.1:21991 -o /dev/null "${URL}1000" && return 0
    sleep 0.5
  done
  echo "proxy for $1 did not come up"; exit 1
}
stop() { kill $px 2>/dev/null; wait $px 2>/dev/null; px=""; }
now() { date +%s.%N; }

start "$d/a.txt"
t0=$(now)
ga=$(curl -s --max-time 300 -x socks5h://127.0.0.1:21991 -o /dev/null -w '%{size_download}' "${URL}$(( $4 * 1048576 ))")
t1=$(now)
stop
start "$d/b.txt"
t2=$(now)
curl -s --max-time 300 ${RATE:+--limit-rate $RATE} -x socks5h://127.0.0.1:21991 -o "$d/b.bin" "${URL}$(( $5 * 1048576 ))" & pc=$!
first=""; i=0
while kill -0 $pc 2>/dev/null; do
  sleep 0.5; i=$((i+1))
  sz=$(stat -c %s "$d/b.bin" 2>/dev/null || echo 0)
  [ -z "$first" ] && [ "$sz" -ge 1048576 ] && first=$(echo "$(now) - $t2" | bc)
  [ $i -le 20 ] && printf '  B t=%4.1fs %8.2f MiB\n' "$(echo "$i*0.5" | bc)" "$(echo "$sz/1048576" | bc -l)"
done
wait $pc; rc=$?; t3=$(now); gb=$(stat -c %s "$d/b.bin" 2>/dev/null || echo 0)
rec=""
if [ $rc -ne 0 ]; then
  rec=-1
  while [ "$(echo "$(now) - $t3 < 30" | bc)" = 1 ]; do
    g=$(curl -s --max-time 5 -x socks5h://127.0.0.1:21991 -o /dev/null -w '%{size_download}' "${URL}4194304")
    [ "$g" = 4194304 ] && { rec=$(echo "$(now) - $t3" | bc); break; }
    sleep 0.2
  done
fi
stop
echo "A $ga $(echo "$t1-$t0" | bc) gap $(echo "$t2-$t1" | bc) B $gb $(echo "$t3-$t2" | bc) first_MiB_s ${first:-none} curl_rc $rc recover_s ${rec:-0}"
