#!/usr/bin/env bash
# device_test.sh NAME SUB_URL [SECONDS] (as run by subrun.sh). Device limit
# across cores of two IPs: device A (first link matching FA, over IPv4)
# downloads; after 10 s device B (first link matching FB, connected to the
# node's IPv6 address HB = another source address = another device) starts.
# Prints per device how long it transferred and how many bytes.
# LIST=1: print the links' names and host:port only.
T=${3:-60}; SUB=$2; ECHO=${ECHO:-13.63.157.39}
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core
d=$(mktemp -d); cd $d
curl -s -A HiddifyNext "$SUB" | base64 -d > links.txt
if [ "${LIST:-}" = 1 ]; then sed -E 's#^[a-z0-9]+://[^@]*@([^?/]*).*\#(.*)$#\1 \2#' links.txt | grep -v '^vmess' ; cd /; rm -rf $d; exit 0; fi
grep -m1 -E "$FA" links.txt > a.txt; grep -m1 -E "$FB" links.txt | sed -E "s#@[^:@/?]+:([0-9]+)#@[$HB]:\1#" > b.txt
[ -s a.txt ] && [ -s b.txt ] || { echo "links not found"; exit 1; }
timeout $((T+30)) $H run -c $d/a.txt --in-proxy-port 21981 >/dev/null 2>&1 & p1=$!
python3 -I /opt/vaslid-test/link2xray.py 21982 < b.txt > b.json
timeout $((T+30)) /opt/vaslid-test/bin/xray run -c b.json >/dev/null 2>&1 & p2=$!
for k in $(seq 1 40); do sleep 0.3; ss -ltn | grep -q ':21981 ' && ss -ltn | grep -q ':21982 ' && break; done
dl() { # PORT NAME SECONDS
  local s=$(date +%s.%N)
  curl -s --max-time $3 --speed-limit 1000 --speed-time 3 -x socks5h://127.0.0.1:$1 -o /dev/null -w "%{size_download}" "http://$ECHO:18080/bytes?n=4000000000&rate=2000000" > $2.size
  echo "$s $(date +%s.%N) $?" > $2.t; }
dl 21981 A $T & w1=$!
sleep 10; dl 21982 B $((T-10)) & w2=$!
wait $w1 $w2
for x in A B; do read -r s e rc < $x.t; printf 'device %s: %.1f s, %s bytes (curl rc=%s)\n' $x "$(echo "$e - $s" | bc)" "$(cat $x.size)" $rc; done
kill $p1 $p2 2>/dev/null; wait 2>/dev/null; cd /; rm -rf $d
