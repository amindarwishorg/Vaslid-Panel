#!/usr/bin/env bash
# v120_revoke.sh NODE IP_ID USER_ID KEEP_USERS_JSON : reads the user's
# subscription URL on stdin. The user downloads at 2 MB/s through two
# configs at once: the one of IP_ID (FROM regex) and one of another IP (KEEP
# regex). After 6 s the user is removed from IP_ID through the panel API
# (selected users := KEEP_USERS_JSON). Prints how long the IP_ID transfer
# ran after the API call returned, and whether the other one kept running.
# API key in /root/.vt-apikey (test panel); ECHO = observer.
node=$1 ipid=$2 uid=$3 keep=$4; read -r SUB
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core; ECHO=${ECHO:?set ECHO to an observer host that is not the node under test (finding 106: tunnel clients cannot reach the node itself)}
d=$(mktemp -d); cd $d
curl -s -A HiddifyNext "$SUB" | base64 -d > links.txt
grep -m1 -E "$FROM" links.txt > from.txt; grep -m1 -E "$KEEP" links.txt > keep.txt

[ -s from.txt ] && [ -s keep.txt ] || { echo "links not found"; exit 1; }
mkdir -p a b
timeout 120 $H run -c $d/from.txt --in-proxy-port 21961 --web-port 16761 -D $d/a >/dev/null 2>&1 & p1=$!
# a second hiddify-core cannot run next to the first (fixed internal port):
# the control path uses the Xray client with the same link
python3 -I /opt/vaslid-test/link2xray.py 21962 < keep.txt > keep.json
timeout 120 /opt/vaslid-test/bin/xray run -c keep.json >/dev/null 2>&1 & p2=$!
for k in $(seq 1 40); do sleep 0.3; ss -ltn | grep -q ':21961 ' && ss -ltn | grep -q ':21962 ' && break; done
dl() { # PORT OUT
  curl -s --max-time 60 --speed-limit 1000 --speed-time 2 -x socks5h://127.0.0.1:$1 -o /dev/null -w "%{size_download}" "http://$ECHO:18080/bytes?n=60000000&rate=2000000" > $2.size
  rc=$?; t=$(date +%s.%N); [ $rc = 28 ] && t=$(echo "$t - 2" | bc); echo "$t $rc" > $2.end; }
dl 21961 from & dl 21962 keep &
sleep 6
k=$(cat /root/.vt-apikey)
curl -s -o /dev/null -w 'api %{http_code}\n' -H "Authorization: Bearer $k" -H 'Content-Type: application/json' -X POST \
  --data "{\"access\":\"selected\",\"user_ids\":$keep}" "https://paneltest.vaslid.com/api/nodes/$node/ips/$ipid/access"
t0=$(date +%s.%N)
while [ ! -s from.end ] || [ ! -s keep.end ]; do sleep 0.5; done
read -r t1 rc1 < from.end; read -r t2 rc2 < keep.end
printf 'removed IP: transfer cut %.2f s after the API call (rc=%s, %s bytes)\n' "$(echo "$t1 - $t0" | bc)" "$rc1" "$(cat from.size)"
printf 'other IP:   ran %.2f s after the API call (rc=%s, %s bytes)\n' "$(echo "$t2 - $t0" | bc)" "$rc2" "$(cat keep.size)"
kill $p1 $p2 2>/dev/null; wait 2>/dev/null; cd /; rm -rf $d
