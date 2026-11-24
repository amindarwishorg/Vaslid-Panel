#!/bin/bash
# Download throughput under a per-node speed limit with 1 and 4 TCP
# connections, via node n2 and node n4 (vmess-ws, test server over a real path).
# usage: speed_ifb.sh "20 100"
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; U=1; cd $T/m
URL=https://fsn1-speed.hetzner.com/1GB.bin; RES="--resolve fsn1-speed.hetzner.com:443:78.46.170.2"
setspeed() { sed "s/\"speed_limit_mbps\": 0/\"speed_limit_mbps\": $1/" /root/.vt/u1.json > /root/.vt/u1x.json; $V PUT /api/users/$U "$(cat /root/.vt/u1x.json)" >/dev/null; }
$V PUT /api/settings '{"speed_limit_scope":"node"}' >/dev/null
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" -o si.json
python3 -c "
import json; cs=json.load(open('si.json'))
for node,port in (('n2',14601),('n4',14602)):
    c=[c for c in cs if c['remarks']=='tuser$U vmess-ws %s'%node][0]; c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks'}]; json.dump(c,open('si%d.json'%port,'w'))"
$X run -c si14601.json >/dev/null 2>&1 & A=$!; $X run -c si14602.json >/dev/null 2>&1 & B=$!; sleep 2
run() { # PORT STREAMS
  for i in $(seq 1 $2); do curl -s $RES -x socks5h://127.0.0.1:$1 --max-time 20 -o /dev/null -w "%{size_download}\n" $URL > si.$1.$i & done; wait $(jobs -p | grep -v -e "^$A$" -e "^$B$") 2>/dev/null
  cat si.$1.* | awk '{s+=$1} END {printf "%.1f", s*8/1e6/20}'; rm -f si.$1.*; }
for L in $1; do
  setspeed $L; sleep 12
  echo "limit $L Mbit/s: n2 1 conn $(run 14601 1) | n2 4 conns $(run 14601 4) | n4 1 conn $(run 14602 1) | n4 4 conns $(run 14602 4) Mbit/s"
done
kill $A $B; $V PUT /api/users/$U "$(cat /root/.vt/u1.json)" >/dev/null
