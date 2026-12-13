#!/bin/bash
# devrace.sh conf USER ADDR PORT  -> prints the Xray client config (socks 127.0.0.1:15700) of USER's
#                                    config at ADDR:PORT on stdout (pipe it to the other client host)
# devrace.sh run CONF START_EPOCH SECONDS [OBS] -> starts xray at START_EPOCH and probes every 100 ms
#                                    through it; prints "t_ms ok|fail" lines (for the device-limit race)
set -u
case $1 in
conf)
  U=$2 A=$3 P=$4
  curl -fsS -A v2rayNG/1.9 "$(cat /root/vt/.sub-$U)/json" | python3 -I -c "
import json,sys
for x in json.load(sys.stdin):
  o=x['outbounds'][0]; s=o.get('settings',{}); v=(s.get('vnext') or s.get('servers') or [{}])[0]
  if v.get('address')=='$A' and v.get('port')==$P:
    x['inbounds']=[{'listen':'127.0.0.1','port':15700,'protocol':'socks'}]; x['log']={'loglevel':'warning'}; print(json.dumps(x)); break
" ;;
run)
  C=$2 T0=$3 N=$4 OBS=${5:-91.107.254.132}; X=${XRAY:-/usr/local/lib/vaslid/bin/xray}
  while [ "$(date +%s)" -lt "$T0" ]; do sleep 0.05; done
  $X run -c "$C" >/dev/null 2>&1 & p=$!
  s=$(date +%s%3N); end=$((s + N*1000))
  while [ "$(date +%s%3N)" -lt $end ]; do
    t=$(( $(date +%s%3N) - T0*1000 ))
    if curl -s --max-time 1 -x socks5h://127.0.0.1:15700 -o /dev/null "http://$OBS:18080/bytes?n=2000"; then echo "$t ok"; else echo "$t fail"; fi
    sleep 0.1
  done
  kill $p ;;
esac
