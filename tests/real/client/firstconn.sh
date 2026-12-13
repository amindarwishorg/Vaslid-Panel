#!/bin/bash
# firstconn.sh USER ADDR PORT START_EPOCH SECONDS : a NEW client connection every second from
# START_EPOCH (fresh xray each time, like a phone pressing Connect) through USER's config at
# ADDR:PORT (or CONF); prints "t_ms ok exit" or "t_ms fail". For the first connection after an IP is enabled.
set -u
U=$1 A=$2 P=$3 T0=$4 N=$5; T=/root/vt; W=$(mktemp -d); trap 'rm -rf $W' EXIT; cd $W
# CONF=file: a config saved earlier (a phone keeps its config while the IP is off)
if [ -n "${CONF:-}" ]; then cp "$CONF" c.json; else
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub-$U)/json" | python3 -I -c "
import json,sys
for x in json.load(sys.stdin):
  o=x['outbounds'][0]; s=o.get('settings',{}); v=(s.get('vnext') or s.get('servers') or [{}])[0]
  if v.get('address')=='$A' and v.get('port')==$P:
    x['inbounds']=[{'listen':'127.0.0.1','port':15800,'protocol':'socks'}]; x['log']={'loglevel':'none'}; json.dump(x,open('c.json','w')); break
"
fi
[ -s c.json ] || { echo "no config"; exit 1; }
while [ "$(date +%s)" -lt "$T0" ]; do sleep 0.05; done
end=$(( T0 + N ))
while [ "$(date +%s)" -lt $end ]; do
  t=$(( $(date +%s%3N) - T0*1000 ))
  $T/bin/xray run -c c.json >/dev/null 2>&1 & p=$!; sleep 0.4
  ex=$(curl -4 -s --max-time 4 -x socks5h://127.0.0.1:15800 https://icanhazip.com); rc=$?
  kill $p 2>/dev/null; wait $p 2>/dev/null
  if [ -n "$ex" ]; then echo "$t ok $ex"; else echo "$t fail curl=$rc"; fi
  sleep 0.5
done
