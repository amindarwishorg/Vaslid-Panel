#!/bin/bash
# xflows.sh USER ADDR PORT ["8 32 64"] : concurrent flows through one Xray config of USER (see flows.sh)
set -u
U=$1 A=$2 P=$3 NS=${4:-8 32 64}; T=/root/vt; OBS=${OBS:-91.107.254.132}; W=$(mktemp -d)
trap 'kill $p 2>/dev/null; rm -rf $W' EXIT
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub-$U)/json" | python3 -I -c "
import json,sys
for x in json.load(sys.stdin):
  o=x['outbounds'][0]; s=o.get('settings',{}); v=(s.get('vnext') or s.get('servers') or [{}])[0]
  if v.get('address')=='$A' and v.get('port')==$P:
    x['inbounds']=[{'listen':'127.0.0.1','port':15950,'protocol':'socks'}]; x['log']={'loglevel':'warning'}; json.dump(x,open('$W/c.json','w')); break
"
[ -s $W/c.json ] || { echo "no config at $A:$P"; exit 1; }
$T/bin/xray run -c $W/c.json >/dev/null 2>&1 & p=$!; sleep 2
. $T/flows.sh
echo "== xray $U $A:$P"
for n in $NS; do CURLX="-x socks5h://127.0.0.1:15950" run_flows "" $n $OBS; done
