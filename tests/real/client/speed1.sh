#!/bin/bash
# speed1.sh USER ADDR PORT [EXIT] — one Xray config (server ADDR:PORT) of USER:
# exit IP, time to download 20 MB and to upload 8 MB (vt-echo sink on $OBS),
# one line: "exit=… down_s=… up_s=… down_mbit=… up_mbit=…". Credentials never printed.
set -u
U=$1 A=$2 P=$3 EX=${4:-}; T=/root/vt; OBS=${OBS:-91.107.254.132}; W=$(mktemp -d)
trap 'kill $p 2>/dev/null; rm -rf $W' EXIT; cd $W
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub-$U)/json" | python3 -I -c "
import json,sys
for x in json.load(sys.stdin):
  o=x['outbounds'][0]; s=o.get('settings',{}); v=(s.get('vnext') or s.get('servers') or [{}])[0]
  if v.get('address')=='$A' and v.get('port')==$P:
    x['inbounds']=[{'listen':'127.0.0.1','port':15600,'protocol':'socks'}]; x['log']={'loglevel':'warning'}; json.dump(x,open('c.json','w')); break
"
[ -s c.json ] || { echo "no config at $A:$P"; exit 1; }
$T/bin/xray run -c c.json >x.log 2>&1 & p=$!; sleep 2
ex=$(curl -4 -s --max-time 15 -x socks5h://127.0.0.1:15600 https://icanhazip.com)
d=$(curl -s --max-time 120 -x socks5h://127.0.0.1:15600 -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=20971520")
u=$(head -c 8388608 /dev/zero | curl -s --max-time 120 -x socks5h://127.0.0.1:15600 -X POST --data-binary @- -o /dev/null -w '%{size_upload} %{time_total}' http://$OBS:18080/sink)
python3 -I - "$ex" "$EX" "$d" "$u" <<'PY'
import sys
ex,want,d,u=sys.argv[1:5]
def rate(s):
    try:
        b,t=s.split(); b=int(float(b)); t=float(t); return b,t,(b*8/t/1e6 if t>0 else 0)
    except Exception: return 0,0,0
db,dt,dr=rate(d); ub,ut,ur=rate(u)
ok=(db==20971520 and ub==8388608 and (not want or ex==want))
print("%s exit=%s down_s=%.1f up_s=%.1f down_mbit=%.1f up_mbit=%.1f" % ("PASS" if ok else "FAIL", ex or "none", dt, ut, dr, ur))
PY
