#!/bin/bash
# Speed limit added/changed/removed while xray keeps running (run on h-n1).
# Prints the per-step throughput through node n2; PIDs are compared by the caller.
T=/root/vaslid-tests; X=/root/.vaslid-build/repo/out/node-amd64/xray; V=/root/.vt/vapi.py; U=2
URL=http://65.109.212.75:18998/big2g.bin
setspeed() { $V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=0, expire_at=u.get('expire_at') or None, device_limit=0, speed_limit_mbps=$1, note=u.get('note',''), on_hold=False, group_ids=[g['id'] if isinstance(g,dict) else g for g in (d.get('groups') or [])])))" > /tmp/ls.json
  $V PUT /api/users/$U "$(cat /tmp/ls.json)" >/dev/null && rm -f /tmp/ls.json; }
$V PUT /api/settings '{"speed_limit_scope":"node"}' >/dev/null
setspeed 0; sleep 6   # also lifts the data limit (the user may be "limited")
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" | python3 -c "
import json,sys; cs=json.load(sys.stdin); c=[c for c in cs if c['remarks']=='tuser$U vmess-ws n2'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':15041,'protocol':'socks'}]
json.dump(c,open('$T/xray/x15041.json','w'))"
$X run -c $T/xray/x15041.json >/dev/null 2>&1 & XP=$!; sleep 2
m() { curl -s -x socks5h://127.0.0.1:15041 --max-time 12 -o /dev/null -w "%{speed_download}" $URL | awk '{printf "%.1f Mbit/s", $1*8/1e6}'; }
sleep 6; echo "no limit:        $(m)"
setspeed 15; sleep 12; echo "limit 15 added:  $(m)"
setspeed 40; sleep 12; echo "limit 40:        $(m)"
setspeed 0; sleep 12; echo "limit removed:   $(m)"
kill $XP
