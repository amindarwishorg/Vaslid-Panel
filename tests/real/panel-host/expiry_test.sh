#!/bin/bash
# Expiry while downloading: how long after expire_at is the user cut?
T=/root/vaslid-tests; X=/root/.vaslid-build/repo/out/node-amd64/xray; V=/root/.vt/vapi.py; U=1
URL=http://65.109.212.75:18998/big2g.bin
put() { $V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=0, expire_at=$1, device_limit=0, speed_limit_mbps=20, note=u.get('note',''), on_hold=False, group_ids=[g['id'] if isinstance(g,dict) else g for g in (d.get('groups') or [])])))" > /tmp/ex.json; $V PUT /api/users/$U "$(cat /tmp/ex.json)" >/dev/null; rm -f /tmp/ex.json; }
$V PUT /api/settings '{"speed_limit_scope":"node"}' >/dev/null
put None; $V POST /api/users/$U/status '{"status":"active"}' >/dev/null; sleep 8
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" | python3 -c "
import json,sys; cs=json.load(sys.stdin); c=[c for c in cs if c['remarks']=='tuser$U vmess-ws n2'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':15051,'protocol':'socks'}]
json.dump(c,open('$T/xray/x15051.json','w'))"
$X run -c $T/xray/x15051.json >/dev/null 2>&1 & XP=$!; sleep 2
EXP=$(( $(date +%s) + 25 )); put $EXP
curl -s -x socks5h://127.0.0.1:15051 --max-time 90 -o /dev/null $URL; END=$(date +%s.%N)
echo "download ended $(echo "$END - $EXP" | bc) s after expire_at; status=$($V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',d)['status'])")"
echo "new connection after expiry: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15051 http://65.109.212.75:18998/f10m.bin)"
kill $XP; put None; $V POST /api/users/$U/status '{"status":"active"}' >/dev/null
echo "restored: $($V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',d)['status'])")"
