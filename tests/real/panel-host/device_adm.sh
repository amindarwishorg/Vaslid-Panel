#!/bin/bash
# Device limit 1, local admission: device A = this host over IPv4 on n2
# (xray, slow download); device B = this host over IPv6 on n4 via Hysteria2,
# then via IKEv2, then via xray with the panel stopped.
T=/root/vaslid-tests; X=$T/bin/xray; H=$T/bin/hysteria; V=/root/.vt/vapi.py; U=${U:-2}; V6=2a01:4f8:c010:32b6::1
TH=fsn1-speed.hetzner.com; TIP=78.46.170.2; cd $T/m; umask 077
$V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=0, expire_at=None, device_limit=1, speed_limit_mbps=4, note='', on_hold=False, group_ids=[])))" > da.json
$V PUT /api/users/$U "$(cat da.json)" >/dev/null; $V POST /api/users/$U/status '{"status":"active"}' >/dev/null; sleep 8
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" -o da_all.json
python3 -c "
import json; cs=json.load(open('da_all.json'))
for node,port,addr in (('n2',14701,''),('n4',14702,'$V6')):
    c=[c for c in cs if c['remarks']=='tuser$U vmess-ws %s'%node][0]; c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks'}]
    if addr: c['outbounds'][0]['settings']['vnext'][0]['address']=addr
    json.dump(c,open('da%d.json'%port,'w'))"
$X run -c da14701.json >/dev/null 2>&1 & A=$!; sleep 2
curl -s -x socks5h://127.0.0.1:14701 --resolve $TH:443:$TIP --max-time 100 -o /dev/null -w "A (n2, IPv4, xray): %{size_download} bytes, exit %{exitcode}\n" https://$TH/1GB.bin > da_A.out &
sleep 15
echo "--- B over Hysteria2 (IPv6, n4)"
L=$(curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)" | base64 -d | grep '^hysteria2://' | grep p2.vaslid.com | head -1)
L6=$(printf '%s' "${L%%#*}" | sed "s/@p2.vaslid.com:/@[$V6]:/")
printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:14703\n' "$L6" > dah.yaml
t0=$(date +%s.%N); timeout 15 $H client -c dah.yaml > dah.log 2>&1 & HP=$!; sleep 4
echo "B hysteria2: http=$(curl -s -x socks5h://127.0.0.1:14703 --max-time 6 -o /dev/null -w %{http_code} https://$TH/); client log: $(grep -ioE 'auth[^"]*(fail|error|reject)[^"]*|connected[^"]*' dah.log | head -1)"
kill $HP 2>/dev/null
echo "--- B over xray (IPv6, n4) with the panel stopped"
systemctl stop vaslid-panel; echo "$(date +%T.%3N) panel stopped"
$X run -c da14702.json >/dev/null 2>&1 & B=$!; sleep 2
echo "$(date +%T.%3N) B starts"
curl -s -x socks5h://127.0.0.1:14702 --resolve $TH:443:$TIP --max-time 20 -o /dev/null -w "B (n4, IPv6, xray, panel down): %{size_download} bytes in %{time_total} s, exit %{exitcode}\n" https://$TH/1GB.bin
kill $B; systemctl start vaslid-panel; echo "$(date +%T.%3N) panel started"
wait %2 2>/dev/null; while pgrep -f "[c]url -s -x socks5h://127.0.0.1:14701" >/dev/null; do sleep 1; done; cat da_A.out; kill $A
$V PUT /api/users/$U "$(sed 's/"device_limit": 1/"device_limit": 0/; s/"speed_limit_mbps": 4/"speed_limit_mbps": 0/' da.json)" >/dev/null 2>&1 || true
echo DONE
