#!/bin/bash
# Cross-node device limit: tuser3 (limit 1). Device A = this host over IPv4 on
# node n2; device B = this host over IPv6 on node n4 (another source address).
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; U=${U:-3}; TH=fsn1-speed.hetzner.com; V6=${V6:-2a01:4f8:c010:32b6::1}
cd $T/m; umask 077
$V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=0, expire_at=None, device_limit=${LIMIT:-1}, speed_limit_mbps=${SPEED:-0}, note='', on_hold=False, group_ids=[])))" > dev.json
$V PUT /api/users/$U "$(cat dev.json)" >/dev/null; sleep 8
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" -o d.json
python3 -c "
import json; cs=json.load(open('d.json'))
for tag,node,port,addr in (('vmess-ws','n2',14201,''),('vmess-ws','n4',14202,'$V6')):
    c=[c for c in cs if c['remarks']=='tuser$U %s %s'%(tag,node)][0]
    c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks'}]
    if addr: c['outbounds'][0]['settings']['vnext'][0]['address']=addr
    json.dump(c,open('d%d.json'%port,'w'))"
$X run -c d14201.json >/dev/null 2>&1 & A=$!; $X run -c d14202.json >/dev/null 2>&1 & B=$!; sleep 2
if [ "${LIMIT:-1}" = 1 ]; then
  # pre-check: without a limit B must connect (no block left from an earlier run)
  $V PUT /api/users/$U "$(sed 's/"device_limit": 1/"device_limit": 0/' dev.json)" >/dev/null; sleep 8
  echo "pre-check B without limit: http=$(curl -s -x socks5h://127.0.0.1:14202 --max-time 10 -o /dev/null -w %{http_code} https://$TH/)"
  $V PUT /api/users/$U "$(cat dev.json)" >/dev/null; sleep 8
fi
curl -s -x socks5h://127.0.0.1:14201 -r 0-39999999 --limit-rate ${RATE:-500K} --max-time 60 -o /dev/null -w "A (n2, IPv4): bytes=%{size_download} exit=%{exitcode}\n" https://$TH/1GB.bin > dA.out &
sleep 12; echo "$(date +%T.%3N) device B connects to n4 over IPv6"
curl -s -x socks5h://127.0.0.1:14202 -r 0-29999999 --limit-rate ${RATE:-500K} --max-time 30 -o /dev/null -w "B (n4, IPv6): bytes=%{size_download} exit=%{exitcode} time=%{time_total}\n" https://$TH/1GB.bin
echo "$(date +%T.%3N) device B transfer ended"
sleep 3; echo "B new connection: http=$(curl -s -x socks5h://127.0.0.1:14202 --max-time 8 -o /dev/null -w %{http_code} https://$TH/ || true)"
while pgrep -f "[c]url.*14201" >/dev/null; do sleep 1; done; cat dA.out; kill $A $B
$V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); u=d.get('user',d); print('devices seen:', u.get('devices_count'), 'active:', u.get('active_devices'))"
