#!/bin/bash
# Byte leases with the panel stopped: nodes must hold the user at their own
# ceilings. usage: lease_offline.sh SPEED LIMIT_MB [DUR]
SPEED=$1; LIMIT_MB=$2; DUR=${3:-60}
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; U=2; TH=fsn1-speed.hetzner.com; TIP=78.46.170.2
cd $T/m; umask 077
user() { $V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',d)['$1'])"; }
U0=$(user used_bytes); LIM=$((U0 + LIMIT_MB*1048576))
$V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=$LIM/1073741824, expire_at=None, device_limit=0, speed_limit_mbps=$SPEED, note='', on_hold=False, group_ids=[])))" > lo.json
$V PUT /api/users/$U "$(cat lo.json)" >/dev/null; $V POST /api/users/$U/status '{"status":"active"}' >/dev/null
LIMR=$(user data_limit); echo "used=$U0 allowance=+${LIMIT_MB} MiB speed=${SPEED} Mbit/s/node"
sleep 15   # leases pushed
python3 -c "
import sqlite3; c=sqlite3.connect('file:/var/lib/vaslid/vaslid.db?mode=ro',uri=True)
for n,cum,lim in c.execute('select node_id,cum,byte_limit from node_user_policy where user_id=$U'): print('  lease node %d: %.1f MiB left' % (n,(lim-cum)/2**20))"
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" -o lo_all.json
python3 -c "
import json; cs=json.load(open('lo_all.json'))
for node,port in (('n2',14301),('n4',14302)):
    c=[c for c in cs if c['remarks']=='tuser$U vmess-ws %s'%node][0]; c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks'}]; json.dump(c,open('lo%d.json'%port,'w'))"
$X run -c lo14301.json >/dev/null 2>&1 & A=$!; $X run -c lo14302.json >/dev/null 2>&1 & B=$!; sleep 2
systemctl stop vaslid-panel; echo "$(date +%T) panel STOPPED"
rm -f lo_c*; end=$(( $(date +%s) + DUR ))
s() { while [ $(date +%s) -lt $end ]; do curl -s -x socks5h://127.0.0.1:$1 --max-time $(( end - $(date +%s) + 1 )) -r 0-999999999 --resolve $TH:443:$TIP -o /dev/null -w "%{size_download}\n" https://$TH/1GB.bin >> lo_c$1; sleep 0.5; done; }
for p in 14301 14302; do for i in 1 2; do s $p & done; done; wait $(jobs -p | grep -v -e "^$A$" -e "^$B$") 2>/dev/null
for p in 14301 14302; do echo "  client via $p: $(awk '{s+=$1} END {printf "%.1f MiB in %d attempts", s/1048576, NR}' lo_c$p)"; done
kill $A $B
systemctl start vaslid-panel; echo "$(date +%T) panel STARTED"; sleep 25
U1=$(user used_bytes); echo "charged $(( (U1-U0)/1048576 )) MiB of ${LIMIT_MB} MiB; overshoot $(python3 -c "print('%+.2f MiB' % (($U1-$LIMR)/2**20))"); status=$(user status)"
