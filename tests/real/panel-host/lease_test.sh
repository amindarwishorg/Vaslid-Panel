#!/bin/bash
# Byte-lease test on two nodes: limit = used + LIMIT_MB, speed SPEED Mbps per
# node (0 = none), STREAMS parallel downloads per node through vmess-ws on
# node n2 and node n4 for at most DUR s. Reports the overshoot.
# usage: lease_test.sh SPEED LIMIT_MB [STREAMS] [DUR]
SPEED=$1; LIMIT_MB=$2; STREAMS=${3:-4}; DUR=${4:-120}
T=/root/vaslid-tests; X=/root/vaslid-tests/bin/xray; V=/root/.vt/vapi.py
URL=https://fsn1-speed.hetzner.com/1GB.bin; RES="--resolve fsn1-speed.hetzner.com:443:78.46.170.2"; U=2; mkdir -p $T/xray $T/lease
xstart() { # REMARK PORT
  curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" | python3 -c "
import json,sys; cs=json.load(sys.stdin); c=[c for c in cs if c['remarks']=='tuser$U $1'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':$2,'protocol':'socks'}]
json.dump(c,open('$T/xray/x$2.json','w'))"
  $X run -c $T/xray/x$2.json >/dev/null 2>&1 & echo $! > $T/xray/x$2.pid; }
user() { $V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); u=d.get('user',d); print(u['$1'])"; }
U0=$(user used_bytes); LIM=$((U0 + LIMIT_MB*1048576))
$V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
b=dict(username=u['username'], data_limit_gb=$LIM/1073741824, expire_at=u.get('expire_at') or None, device_limit=u['device_limit'], speed_limit_mbps=$SPEED, note=u.get('note',''), on_hold=u.get('on_hold',False), group_ids=[g['id'] if isinstance(g,dict) else g for g in (d.get('groups') or u.get('group_ids') or [])])
print(json.dumps(b))" > $T/lease/body.json
$V PUT /api/users/$U "$(cat $T/lease/body.json)" >/dev/null || { echo "PUT failed"; exit 1; }
LIMR=$(user data_limit); echo "start $(date -u +%T) used=$U0 limit=$LIMR (+${LIMIT_MB} MiB) speed=${SPEED}Mbps/node streams=$STREAMS×2 status=$(user status)"
sleep 12   # policy push (cycle 5 s) + apply
xstart "vmess-ws n2" 15021; xstart "vmess-ws n4" 15022; sleep 2
t0=$(date +%s.%N); rm -f $T/lease/stop
# each stream reconnects like a real client until the panel marks the user
# limited (or DUR passes); bytes per attempt are appended
stream() { while [ ! -f $T/lease/stop ]; do
  curl -s $RES -x socks5h://127.0.0.1:$1 --max-time $DUR -o /dev/null -w "$1 %{size_download}\n" $URL >> $T/lease/c$1.$2; sleep 0.5; done; }
for p in 15021 15022; do for i in $(seq 1 $STREAMS); do stream $p $i & done; done
end=$(( $(date +%s) + DUR )); LIMAT=""
while [ $(date +%s) -lt $end ]; do
  if [ "$(user status)" = limited ]; then LIMAT=$(echo "$(date +%s.%N) - $t0" | bc); break; fi; sleep 1; done
touch $T/lease/stop; pkill -f "socks5h://127.0.0.1:1502" ; sleep 1
t1=$(date +%s.%N)
for p in 15021 15022; do kill $(cat $T/xray/x$p.pid) 2>/dev/null; done
echo "limited after ${LIMAT:-never} s; reconnect attempts: $(cat $T/lease/c150* | wc -l)"
sleep 15
U1=$(user used_bytes); ST=$(user status)
cat $T/lease/c150* | awk -v t="$(echo "$t1 - $t0" | bc)" '{b[$1]+=$2} END {for (p in b) printf "node-port %s client bytes %.1f MiB\n", p, b[p]/1048576; printf "wall %.1f s\n", t}'
python3 - <<P
U0=$U0; U1=$U1; L=$LIMR
print("charged %.1f MiB of %.1f MiB allowed; overshoot %+.2f MiB (%+.2f%% of the allowance); status=$ST" % ((U1-U0)/2**20, (L-U0)/2**20, (U1-L)/2**20, 100.0*(U1-L)/max(1,L-U0)))
P
rm -f $T/lease/c150*
