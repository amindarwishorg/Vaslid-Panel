#!/bin/bash
# Demand-based shared speed limit on two nodes (scope "total").
# usage: speed_share.sh L_MBPS   — tuser1 downloads via n2, then n2+n4, then n4
L=$1; T=/root/vaslid-tests; X=/root/vaslid-tests/bin/xray; V=/root/.vt/vapi.py
URL=https://fsn1-speed.hetzner.com/1GB.bin; RES="--resolve fsn1-speed.hetzner.com:443:78.46.170.2"; U=1; D=$T/share; rm -rf $D; mkdir -p $D $T/xray
xstart() { curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" | python3 -c "
import json,sys; cs=json.load(sys.stdin); c=[c for c in cs if c['remarks']=='tuser$U $1'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':$2,'protocol':'socks'}]
json.dump(c,open('$T/xray/x$2.json','w'))"
  $X run -c $T/xray/x$2.json >/dev/null 2>&1 & echo $! > $T/xray/x$2.pid; }
SCOPE0=$($V GET /api/settings | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('settings',d).get('speed_limit_scope') or 'node')")
# restore the user and the scope whatever happens (a leftover 40 Mbit/s limit
# throttled every later test of the rc.13 run)
trap '$V PUT /api/users/$U "$(cat /root/.vt/u1.json)" >/dev/null; $V PUT /api/settings "{\"speed_limit_scope\":\"$SCOPE0\"}" >/dev/null' EXIT
$V PUT /api/settings '{"speed_limit_scope":"total"}' >/dev/null
$V GET /api/users/$U | python3 -c "
import json,sys; d=json.load(sys.stdin); u=d.get('user',d)
print(json.dumps(dict(username=u['username'], data_limit_gb=0, expire_at=u.get('expire_at') or None, device_limit=0, speed_limit_mbps=$L, note=u.get('note',''), on_hold=False, group_ids=[g['id'] if isinstance(g,dict) else g for g in (d.get('groups') or [])])))" > $D/body.json
$V PUT /api/users/$U "$(cat $D/body.json)" >/dev/null || { echo "PUT failed"; exit 1; }
sleep 12
xstart "vmess-ws n2" 15031; xstart "vmess-ws n4" 15032; sleep 2
T0=$(date +%s)
dl() { # PORT SECONDS
  timeout $2 bash -c "while :; do curl -s $RES -x socks5h://127.0.0.1:$1 $URL; done" | pv -n -b -i 2 2>&1 >/dev/null | while read b; do echo "$(( $(date +%s) - T0 )) $1 $b"; done >> $D/pv.log; }
pol() { while [ -f $D/run ]; do python3 -c "
import sqlite3,time; c=sqlite3.connect('file:/var/lib/vaslid/vaslid.db?mode=ro',uri=True)
print(int(time.time())-$T0, ' '.join('n%d=%d(rate %.1f)'%(n,s,r*8/1e6) for n,s,r in c.execute('select node_id,speed,rate from node_user_policy where user_id=$U order by node_id')))" >> $D/pol.log; sleep 5; done; }
touch $D/run; pol &
dl 15031 80 &            # n2: 0..80 s
P1=$!
sleep 30; dl 15032 90 &  # n4: 30..120 s
P2=$!
wait $P1 $P2; rm -f $D/run; sleep 1
for p in 15031 15032; do kill $(cat $T/xray/x$p.pid) 2>/dev/null; done
python3 - <<P
import collections
prev={}; rows=collections.defaultdict(dict)
for l in open("$D/pv.log"):
    t,p,b=map(int,l.split()); k=p
    if k in prev and t>prev[k][0]: rows[t][p]=(b-prev[k][1])*8/1e6/(t-prev[k][0])
    prev[k]=(t,b)
def avg(a,b,p): v=[rows[t].get(p,0) for t in rows if a<=t<b]; return sum(v)/max(1,len(v))
for name,a,b in (("A n2 only",8,30),("B both (settled)",45,80),("C n4 only (settled)",95,120)):
    x,y=avg(a,b,15031),avg(a,b,15032); print("%-22s n2 %5.1f  n4 %5.1f  total %5.1f Mbit/s (limit $L)"%(name,x,y,x+y))
print("timeline (s: n2 n4 total):", " ".join("%d:%.0f/%.0f/%.0f"%(t,rows[t].get(15031,0),rows[t].get(15032,0),rows[t].get(15031,0)+rows[t].get(15032,0)) for t in sorted(rows)))
P
echo "panel shares:"; cat $D/pol.log | awk 'NR%2==1' 
