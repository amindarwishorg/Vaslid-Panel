#!/bin/bash
# IKEv2 accounting on one node for tuser2. usage: ike_acct.sh HOSTID ADDR NODEID
cd /root/vaslid-tests; . ./ike_lib.sh; H=$1; A=$2; N=$3; A6=$4; CF2=104.16.185.241
snap() { python3 usage_snap.py > $1; }
delta() { python3 -c "
import json; a=json.load(open(\"$1\")); b=json.load(open(\"$2\")); k=\"$N/ikev2\"
x=a[\"rows\"].get(k,[0,0]); y=b[\"rows\"].get(k,[0,0]); print(\"ikev2 node $N: up %d down %d (used +%d)\" % (y[0]-x[0], y[1]-x[1], b[\"used\"]-a[\"used\"]))"; }
ike_ca 2 $H
echo "## 1 single download, disconnect at once"; snap a.json
ike_up vt1 2 $H $A user >/dev/null; echo "curl bytes $(ike_get 20000000)"; ike_down vt1; sleep 35; snap b.json; delta a.json b.json
echo "## 2 child rekey + IKE rekey mid-session"; snap a.json
ike_up vt1 2 $H $A user >/dev/null; t=$(ike_get 10000000); swanctl --rekey --child vt1 >/dev/null; sleep 2; t=$((t+$(ike_get 10000000)))
swanctl --rekey --ike vt1 >/dev/null; sleep 2; t=$((t+$(ike_get 10000000))); echo "curl bytes $t"; sleep 12; ike_down vt1; sleep 35; snap b.json; delta a.json b.json
echo "## 3 two concurrent SAs of the same user"; snap a.json
ike_up vt1 2 $H $A user >/dev/null; ike_up vt2 2 $H $A6 user $CF2 >/dev/null
echo "IKE SAs: $(swanctl --list-sas 2>/dev/null | grep -c ESTABLISHED)"
ike_get 15000000 > c1.out & ike_get 15000000 $CF2 > c2.out; wait; echo "curl bytes $(cat c1.out) + $(cat c2.out)"
ike_down vt1; ike_down vt2; sleep 35; snap b.json; delta a.json b.json
