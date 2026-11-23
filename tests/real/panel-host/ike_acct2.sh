#!/bin/bash
# usage: ike_acct2.sh HOSTID ADDR NODEID ADDR6 SCENARIO   (3 concurrent | 4 slow download for restart tests)
cd /root/vaslid-tests; . ./ike_lib.sh; H=$1; A=$2; N=$3; A6=$4
snap() { python3 usage_snap.py > $1; }
delta() { python3 -c "
import json; a=json.load(open(\"$1\")); b=json.load(open(\"$2\")); k=\"$N/ikev2\"
x=a[\"rows\"].get(k,[0,0]); y=b[\"rows\"].get(k,[0,0]); print(\"ikev2 node $N: up %d down %d (used +%d)\" % (y[0]-x[0], y[1]-x[1], b[\"used\"]-a[\"used\"]))"; }
ike_ca 2 $H; snap a$N.json
case $5 in
3) ike_up vt1 2 $H $A user >/dev/null; ike_up vt2 2 $H $A6 user $CF2 >/dev/null; echo "IKE SAs: $(swanctl --list-sas 2>/dev/null | grep -c ESTABLISHED)"
   ike_get 15000000 > c1.out & ike_get 15000000 $CF2 > c2.out; wait; echo "curl bytes $(cat c1.out) + $(cat c2.out)"; ike_down vt1; ike_down vt2 ;;
4) ike_up vt1 2 $H $A user >/dev/null; echo "curl bytes $(ike_get 20000000 $CFIP 2M)"; sleep 2; ike_down vt1 ;;
esac
sleep 35; snap b$N.json; delta a$N.json b$N.json
