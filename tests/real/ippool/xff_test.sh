#!/usr/bin/env bash
# XFF test on the client host. Reads SUB_URL of the user under test; uses the
# panel API through $PAPI (sessions); the panel setting is changed by the caller.
# usage: xff_test.sh CASE(A|B|C) SUB SECRET
X=/opt/vaslid-test/bin/xray; P=/opt/vaslid-test/bin/xffproxy; FAKE=198.51.100.50; case=$1; sub=$2; secret=${3:-}
cd /tmp; umask 077
curl -fsS -A v2rayNG/1.9 "$sub/json" -o xff-sub.json
python3 - "$case" "$FAKE" <<'PY'
import json,sys
case,fake=sys.argv[1],sys.argv[2]
cs=json.load(open('xff-sub.json'))
c=[c for c in cs if 'xff-ws' in c['remarks']][0]
c['inbounds']=[{'listen':'127.0.0.1','port':14901,'protocol':'socks'}]
o=c['outbounds'][0]
if case=='A':
    o['streamSettings'].setdefault('wsSettings',{}).setdefault('headers',{})['X-Forwarded-For']=fake
else:
    o['settings']['vnext'][0]['address']='127.0.0.1'; o['settings']['vnext'][0]['port']=18081
c.pop('routing',None)
json.dump(c,open('xff-c.json','w'))
PY
pp=""
if [ "$case" != A ]; then
  if [ "$case" = B ]; then $P -listen 127.0.0.1:18081 -to http://nodetest.vaslid.com:8080 -client $FAKE -secret "$secret" >/dev/null 2>&1 & pp=$!
  else $P -listen 127.0.0.1:18081 -to http://nodetest.vaslid.com:8080 -client $FAKE >/dev/null 2>&1 & pp=$!; fi
fi
$X run -c xff-c.json >/dev/null 2>&1 & xp=$!; sleep 2
curl -s -x socks5h://127.0.0.1:14901 --max-time 20 -o /dev/null -r 0-30000000 --limit-rate 1M https://speed.cloudflare.com/__down?bytes=30000000 &
cp=$!; sleep 12
echo "running"
