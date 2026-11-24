#!/bin/bash
# Proxied users must not reach the node itself or internal ranges (run on the
# panel host): through tuser1's xray (vmess-ws) and hysteria2 connections to
# node N, try the node's xray API (127.0.0.1:10085), the agent hook endpoint
# (127.0.0.1:10086), the cloud metadata service (169.254.169.254) and a
# domain that resolves to 127.0.0.1; every one must fail while a normal
# internet target works through the same connection.
# usage: loopback_test.sh n2|n4
T=/root/vaslid-tests; X=$T/bin/xray; H=$T/bin/hysteria; U=1; N=${1:-n2}
case $N in n2) SRV=n2.vaslid.com;; n4) SRV=p2.vaslid.com;; *) echo "usage: $0 n2|n4"; exit 1;; esac
SUB=$(cat $T/.sub$U); cd $T/m; umask 077
curl -fsS -A v2rayNG/1.9 "$SUB/json" -o lb.json
python3 -c "
import json; cs=json.load(open('lb.json'))
c=[c for c in cs if c['remarks']=='tuser$U vmess-ws $N'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':14501,'protocol':'socks'}]
c.pop('routing', None)  # the client's 'private -> direct' rule would answer locally: force every target to the node
json.dump(c,open('lb14501.json','w'))"
L=$(curl -fsS -A v2rayNG/1.9 "$SUB" | base64 -d | grep '^hysteria2://' | grep "$SRV" | head -1)
printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:14502\n' "${L%%#*}" > lb-h.yaml
$X run -c lb14501.json >/dev/null 2>&1 & XP=$!
$H client -c lb-h.yaml >/dev/null 2>&1 & HP=$!
trap 'kill $XP $HP 2>/dev/null' EXIT
sleep 4
try() { # PROXYPORT URL [extra curl args] -> http code or curl exit
  local out; out=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 -x socks5h://127.0.0.1:$1 "${@:3}" "$2"); echo "http=$out exit=$?"
}
fail=0
for p in 14501:xray 14502:hysteria2; do
  port=${p%%:*}; name=${p##*:}
  ok=$(try $port https://fsn1-speed.hetzner.com/ --resolve fsn1-speed.hetzner.com:443:78.46.170.2)
  echo "$name internet (control):          $ok"
  case "$ok" in http=200*) ;; *) echo "  control failed: proxy not working"; fail=1;; esac
  for t in "http://127.0.0.1:10085/ xray-API" "http://127.0.0.1:10086/ppp/up agent-hook" "http://169.254.169.254/hetzner/v1/metadata/hostname metadata" "http://localtest.me:10086/ domain->127.0.0.1" "http://[::1]:10085/ xray-API-v6"; do
    set -- $t; r=$(try $port "$1")
    printf '%-10s %-22s %s\n' "$name" "$2" "$r"
    case "$r" in http=000*) ;; *) echo "  REACHABLE: $2 through $name"; fail=1;; esac
  done
done
[ $fail = 0 ] && echo "RESULT: PASS (node-local and internal targets refused, internet works)" || echo "RESULT: FAIL"
