#!/bin/bash
T=/root/vaslid-tests; CF="https://speed.cloudflare.com/__down?bytes=50000000"
R="--resolve speed.cloudflare.com:443:104.16.184.241 --resolve icanhazip.com:443:104.16.184.241"
mbit() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f\", b*8/t/1000000}"; }
PW=$(python3 -c "import json;print(json.load(open(\"$T/.ppp-creds2.json\"))[\"pptp\"][\"pw\"])")
cat > /etc/ppp/peers/vaslid-test-pptp2 <<CONF
pty "pptp 91.107.245.100 --nolaunchpppd"
name u2
password "$PW"
remotename vaslid-pptp
require-mppe-128
refuse-eap
refuse-pap
refuse-chap
refuse-mschap
noauth
nodefaultroute
noipdefault
nodetach
CONF
pppd call vaslid-test-pptp2 > $T/pptp2.log 2>&1 & pp=$!
for i in $(seq 1 20); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done
ip route replace 104.16.184.241/32 dev ppp0
echo "pptp egress: $(curl -4 -s $R --max-time 10 https://icanhazip.com)"
sleep 14
o=$(curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "pptp down:      $(mbit $1 $2) Mbit/s ($1 bytes)"
kill $pp; sleep 2; rm -f /etc/ppp/peers/vaslid-test-pptp2
echo DONE
