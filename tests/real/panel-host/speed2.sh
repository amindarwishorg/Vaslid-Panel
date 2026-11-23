#!/bin/bash
T=/root/vaslid-tests; S2=$(cat $T/.sub2); CF="https://speed.cloudflare.com/__down?bytes=50000000"
R="--resolve speed.cloudflare.com:443:104.16.184.241 --resolve icanhazip.com:443:104.16.184.241"
mbit() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f\", b*8/t/1000000}"; }
cd $T/ike
PW=$(python3 -c "import plistlib; p=plistlib.loads(open(\"u2.mobileconfig\",\"rb\").read()); print([x[\"IKEv2\"][\"AuthPassword\"] for x in p[\"PayloadContent\"] if x.get(\"IKEv2\")][0])")
umask 077; cat > /etc/swanctl/conf.d/vaslid-test-u2.conf <<CONF
connections { t2-ikev2 { version = 2
  remote_addrs = n.vaslid.com
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          eap_id = u2 }
  remote { auth = pubkey
           id = n.vaslid.com }
  children { t2-ikev2 { remote_ts = 104.16.184.241/32
                        start_action = none } } } }
secrets { eap-t2 { id = u2
                   secret = "$PW" } }
CONF
swanctl --load-all >/dev/null; swanctl --initiate --child t2-ikev2 2>&1 | grep -E "established|failed|virtual" | tail -3
VIP=$(swanctl --list-sas --ike t2-ikev2 | grep -oE "\\[10\\.73\\.[0-9.]+\\]" | head -1 | tr -d "[]"); echo "vip=$VIP"
ip route replace 104.16.184.241/32 via 172.31.1.1 dev eth0 src $VIP
echo "ikev2 egress: $(curl -4 -s $R --max-time 10 https://icanhazip.com)"
sleep 14
o=$(curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "ikev2 down:     $(mbit $1 $2) Mbit/s ($1 bytes)"
swanctl --list-sas --ike t2-ikev2 | grep -E " in | out" 
ip route del 104.16.184.241/32 2>/dev/null; swanctl --terminate --ike t2-ikev2 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vaslid-test-u2.conf; swanctl --load-all >/dev/null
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
