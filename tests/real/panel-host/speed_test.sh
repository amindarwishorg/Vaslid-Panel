#!/bin/bash
# Speed-limit test for tuser2 (5 Mbit/s) over WireGuard, Hysteria2, IKEv2 and PPTP.
T=/root/vaslid-tests; S2=$(cat $T/.sub2); CF="https://speed.cloudflare.com/__down?bytes=50000000"
R="--resolve speed.cloudflare.com:443:104.16.184.241"
mbit() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f\", b*8/t/1000000}"; }
# --- WireGuard (netns full tunnel)
cd $T/wg; curl -fsS -A WireGuard/1.0 "$S2/file/6/wg" -o u2.conf; chmod 600 u2.conf
ip netns del vwg2 2>/dev/null; ip link del vwg2 2>/dev/null
ip netns add vwg2; ip link add vwg2 type wireguard; wg setconf vwg2 <(wg-quick strip ./u2.conf); ip link set vwg2 netns vwg2
A=$(awk -F" = " "/^Address/{print \$2}" u2.conf | cut -d, -f1)
ip -n vwg2 addr add $A dev vwg2; ip -n vwg2 link set lo up; ip -n vwg2 link set vwg2 mtu 1420 up; ip -n vwg2 route add default dev vwg2
mkdir -p /etc/netns/vwg2; echo "nameserver 1.1.1.1" > /etc/netns/vwg2/resolv.conf
o=$(ip netns exec vwg2 curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "wireguard down: $(mbit $1 $2) Mbit/s ($1 bytes)"
o=$(head -c 30000000 /dev/urandom | ip netns exec vwg2 curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_upload} %{time_total}" --data-binary @- "https://speed.cloudflare.com/__up"); set -- $o
echo "wireguard up:   $(mbit $1 $2) Mbit/s ($1 bytes)"
ip netns del vwg2
# --- Hysteria2
cd $T/hy; L=$(curl -fsS -A v2rayNG/1.9 "$S2" | base64 -d | grep "^hysteria2://")
printf "server: \"%s\"\nsocks5:\n  listen: 127.0.0.1:11181\n" "${L%%#*}" > c2.yaml; chmod 600 c2.yaml
/root/.vaslid-build/src/out/node-amd64/hysteria client -c c2.yaml > h2.log 2>&1 & hp=$!; sleep 3
o=$(curl -s -x socks5h://127.0.0.1:11181 --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "hysteria2 down: $(mbit $1 $2) Mbit/s ($1 bytes)"
kill $hp
# --- IKEv2
cd $T/ike; curl -fsS "$S2/file/8/mobileconfig" -o u2.mobileconfig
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
swanctl --load-all >/dev/null; swanctl --initiate --child t2-ikev2 >/dev/null 2>&1
sleep 12   # the agent learns the virtual IP of the new SA on its next collection
o=$(curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "ikev2 down:     $(mbit $1 $2) Mbit/s ($1 bytes)"
swanctl --terminate --ike t2-ikev2 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vaslid-test-u2.conf; swanctl --load-all >/dev/null
# --- PPTP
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
ip route replace 104.16.184.241/32 dev ppp0; sleep 12
o=$(curl -4 -s $R --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
echo "pptp down:      $(mbit $1 $2) Mbit/s ($1 bytes)"
kill $pp; sleep 2; rm -f /etc/ppp/peers/vaslid-test-pptp2
echo DONE
