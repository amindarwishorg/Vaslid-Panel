# helpers: start an xray client for user U (1|2) and host remark suffix R on socks port P
F20=http://65.109.212.75:18998/f20m.bin; F10=http://65.109.212.75:18998/f10m.bin
T=/root/vaslid-tests; X=/root/.vaslid-build/src/out/node-amd64/xray; BIG=http://65.109.212.75:18998/big.bin
xstart() { # U REMARK PORT [ADDR]
  curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$1)/json" | python3 -c "
import json,sys; cs=json.load(sys.stdin); c=[c for c in cs if c[\"remarks\"]==\"tuser$1 $2\"][0]
c[\"inbounds\"]=[{\"listen\":\"127.0.0.1\",\"port\":$3,\"protocol\":\"socks\"}]
a=\"$4\"
if a: c[\"outbounds\"][0][\"settings\"][\"vnext\" if \"vnext\" in c[\"outbounds\"][0][\"settings\"] else \"servers\"][0][\"address\"]=a
json.dump(c,open(\"$T/xray/x$3.json\",\"w\"))"
  $X run -c $T/xray/x$3.json >/dev/null 2>&1 & echo $! > $T/xray/x$3.pid; sleep 1.5; }
xstop() { kill $(cat $T/xray/x$1.pid) 2>/dev/null; }
wgup() { # U HOSTID NS
  curl -fsS -A WireGuard/1.0 "$(cat $T/.sub$1)/file/$2/wg" -o $T/wg/$3.conf; chmod 600 $T/wg/$3.conf
  ip netns del $3 2>/dev/null; ip netns add $3; ip link add ${3}0 type wireguard; wg setconf ${3}0 <(wg-quick strip $T/wg/$3.conf); ip link set ${3}0 netns $3
  A=$(awk -F" = " "/^Address/{print \$2}" $T/wg/$3.conf | cut -d, -f1); ip -n $3 addr add $A dev ${3}0; ip -n $3 link set lo up; ip -n $3 link set ${3}0 mtu 1420 up; ip -n $3 route add default dev ${3}0; }
