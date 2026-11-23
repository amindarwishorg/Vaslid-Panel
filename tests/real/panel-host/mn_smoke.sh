#!/bin/bash
# Multi-node smoke for tuser1: every link-based host of the subscription (both nodes).
T=/root/vaslid-tests; S1=$(cat $T/.sub1); X=/root/.vaslid-build/src/out/node-amd64/xray; H=/root/.vaslid-build/src/out/node-amd64/hysteria
cd $T/xray; curl -fsS -A v2rayNG/1.9 "$S1/json" -o mn.json
n=$(python3 -c "import json;print(len(json.load(open(\"mn.json\"))))"); echo "xray configs in subscription: $n"
for i in $(seq 0 $((n-1))); do
  r=$(python3 -c "
import json; c=json.load(open(\"mn.json\"))[$i]; c[\"inbounds\"]=[{\"listen\":\"127.0.0.1\",\"port\":$((14000+i)),\"protocol\":\"socks\"}]; json.dump(c,open(\"m$i.json\",\"w\")); print(c[\"remarks\"])")
  $X run -c m$i.json >/dev/null 2>&1 & p=$!; sleep 1.5
  echo "$r -> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:$((14000+i)) https://icanhazip.com || echo FAIL)"; kill $p
done
curl -fsS -A v2rayNG/1.9 "$S1" | base64 -d > links.txt
i=0; grep "^hysteria2://" links.txt | while read -r L; do i=$((i+1)); cd $T/hy
  printf "server: \"%s\"\nsocks5:\n  listen: 127.0.0.1:1130$i\n" "${L%%#*}" > m$i.yaml; chmod 600 m$i.yaml
  $H client -c m$i.yaml >/dev/null 2>&1 & p=$!; sleep 3
  echo "$(printf "%b" "${L##*#}" | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read()))") -> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:1130$i https://icanhazip.com || echo FAIL)"; kill $p
done
for hid in $(curl -fsS -A WireGuard/1.0 "$S1" >/dev/null; echo 6 17); do
  cd $T/wg; curl -fsS -A WireGuard/1.0 "$S1/file/$hid/wg" -o mw.conf 2>/dev/null || { echo "wg host $hid: no conf"; continue; }; chmod 600 mw.conf
  ip netns del vwgm 2>/dev/null; ip netns add vwgm; ip link add vwgm0 type wireguard; wg setconf vwgm0 <(wg-quick strip ./mw.conf); ip link set vwgm0 netns vwgm
  A=$(awk -F" = " "/^Address/{print \$2}" mw.conf | cut -d, -f1); ip -n vwgm addr add $A dev vwgm0; ip -n vwgm link set lo up; ip -n vwgm link set vwgm0 mtu 1420 up; ip -n vwgm route add default dev vwgm0
  mkdir -p /etc/netns/vwgm; echo "nameserver 1.1.1.1" > /etc/netns/vwgm/resolv.conf
  echo "wireguard host $hid ($(awk -F" = " "/^Endpoint/{print \$2}" mw.conf)) -> $(ip netns exec vwgm curl -4 -s --max-time 12 https://icanhazip.com || echo FAIL)"; ip netns del vwgm
done
echo DONE
