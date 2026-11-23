#!/bin/bash
# Quick data-plane smoke for tuser1: every xray inbound, WireGuard, Hysteria2. Prints egress IP per protocol.
T=/root/vaslid-tests; S1=$(cat $T/.sub1); X=/root/.vaslid-build/src/out/node-amd64/xray; H=/root/.vaslid-build/src/out/node-amd64/hysteria
cd $T/xray; curl -fsS -A v2rayNG/1.9 "$S1/json" -o all.json
n=$(python3 -c "import json;print(len(json.load(open(\"all.json\"))))")
for i in $(seq 0 $((n-1))); do
  python3 - $i <<PY
import json,sys
i=int(sys.argv[1]); c=json.load(open("all.json"))[i]
c["inbounds"]=[{"listen":"127.0.0.1","port":13000+i,"protocol":"socks"}]; json.dump(c,open("s%d.json"%i,"w")); print(c["remarks"], end=" ")
PY
  $X run -c s$i.json >/dev/null 2>&1 & p=$!; sleep 1.5
  echo "-> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:$((13000+i)) https://icanhazip.com || echo FAIL)"; kill $p
done
cd $T/wg; curl -fsS -A WireGuard/1.0 "$S1/file/6/wg" -o u1.conf; chmod 600 u1.conf
ip netns del vwg 2>/dev/null; ip link del vwg0 2>/dev/null; ip netns add vwg; ip link add vwg0 type wireguard; wg setconf vwg0 <(wg-quick strip ./u1.conf); ip link set vwg0 netns vwg
A=$(awk -F" = " "/^Address/{print \$2}" u1.conf | cut -d, -f1); ip -n vwg addr add $A dev vwg0; ip -n vwg link set lo up; ip -n vwg link set vwg0 mtu 1420 up; ip -n vwg route add default dev vwg0
echo "tuser1 wireguard -> $(ip netns exec vwg curl -4 -s --max-time 12 https://icanhazip.com || echo FAIL)"; ip netns del vwg
cd $T/hy; L=$(curl -fsS -A v2rayNG/1.9 "$S1" | base64 -d | grep "^hysteria2://"); printf "server: \"%s\"\nsocks5:\n  listen: 127.0.0.1:11180\n" "${L%%#*}" > c.yaml; chmod 600 c.yaml
$H client -c c.yaml >/dev/null 2>&1 & p=$!; sleep 3; echo "tuser1 hysteria2 -> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:11180 https://icanhazip.com || echo FAIL)"; kill $p
echo DONE
