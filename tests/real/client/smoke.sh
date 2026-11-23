#!/bin/bash
# Link smoke for nuser1 on n3: every xray config, hysteria2 and wireguard; prints egress IP.
T=/root/vt; S1=$(cat /root/.vt-sub1); X=$T/bin/xray; H=$T/bin/hysteria; WGH=$1
cd $T/xray; curl -fsS -A v2rayNG/1.9 "$S1/json" -o mn.json
n=$(python3 -c 'import json;print(len(json.load(open("mn.json"))))'); echo "xray configs: $n"
for i in $(seq 0 $((n-1))); do
  r=$(python3 -c "
import json; c=json.load(open('mn.json'))[$i]; c['inbounds']=[{'listen':'127.0.0.1','port':$((14000+i)),'protocol':'socks'}]; json.dump(c,open('m$i.json','w')); print(c['remarks'])")
  $X run -c m$i.json >/dev/null 2>&1 & p=$!; sleep 1.5
  echo "$r -> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:$((14000+i)) https://icanhazip.com || echo FAIL)"; kill $p
done
curl -fsS -A v2rayNG/1.9 "$S1" | base64 -d > links.txt
grep '^hysteria2://' links.txt | while read -r L; do cd $T/hy
  printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:11301\n' "${L%%#*}" > m.yaml; chmod 600 m.yaml
  $H client -c m.yaml >/dev/null 2>&1 & p=$!; sleep 3
  echo "hysteria2 ($(echo "$L" | grep -o 'sni=[^&#]*')$(echo "$L" | grep -q insecure && echo ' insecure')) -> $(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:11301 https://icanhazip.com || echo FAIL)"; kill $p
done
cd $T/wg; curl -fsS -A WireGuard/1.0 "$S1/file/$WGH/wg" -o mw.conf; chmod 600 mw.conf
ip netns del vwgm 2>/dev/null; ip netns add vwgm; ip link add vwgm0 type wireguard; wg setconf vwgm0 <(wg-quick strip ./mw.conf); ip link set vwgm0 netns vwgm
A=$(awk -F' = ' '/^Address/{print $2}' mw.conf | cut -d, -f1); ip -n vwgm addr add $A dev vwgm0; ip -n vwgm link set lo up; ip -n vwgm link set vwgm0 mtu 1420 up; ip -n vwgm route add default dev vwgm0
mkdir -p /etc/netns/vwgm; echo 'nameserver 1.1.1.1' > /etc/netns/vwgm/resolv.conf
echo "wireguard -> $(ip netns exec vwgm curl -4 -s --max-time 12 https://icanhazip.com || echo FAIL)"; ip netns del vwgm
