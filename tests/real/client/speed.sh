#!/bin/bash
T=/root/vt; X=$T/bin/xray; H=$T/bin/hysteria; TH=fsn1-speed.hetzner.com; TIP=78.46.170.2
mb() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f Mbit/s\", b*8/t/1e6}"; }
URL="https://$TH/1GB.bin"
cd $T/xray; $X run -c m0.json >/dev/null 2>&1 & XP=$!; sleep 2
set -- $(curl -s -x socks5h://127.0.0.1:14000 --max-time 12 -o /dev/null -w "%{size_download} %{time_total}" $URL); echo "vless-reality: $(mb $1 $2)"; kill $XP
cd $T/hy; $H client -c m.yaml >/dev/null 2>&1 & HP=$!; sleep 3
set -- $(curl -s -x socks5h://127.0.0.1:11301 --max-time 12 -o /dev/null -w "%{size_download} %{time_total}" $URL); echo "hysteria2: $(mb $1 $2)"; kill $HP
cd $T/wg; ip netns del vwgm 2>/dev/null; ip netns add vwgm; ip link add vwgm0 type wireguard; wg setconf vwgm0 <(wg-quick strip ./mw.conf); ip link set vwgm0 netns vwgm
A=$(awk -F" = " "/^Address/{print \$2}" mw.conf | cut -d, -f1); ip -n vwgm addr add $A dev vwgm0; ip -n vwgm link set lo up; ip -n vwgm link set vwgm0 mtu 1420 up; ip -n vwgm route add default dev vwgm0
set -- $(ip netns exec vwgm curl -4 -s --resolve $TH:443:$TIP --max-time 12 -o /dev/null -w "%{size_download} %{time_total}" $URL); echo "wireguard: $(mb $1 $2)"; ip netns del vwgm
