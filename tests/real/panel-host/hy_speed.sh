#!/bin/bash
T=/root/vaslid-tests; H=/root/.vaslid-build/src/out/node-amd64/hysteria; CF="https://speed.cloudflare.com/__down?bytes=50000000"
mbit() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f\", b*8/t/1000000}"; }
for u in 1 2; do
  S=$(cat $T/.sub$u); cd $T/hy; L=$(curl -fsS -A v2rayNG/1.9 "$S" | base64 -d | grep "^hysteria2://")
  printf "server: \"%s\"\nsocks5:\n  listen: 127.0.0.1:1119$u\n" "${L%%#*}" > s$u.yaml; chmod 600 s$u.yaml
  $H client -c s$u.yaml > s$u.log 2>&1 & p=$!; sleep 3
  echo "tuser$u egress: $(curl -4 -s --max-time 10 -x socks5h://127.0.0.1:1119$u https://icanhazip.com)"
  sleep 12   # one collection cycle: the agent learns the client address and shapes it
  o=$(curl -s -x socks5h://127.0.0.1:1119$u --max-time 20 -o /dev/null -w "%{size_download} %{time_total}" "$CF"); set -- $o
  echo "tuser$u hysteria2 down: $(mbit $1 $2) Mbit/s ($1 bytes)"
  kill $p
done
echo DONE
