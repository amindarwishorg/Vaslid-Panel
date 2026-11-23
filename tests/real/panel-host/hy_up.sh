#!/bin/bash
cd /root/vaslid-tests/hy; H=/root/.vaslid-build/src/out/node-amd64/hysteria
$H client -c s2.yaml > s2.log 2>&1 & p=$!; sleep 3
curl -s -x socks5h://127.0.0.1:11192 --max-time 5 -o /dev/null https://icanhazip.com; sleep 12
o=$(head -c 30000000 /dev/urandom | curl -s -x socks5h://127.0.0.1:11192 --max-time 20 -o /dev/null -w "%{size_upload} %{time_total}" --data-binary @- "https://speed.cloudflare.com/__up"); set -- $o
awk -v b="$1" -v t="$2" "BEGIN{printf \"tuser2 hysteria2 up: %.2f Mbit/s (%d bytes)\n\", b*8/t/1000000, b}"
kill $p; echo DONE
