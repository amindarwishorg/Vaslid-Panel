#!/usr/bin/env bash
# fm_client.sh FILTER BYTES RATE ECHO : stdin = subscription URL. One paced
# download (the echo observer paces at RATE bytes/s) through the first link
# matching FILTER; prints "GOT <bytes> <seconds> <curl rc>".
read -r SUB
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core; d=$(mktemp -d); px=""
trap 'kill $px 2>/dev/null; rm -rf "$d"' EXIT
curl -s -A HiddifyNext "$SUB" | base64 -d | grep -m1 -E -- "$1" > "$d/c.txt"
[ -s "$d/c.txt" ] || { echo "no link"; exit 1; }
(cd "$d" && exec timeout 900 "$H" run -c "$d/c.txt" --in-proxy-port 21971 >/dev/null 2>&1) & px=$!
for i in $(seq 1 60); do curl -sf --max-time 3 -x socks5h://127.0.0.1:21971 -o /dev/null "http://$4:18080/bytes?n=1000" && break; sleep 0.5; done
t0=$(date +%s.%N)
out=$(curl -s --max-time 600 --speed-limit 1 --speed-time 60 -x socks5h://127.0.0.1:21971 -o /dev/null -w '%{size_download}' "http://$4:18080/bytes?n=$2&rate=$3"); rc=$?
echo "GOT $out $(echo "$(date +%s.%N) - $t0" | bc) $rc"
