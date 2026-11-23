#!/bin/bash
T=/root/vt; X=$T/bin/xray; TH=fsn1-speed.hetzner.com; V6=2a01:4f8:1c1b:47d::1
cd $T/xray
python3 -c "
import json; c=json.load(open(\"m1.json\")); o=c[\"outbounds\"][0][\"settings\"]; k=\"vnext\" if \"vnext\" in o else \"servers\"
o[k][0][\"address\"]=\"$V6\"; c[\"inbounds\"][0][\"port\"]=14101; json.dump(c,open(\"m1v6.json\",\"w\"))"
$X run -c m2.json >/dev/null 2>&1 & A=$!; $X run -c m1v6.json >/dev/null 2>&1 & B=$!; sleep 2
curl -s -x socks5h://127.0.0.1:14002 -r 0-29999999 --limit-rate 600K --max-time 70 -o /dev/null -w "A (vmess, IPv4): bytes=%{size_download} exit=%{exitcode}\n" https://$TH/1GB.bin > $T/dA.out &
sleep 12; echo "$(date +%T) B connects over IPv6"
curl -s -x socks5h://127.0.0.1:14101 -r 0-29999999 --limit-rate 600K --max-time 40 -o /dev/null -w "B (vless-ws-tls, IPv6): bytes=%{size_download} exit=%{exitcode} time=%{time_total}\n" https://$TH/1GB.bin
echo "B new connection: $(curl -s -x socks5h://127.0.0.1:14101 --max-time 8 -o /dev/null -w %{http_code} https://$TH/ || true)"
kill $B; while pgrep -f "[c]url.*14002" >/dev/null; do sleep 1; done; cat $T/dA.out; kill $A
