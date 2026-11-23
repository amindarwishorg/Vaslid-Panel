#!/bin/bash
T=/root/vt; X=$T/bin/xray; TH=fsn1-speed.hetzner.com
cd $T/xray; $X run -c m0.json >/dev/null 2>&1 & XP=$!; sleep 2
echo "$(date +%T) start"
curl -s -x socks5h://127.0.0.1:14000 -r 0-79999999 --limit-rate 3M --max-time 60 -o /dev/null -w "$(date +%%T) vless download bytes=%{size_download} exit=%{exitcode} time=%{time_total}\n" https://$TH/1GB.bin
sleep 3
echo "new xray conn: $(curl -s -x socks5h://127.0.0.1:14000 --max-time 8 -o /dev/null -w %{http_code} https://$TH/ || true)"
kill $XP
python3 $T/usage.py; echo
