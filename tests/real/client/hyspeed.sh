#!/bin/bash
T=/root/vt; H=$T/bin/hysteria; TH=fsn1-speed.hetzner.com
cd $T/hy; $H client -c m.yaml > $T/hy.log 2>&1 & HP=$!; sleep 4
curl -s -x socks5h://127.0.0.1:11301 --max-time 15 -o /dev/null -w "hysteria2: %{size_download} B in %{time_total} s exit=%{exitcode}\n" https://$TH/1GB.bin
kill $HP; grep -i -E "error|fail|connected|denied" $T/hy.log | head -3 | cut -c1-200
