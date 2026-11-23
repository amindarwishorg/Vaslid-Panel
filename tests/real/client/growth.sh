#!/bin/bash
# Does vless usage grow DURING a long download? Samples the panel DB every 5 s.
T=/root/vt; X=$T/bin/xray; TH=fsn1-speed.hetzner.com
cd $T/xray; $X run -c m0.json >/dev/null 2>&1 & XP=$!; sleep 2
v() { python3 -c "import json,subprocess;d=json.loads(subprocess.check_output([\"python3\",\"$T/usage.py\"]));print(sum(d[\"rows\"].get(\"vless\",[0,0])))"; }
b0=$(v)
curl -s -x socks5h://127.0.0.1:14000 -r 0-99999999 --limit-rate ${1:-4M} --max-time 60 -o /dev/null -w "%{size_download} %{speed_download}\n" https://$TH/1GB.bin > $T/g.out &
CP=$!
for i in 1 2 3 4 5; do sleep 5; echo "t=$((i*5))s vless charged so far: $(( $(v) - b0 )) B"; done
wait $CP; set -- $(cat $T/g.out); echo "download done: $1 B at $(awk -v s=$2 "BEGIN{printf \"%.1f\", s*8/1e6}") Mbit/s"
sleep 12; echo "final vless charged: $(( $(v) - b0 )) B"
kill $XP
