#!/bin/bash
# shared speed limit: tuser2 on node1 (vmess) alone, then node1 + node2 (ss2022) at once.
. /root/vaslid-tests/mn_lib.sh
H="https://fsn1-speed.hetzner.com/1GB.bin"
mb() { awk -v b="$1" -v t="$2" "BEGIN{printf \"%.2f Mbit/s\", b*8/t/1e6}"; }
get() { curl -s -x socks5h://127.0.0.1:$1 -r 0-499999999 --max-time $2 -o /dev/null -w "%{size_download} %{time_total}" $H; }
xstart 2 "vmess-ws" 15041; xstart 2 "ss2022 n2" 15042
set -- $(get 15041 15); echo "node1 alone: $(mb $1 $2)"
(get 15042 40 > $T/sh2.out &); sleep 15   # session on node2 appears; panel re-splits
set -- $(get 15041 15); echo "node1 while node2 active: $(mb $1 $2)"
sleep 12; set -- $(cat $T/sh2.out); echo "node2 (40 s, incl. 1 split delay): $(mb $1 $2)"
xstop 15041; xstop 15042
