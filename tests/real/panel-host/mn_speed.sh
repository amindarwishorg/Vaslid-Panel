#!/bin/bash
. /root/vaslid-tests/mn_lib.sh
sleep 12
xstart 2 "vmess-ws" 15031; xstart 2 "ss2022 n2" 15032
date -u +"%T both start"
curl -s -x socks5h://127.0.0.1:15031 --max-time 60 -o /dev/null -w "node1 vmess: bytes=%{size_download} time=%{time_total} avg=%{speed_download}B/s exit=%{exitcode}\n" $BIG > $T/s1.out 2>&1 & a=$!
curl -s -x socks5h://127.0.0.1:15032 --max-time 60 -o /dev/null -w "node2 ss2022: bytes=%{size_download} time=%{time_total} avg=%{speed_download}B/s exit=%{exitcode}\n" $BIG > $T/s2.out 2>&1 & b=$!
echo started > $T/mn_speed.started
wait $a $b; date -u +"%T both ended"; cat $T/s1.out $T/s2.out
sleep 3
echo "after disable node1: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15031 http://65.109.212.75:18998/)"
echo "after disable node2: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15032 http://65.109.212.75:18998/)"
xstop 15031; xstop 15032; echo DONE
