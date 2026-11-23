#!/bin/bash
. /root/vaslid-tests/mn_lib.sh
sleep 15
xstart 2 "vmess-ws" 15021; xstart 2 "vmess-ws n2" 15022 "2a01:4f8:1c1b:759::1"
curl -s -x socks5h://127.0.0.1:15021 --max-time 70 -o /dev/null -w "device A node1 IPv4: bytes=%{size_download} time=%{time_total} exit=%{exitcode}\n" $BIG > $T/dA.out 2>&1 &
a=$!; sleep 15; date -u +"%T device B start (node2, IPv6)"
curl -s -x socks5h://127.0.0.1:15022 --max-time 45 -o /dev/null -w "device B node2 IPv6: bytes=%{size_download} time=%{time_total} exit=%{exitcode}\n" $BIG
echo "device B new conn: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15022 http://65.109.212.75:18998/)"
wait $a; cat $T/dA.out
xstop 15021; xstop 15022; echo DONE
