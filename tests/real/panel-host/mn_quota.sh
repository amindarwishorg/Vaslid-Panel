#!/bin/bash
. /root/vaslid-tests/mn_lib.sh
sleep 15   # speed limit applied on both nodes
xstart 2 "vmess-ws" 15011; xstart 2 "vless-ws-tls n2" 15012
date -u +"%T node1 start"; curl -s -x socks5h://127.0.0.1:15011 -o /dev/null -w "node1 vmess: bytes=%{size_download} time=%{time_total} exit=%{exitcode}\n" $F20
date -u +"%T node2 start"; curl -s -x socks5h://127.0.0.1:15012 --max-time 120 -o /dev/null -w "node2 vless-ws-tls: bytes=%{size_download} time=%{time_total} exit=%{exitcode}\n" $BIG
date -u +"%T after cut-off"
sleep 3
echo "new conn node1 xray: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15011 http://65.109.212.75:18998/)"
echo "new conn node2 xray: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:15012 http://65.109.212.75:18998/)"


xstop 15011; xstop 15012; echo DONE
