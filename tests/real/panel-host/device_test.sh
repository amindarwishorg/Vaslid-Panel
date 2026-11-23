#!/bin/bash
# device-limit test: device A (IPv4) then device B (IPv6) for a user with device_limit=1
cd /root/vaslid-tests/xray; X=/root/.vaslid-build/src/out/node-amd64/xray; BIG=http://65.109.212.75:18998/big.bin
$X run -c dA.json >/dev/null 2>&1 & pa=$!
$X run -c dB.json >/dev/null 2>&1 & pb=$!
sleep 1.5
curl -s -x socks5h://127.0.0.1:12011 --max-time 70 -o /dev/null -w "device A (IPv4): bytes=%{size_download} time=%{time_total} avg=%{speed_download}B/s exit=%{exitcode}\n" $BIG > dA.out 2>&1 &
a=$!
sleep 15
date -u +"B start %T"
curl -s -x socks5h://127.0.0.1:12012 --max-time 50 -o /dev/null -w "device B (IPv6): bytes=%{size_download} time=%{time_total} exit=%{exitcode}\n" $BIG > dB.out 2>&1 &
b=$!
wait $b; date -u +"B end %T"; cat dB.out
echo "device B new connection: http=$(curl -s -o /dev/null -w %{http_code} --max-time 8 -x socks5h://127.0.0.1:12012 http://65.109.212.75:18998/)"
wait $a; cat dA.out
kill $pa $pb
echo DONE
