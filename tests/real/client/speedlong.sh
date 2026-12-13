#!/bin/bash
# speedlong.sh CONF START_EPOCH SECONDS [OBS] : starts xray (CONF: client config with a socks
# inbound on 127.0.0.1:15900) at START_EPOCH and downloads for SECONDS through it; prints
# "bytes seconds mbit" and per-10 s samples (for the shared/total speed limit across nodes).
set -u
C=$1 T0=$2 N=$3 OBS=${4:-91.107.254.132}; X=${XRAY:-/usr/local/lib/vaslid/bin/xray}
$X run -c "$C" >/dev/null 2>&1 & p=$!; trap 'kill $p 2>/dev/null' EXIT
while [ "$(date +%s)" -lt "$T0" ]; do sleep 0.05; done
curl -s --max-time "$N" -x socks5h://127.0.0.1:15900 -o /dev/null -w '%{size_download} %{time_total}\n' \
  "http://$OBS:18080/bytes?n=4000000000" > /dev/shm/speedlong.out &
c=$!; last=0
ST=${STEP:-2}
for i in $(seq $ST $ST "$N"); do
  sleep $ST
  b=$(ss -tni state established "( dport = :15900 or sport = :15900 )" 2>/dev/null | grep -o 'bytes_received:[0-9]*' | cut -d: -f2 | sort -n | tail -1)
  echo "t=$i rx=${b:-0}"
done
wait $c
read B S < /dev/shm/speedlong.out; rm -f /dev/shm/speedlong.out
python3 -I -c "import sys; b,s=float(sys.argv[1]),float(sys.argv[2]); print('total %d bytes %.1f s %.1f Mbit/s' % (b,s,b*8/s/1e6 if s else 0))" "${B:-0}" "${S:-0}"
