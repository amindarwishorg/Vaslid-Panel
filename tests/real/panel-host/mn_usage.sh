#!/bin/bash
. /root/vaslid-tests/mn_lib.sh
python3 -I $T/usage_snap.py > $T/snap0.json
xstart 2 "vmess-ws" 15001; xstart 2 "ss2022 n2" 15002
curl -s -x socks5h://127.0.0.1:15001 -o /dev/null -w "node1 vmess: %{size_download} bytes\n" $F20
curl -s -x socks5h://127.0.0.1:15002 -o /dev/null -w "node2 ss2022: %{size_download} bytes\n" $F20
wgup 2 17 vwgu; ip netns exec vwgu curl -s --max-time 30 -o /dev/null -w "node2 wireguard: %{size_download} bytes\n" $F10; ip netns del vwgu
xstop 15001; xstop 15002
sleep 30
python3 -I $T/usage_snap.py > $T/snap1.json
python3 - <<PY
import json
a=json.load(open("$T/snap0.json")); b=json.load(open("$T/snap1.json"))
for k in sorted(set(a["rows"])|set(b["rows"])):
    x=a["rows"].get(k,[0,0]); y=b["rows"].get(k,[0,0]); d=[y[0]-x[0], y[1]-x[1]]
    if d!=[0,0]: print("delta node/proto %-14s up=%9d down=%10d" % (k, d[0], d[1]))
print("delta users.used_bytes(tuser2) =", b["used"]-a["used"])
for k in sorted(b["nodes"]):
    x=a["nodes"].get(k,[0,0]); y=b["nodes"][k]; print("delta node_usage node %s: %d" % (k, (y[0]+y[1])-(x[0]+x[1])))
PY
echo DONE
