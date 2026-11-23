#!/bin/bash
# IKEv2 cross-node quota: 30 MB on node 1, then a slow 80 MB download on node 2 until the cut-off.
cd /root/vaslid-tests; . ./ike_lib.sh; ike_ca 2 8
ike_up q1 2 8 n.vaslid.com user >/dev/null; echo "$(date +%T) node1 got $(ike_get 30000000 $CFIP 4M)"
ike_up q2 2 19 n2.vaslid.com user $CF2 >/dev/null; echo "$(date +%T) node2 start"
curl -4 -s -r 0-79999999 --limit-rate 3M --resolve nbg1-speed.hetzner.com:443:$CF2 --max-time 90 -o /dev/null -w "$(date +%%T) node2 curl bytes=%{size_download} exit=%{exitcode} time=%{time_total}\n" https://nbg1-speed.hetzner.com/1GB.bin
echo "$(date +%T) end; SAs left: $(swanctl --list-sas 2>/dev/null | grep -c ESTABLISHED)"
sleep 3; ike_down q1; ike_down q2
echo "reconnect node1: $(ike_up r1 2 8 n.vaslid.com user)"; ike_down r1
echo "reconnect node2: $(ike_up r2 2 19 n2.vaslid.com user $CF2)"; ike_down r2
