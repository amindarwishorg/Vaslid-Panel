#!/usr/bin/env bash
# speedshare.sh NAME SUB_URL [SECONDS] (as run by subrun.sh). Two downloads at once
# through two nodes (A: first link matching FA, observer EA; B: first link
# matching FB, observer EB) for SECONDS; prints each path's average and the
# sum (shared speed limit across nodes, §27). Path A uses hiddify-core,
# path B the Xray client (a second hiddify-core cannot run on one host).
T=${3:-60}; SUB=$2
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core
d=$(mktemp -d); cd $d
curl -s -A HiddifyNext "$SUB" | base64 -d > links.txt
grep -m1 -E "$FA" links.txt > a.txt; grep -m1 -E "$FB" links.txt > b.txt
[ -s a.txt ] && [ -s b.txt ] || { echo "links not found"; exit 1; }
timeout $((T+30)) $H run -c $d/a.txt --in-proxy-port 21971 >/dev/null 2>&1 & p1=$!
python3 -I /opt/vaslid-test/link2xray.py 21972 < b.txt > b.json
timeout $((T+30)) /opt/vaslid-test/bin/xray run -c b.json >/dev/null 2>&1 & p2=$!
for k in $(seq 1 40); do sleep 0.3; ss -ltn | grep -q ':21971 ' && ss -ltn | grep -q ':21972 ' && break; done
dl() { curl -s --max-time $T -x socks5h://127.0.0.1:$1 -o /dev/null -w "%{size_download}" "http://$2:18080/bytes?n=4000000000" > $3; }
w=""
[ "${ONLY:-}" = B ] || { dl 21971 "$EA" a.size & w="$w $!"; }
[ "${ONLY:-}" = A ] || { dl 21972 "$EB" b.size & w="$w $!"; }
wait $w
a=$(cat a.size 2>/dev/null || echo 0); b=$(cat b.size 2>/dev/null || echo 0)
python3 -c "import sys; T=int(sys.argv[1]); a=int(sys.argv[2]); b=int(sys.argv[3]); print(f'A {a*8/T/1e6:.1f} Mbit/s  B {b*8/T/1e6:.1f} Mbit/s  sum {(a+b)*8/T/1e6:.1f} Mbit/s over {T} s')" $T $a $b
kill $p1 $p2 2>/dev/null; wait 2>/dev/null; cd /; rm -rf $d
