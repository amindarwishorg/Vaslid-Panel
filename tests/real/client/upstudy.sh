#!/usr/bin/env bash
# upstudy.sh COND CC FILTERS... : SIMULATED access-network study (W-18..W-22), client = this host.
# stdin = subscription URL. COND = name:delay_ms:jitter_ms:loss_pct:up_mbit:down_mbit (0 = none);
# CC = client TCP congestion control for this run (cubic|bbr), restored afterwards.
# Impairment only between this host and the server addresses below (both directions);
# management SSH and everything else untouched; a timer removes it after 20 min.
# Per path: 15 s upload (POST /sink) and 15 s download (GET /bytes) to the observer.
set -u
read -r SUB
IFS=: read -r cname dl ji lo up dn <<<"$1"; CC=$2; shift 2
SRV="91.107.244.174 167.233.177.86 91.107.246.197"; OBS=91.107.246.197; D=eth0
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core
off() { tc qdisc del dev $D root 2>/dev/null; tc qdisc del dev $D ingress 2>/dev/null; ip link del vtifb1 2>/dev/null; true; }
nm() { local args="" ; if [ "$dl" != 0 ]; then args="delay ${dl}ms"; [ "$ji" != 0 ] && args="$args ${ji}ms distribution normal"; fi; [ "$lo" != 0 ] && args="$args loss ${lo}%"; [ "$1" != 0 ] && args="$args rate ${1}mbit"; echo "${args:-delay 0ms} limit 10000"; }
off
tc qdisc add dev $D root handle 1: prio bands 4 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1
tc qdisc add dev $D parent 1:4 handle 40: netem $(nm $up)
for s in $SRV; do tc filter add dev $D parent 1: protocol ip prio 1 u32 match ip dst $s/32 flowid 1:4; done
modprobe ifb numifbs=0; ip link add vtifb1 type ifb; ip link set vtifb1 up
tc qdisc add dev vtifb1 root netem $(nm $dn)
tc qdisc add dev $D handle ffff: ingress
for s in $SRV; do tc filter add dev $D parent ffff: protocol ip prio 1 u32 match ip src $s/32 action mirred egress redirect dev vtifb1; done
systemctl stop vt-upstudy-undo.timer 2>/dev/null; systemctl reset-failed vt-upstudy-undo 2>/dev/null
systemd-run --quiet --unit vt-upstudy-undo --on-active=1200 /bin/bash -c "tc qdisc del dev $D root; tc qdisc del dev $D ingress; ip link del vtifb1; sysctl -q -w net.ipv4.tcp_congestion_control=bbr"
oldcc=$(sysctl -n net.ipv4.tcp_congestion_control); sysctl -q -w net.ipv4.tcp_congestion_control=$CC
[ -s /dev/shm/vt-up.bin ] || head -c 400000000 /dev/urandom > /dev/shm/vt-up.bin
d=$(mktemp -d); px=""
cleanup() { kill $px 2>/dev/null; off; sysctl -q -w net.ipv4.tcp_congestion_control=$oldcc; systemctl stop vt-upstudy-undo.timer 2>/dev/null; rm -rf "$d"; }
trap cleanup EXIT
# upm curl-proxy-args : upload rate counted by the receiver. A 2 MB probe estimates the rate; then a
# fixed size for ~12 s must be acknowledged in full by the sink (no bytes still sitting in proxy or socket
# buffers are counted). Prints "bytes seconds", or "0 1" when the transfer does not complete.
upm() {
  local r n got t
  r=$(head -c 2000000 /dev/shm/vt-up.bin | curl -s "$@" --max-time 40 -T - -X POST -w ' %{time_total}' "http://$OBS:18080/sink" | tr -s '\n ' '  ')
  got=${r%% *}; t=${r##* }
  [ "$got" = 2000000 ] || { echo "0 1"; return; }
  n=$(python3 -I -c 'import sys; print(int(min(max(2e6/max(float(sys.argv[1]),0.01)*12, 4e6), 4e8)))' "$t")
  r=$(head -c $n /dev/shm/vt-up.bin | curl -s "$@" --max-time 60 -T - -X POST -w ' %{time_total}' "http://$OBS:18080/sink" | tr -s '\n ' '  ')
  got=${r%% *}; t=${r##* }
  [ "$got" = "$n" ] && echo "$n $t" || echo "0 1"
}
meas() { # label, curl proxy args...
  local l=$1; shift
  local u dn
  u=$(upm "$@")
  dn=$(curl -s "$@" --max-time 15 -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=4000000000")
  python3 -I -c 'import sys; u=sys.argv[2].split(); d=sys.argv[3].split(); r=lambda x: float(x[0])*8/max(float(x[1]),0.001)/1e6 if len(x)==2 else 0.0; print("%-8s %-5s %-34s up %7.2f Mbit/s  down %7.2f Mbit/s" % (sys.argv[4], sys.argv[5], sys.argv[1][:34], r(u), r(d)))' "$l" "${u:-0 1}" "${dn:-0 1}" "$cname" "$CC"
}
set -e; tc qdisc show dev $D | grep -q netem; tc qdisc show dev vtifb1 | grep -q netem; set +e
p=$(ping -c 20 -i 0.2 -q 91.107.244.174 | tail -2 | tr '\n' ' ' | grep -oE '[0-9.]+% packet loss|= [0-9.]+/[0-9.]+' | tr '\n' ' ')
echo "$cname $CC impairment check (ping to node): $p"
meas "direct (no VPN)"
curl -s -A HiddifyNext "$SUB" | base64 -d > "$d/all.txt"
for f in "$@"; do
  grep -m1 -E -- "$f" "$d/all.txt" > "$d/c.txt" || { echo "$cname $CC $f: no link"; continue; }
  name=$(python3 -I -c 'import sys,urllib.parse as u; print(u.unquote(sys.argv[1].rsplit("#",1)[-1]).split(" · ")[-1])' "$(cat $d/c.txt)")
  (cd "$d" && exec "$H" run -c "$d/c.txt" --in-proxy-port 21961 >/dev/null 2>&1) & px=$!
  ok=0; for i in $(seq 1 40); do curl -sf --max-time 3 -x socks5h://127.0.0.1:21961 -o /dev/null "http://$OBS:18080/bytes?n=1000" && { ok=1; break; }; sleep 0.5; done
  if [ $ok = 1 ]; then meas "$name" -x socks5h://127.0.0.1:21961; else echo "$cname $CC $name: proxy did not come up"; fi
  kill $px 2>/dev/null; wait $px 2>/dev/null; px=""; sleep 2
done
