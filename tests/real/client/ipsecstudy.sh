#!/usr/bin/env bash
# ipsecstudy.sh OUT COND... : SIMULATED access-network study for the kernel IPsec family (W-19), client =
# this host, same impairment as upstudy.sh (only towards the test servers; SSH untouched; 20 min undo timer).
# Per COND x {cubic,bbr}: no-VPN baseline, XAuth (host 34), L2TP (102, FIP), IKEv2 (125, FIP); 60 MB down,
# 12 MB up (acknowledged by the observer). Subscription URL in /root/.upstudy-sub. flock with upstudy.
exec 9>/run/vt-upstudy.lock; flock -n 9 || { echo "another study is running" >&2; exit 1; }
OUT=$1; shift; D=eth0; SRV="91.107.244.174 167.233.177.86 91.107.246.197"; OBS=91.107.246.197
S=$(cat /root/.upstudy-sub); cd /opt/vaslid-test
off() { tc qdisc del dev $D root 2>/dev/null; tc qdisc del dev $D ingress 2>/dev/null; ip link del vtifb1 2>/dev/null; true; }
trap 'off; sysctl -q -w net.ipv4.tcp_congestion_control=bbr; systemctl stop vt-upstudy-undo.timer 2>/dev/null' EXIT
export ECHO=$OBS XFER="60000000 12000000"
for cond in "$@"; do for CC in cubic bbr; do
  IFS=: read -r cname dl ji lo up dn <<<"$cond"
  nm() { local a=""; if [ "$dl" != 0 ]; then a="delay ${dl}ms"; [ "$ji" != 0 ] && a="$a ${ji}ms distribution normal"; fi; [ "$lo" != 0 ] && a="$a loss ${lo}%"; [ "$1" != 0 ] && a="$a rate ${1}mbit"; echo "${a:-delay 0ms}"; }
  off
  if [ "$cname" != clean ]; then
    tc qdisc add dev $D root handle 1: prio bands 4 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1
    tc qdisc add dev $D parent 1:4 handle 40: netem $(nm $up)
    for s in $SRV; do tc filter add dev $D parent 1: protocol ip prio 1 u32 match ip dst $s/32 flowid 1:4; done
    modprobe ifb numifbs=0; ip link add vtifb1 type ifb; ip link set vtifb1 up
    tc qdisc add dev vtifb1 root netem $(nm $dn)
    tc qdisc add dev $D handle ffff: ingress
    for s in $SRV; do tc filter add dev $D parent ffff: protocol ip prio 1 u32 match ip src $s/32 action mirred egress redirect dev vtifb1; done
    systemctl stop vt-upstudy-undo.timer 2>/dev/null; systemctl reset-failed vt-upstudy-undo 2>/dev/null
    systemd-run --quiet --unit vt-upstudy-undo --on-active=1200 /bin/bash -c "tc qdisc del dev $D root; tc qdisc del dev $D ingress; ip link del vtifb1; sysctl -q -w net.ipv4.tcp_congestion_control=bbr"
  fi
  sysctl -q -w net.ipv4.tcp_congestion_control=$CC
  p=$(ping -c 20 -i 0.2 -q 91.107.244.174 | tail -2 | tr '\n' ' ' | grep -oE '[0-9.]+% packet loss|= [0-9.]+/[0-9.]+' | tr '\n' ' ')
  { echo "# $(date -u +%FT%TZ) $cname $CC impairment check (ping to node): $p"
    read -r g gt < <(curl -s --max-time 300 -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=60000000")
    head -c 12000000 /dev/urandom > /tmp/vt-up0.bin
    read -r su st < <(curl -s --max-time 300 -X POST --data-binary @/tmp/vt-up0.bin -w ' %{time_total}' "http://$OBS:18080/sink" | tr -s '\n' ' '); rm -f /tmp/vt-up0.bin
    python3 -I -c 'import sys; f=lambda b,t: float(b or 0)*8/max(float(t or 0),0.001)/1e6; print("   XFERT down %.2f Mbit/s (%s s) up %.2f Mbit/s (%s s)" % (f(sys.argv[1],sys.argv[2]), sys.argv[2], f(sys.argv[3],sys.argv[4]), sys.argv[4]))' "${g:-0}" "${gt:-0}" "${su:-0}" "${st:-0}" | sed "s/^/$cname $CC direct (no VPN)/"
    bash pppsub.sh x "$S" 34 xauth nodetest.vaslid.com 2>&1 | grep XFERT | sed "s/^/$cname $CC xauth/"
    bash pppsub.sh l "$S" 102 l2tp fip1.hztest.vaslid.com 2>&1 | grep XFERT | sed "s/^/$cname $CC l2tp/"
    bash ike_test.sh i "$S" 125 fip1.hztest.vaslid.com 2>&1 | grep XFERT | sed "s/^/$cname $CC ikev2/"
  } >> "$OUT" 2>&1
done; done
echo "# $(date -u +%FT%TZ) done" >> "$OUT"
