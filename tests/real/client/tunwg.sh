#!/usr/bin/env bash
# tunwg.sh USER MATCH [icmp|noicmp] [MTU_OVERRIDE] : WireGuard client like a phone (userspace
# wireguard-go, DF set on its UDP socket) in netns vtc on this host, NAT'ed like a mobile
# network; with "noicmp" the client never sees ICMP "fragmentation needed" (filtered access
# network). The link is the user's own wireguard:// link whose address contains MATCH
# (e.g. tun.vaslid.com = through the relay). Prints exit IP, DNS, receiver-counted upload and
# download against the observer (vt-echo on OBS), never the keys.
# Needs: /root/vt/.sub-USER (subscription URL), /root/vt/bin/wireguard-go, vt-echo on OBS.
set -u
U=$1 M=$2 IC=${3:-icmp} MO=${4:-}; T=/root/vt; OBS=${OBS:-$(curl -4 -s --max-time 5 https://icanhazip.com)}
NS=vtc; D=$(ip route show default | awk '{print $5; exit}')
L=$(curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub-$U)" | base64 -d | grep '^wireguard://' | grep -F "@$M:" | head -1)
[ -n "$L" ] || { echo "no wireguard link for $U at $M"; exit 1; }
cfg=$(mktemp); chmod 600 "$cfg"
read -r A MTU EP < <(python3 -I - "$L" "$cfg" <<'PY'
import sys,urllib.parse as u
l=sys.argv[1]; p=u.urlsplit(l.split('#')[0]); q=dict(u.parse_qsl(p.query))
open(sys.argv[2],"w").write("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:%s\nPersistentKeepalive = 25\n" % (u.unquote(p.username), q["publickey"], p.hostname, p.port))
print(q["address"], q.get("mtu","1420"), "%s:%s" % (p.hostname, p.port))
PY
)
[ -n "$MO" ] && MTU=$MO
EPIP=$(getent ahostsv4 "${EP%:*}" | awk '{print $1; exit}')
sed -i "s/^Endpoint = .*/Endpoint = $EPIP:${EP##*:}/" "$cfg"
fw0=$(sysctl -n net.ipv4.ip_forward)
cleanup() { ip netns pids $NS 2>/dev/null | xargs -r kill; sleep 0.5; ip netns del $NS 2>/dev/null; ip link del vtc0 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.250.0.2/32 -o $D -j MASQUERADE 2>/dev/null
  iptables -D FORWARD -i vtc0 -j ACCEPT 2>/dev/null; iptables -D FORWARD -o vtc0 -j ACCEPT 2>/dev/null
  sysctl -q -w net.ipv4.ip_forward=$fw0; rm -f "$cfg"; }
trap cleanup EXIT
for x in 1; do ip netns del $NS; ip link del vtc0; done 2>/dev/null
ip netns add $NS; ip link add vtc0 type veth peer name vtc1; ip link set vtc1 netns $NS
ip addr add 10.250.0.1/30 dev vtc0; ip link set vtc0 up
ip -n $NS addr add 10.250.0.2/30 dev vtc1; ip -n $NS link set vtc1 up; ip -n $NS link set lo up
ip -n $NS route add default via 10.250.0.1
# NETEM="delay 80ms 20ms loss 1%": impair the client's access link only (vtc1 egress = upload,
# vtc0 egress = download; a simulation, never the management path). CC=bbr|cubic: client TCP.
if [ -n "${NETEM:-}" ]; then ip netns exec $NS tc qdisc add dev vtc1 root netem $NETEM; tc qdisc add dev vtc0 root netem $NETEM; fi
[ -n "${CC:-}" ] && ip netns exec $NS sysctl -q -w net.ipv4.tcp_congestion_control=$CC
sysctl -q -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.250.0.2/32 -o $D -j MASQUERADE
iptables -I FORWARD -i vtc0 -j ACCEPT; iptables -I FORWARD -o vtc0 -j ACCEPT
[ "$IC" = noicmp ] && ip netns exec $NS iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j DROP
ip netns exec $NS env WG_PROCESS_FOREGROUND=1 $T/bin/wireguard-go wg0 >/dev/null 2>&1 &
sleep 1; ip netns exec $NS wg setconf wg0 "$cfg"
ip -n $NS addr add $A dev wg0; ip -n $NS link set wg0 mtu $MTU up
ip -n $NS route add $EPIP/32 via 10.250.0.1; ip -n $NS route replace default dev wg0
mkdir -p /etc/netns/$NS; echo 'nameserver 1.1.1.1' > /etc/netns/$NS/resolv.conf
X="ip netns exec $NS"
echo "== $U via ${EP%:*} (port ${EP##*:}) mtu=$MTU icmp=$IC"
echo "exit: $($X curl -4 -s --max-time 10 https://icanhazip.com || echo FAIL)"
echo "dns:  $($X timeout 5 python3 -I -c 'import socket;print(socket.gethostbyname("example.com"))' 2>/dev/null || echo FAIL)"
head -c 8000000 /dev/urandom > /dev/shm/vtc-up.bin
up=$($X curl -4 -s --max-time 30 -o - -w ' %{time_total}' --data-binary @/dev/shm/vtc-up.bin http://$OBS:18080/sink 2>/dev/null)
echo "upload 8 MB: receiver got ${up:-FAIL} (bytes seconds)"
dn=$($X curl -4 -s --max-time 30 -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=20000000")
echo "download 20 MB: ${dn:-FAIL} (bytes seconds)"
if [ -n "${FLOWS:-}" ]; then . $T/flows.sh; for n in $FLOWS; do run_flows "$X" $n $OBS; done; fi  # V-31
# HTTPS POST target: Cloudflare (never an AWS-hosted service: no AWS contact at all, owner order 2026-12-14)
echo "https post 64 kB: $($X curl -4 -s --max-time 15 -o /dev/null -w '%{http_code}' --data-binary @<(head -c 65536 /dev/urandom) https://speed.cloudflare.com/__up || echo FAIL)"
rm -f /dev/shm/vtc-up.bin
