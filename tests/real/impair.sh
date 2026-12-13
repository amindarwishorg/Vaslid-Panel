#!/bin/bash
# impair.sh apply|clear PROFILE PEER_IP [IFACE] — Iran-like network conditions
# for the tunnel engine simulation (this is a SIMULATION, not a measurement
# from Iran). Only traffic to PEER_IP (the other tunnel node's public address)
# is touched: never the management SSH path. Profiles:
#   lossy    delay 80 ms ± 20 ms, 3 % loss (both directions when run on both nodes)
#   udpblock every UDP packet to PEER_IP dropped (UDP blocked / throttled to zero)
#   wgdpi    WireGuard handshake initiations (type 1, 148 bytes) dropped: a
#            DPI box that fingerprints plain WireGuard
#   heavy    delay 150 ms ± 40 ms, 8 % loss, 1 % duplicate, 1 % reorder
# "clear" removes everything this script added (also run from the caller's trap).
set -eu
op=$1 prof=${2:-} peer=${3:-} dev=${4:-$(ip route show default | awk '{print $5; exit}')}
case "$peer" in ""|*[!0-9.]*) [ "$op" = clear ] || { echo "peer ip?" >&2; exit 2; };; esac
C="vaslid-impair"
clear() {
  tc qdisc del dev "$dev" root 2>/dev/null || true
  while iptables -S OUTPUT | grep -q "$C"; do
    iptables -S OUTPUT | grep -- "$C" | head -1 | sed 's/^-A /-D /' | xargs iptables
  done
}
[ "$op" = clear ] && { clear; echo "cleared $dev"; exit 0; }
clear
netem() { # args for netem on traffic to $peer only
  tc qdisc add dev "$dev" root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
  tc qdisc add dev "$dev" parent 1:3 handle 30: netem "$@"
  tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 match ip dst "$peer"/32 flowid 1:3
}
case "$prof" in
  lossy) netem delay 80ms 20ms distribution normal loss 3% ;;
  heavy) netem delay 150ms 40ms distribution normal loss 8% duplicate 1% reorder 1% ;;
  udpblock) iptables -I OUTPUT -d "$peer" -p udp -m comment --comment $C -j DROP ;;
  wgdpi) iptables -I OUTPUT -d "$peer" -p udp -m length --length 176 -m u32 --u32 "0>>22&0x3C@8=0x01000000" -m comment --comment $C -j DROP ;;
  *) echo "profile?" >&2; exit 2 ;;
esac
echo "applied $prof to $peer on $dev"
