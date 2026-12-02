#!/usr/bin/env bash
# wg_test.sh NAME SUB HOSTID : WireGuard client in a netns, egress seen by the echo server (TCP and UDP)

# XFER="DOWN UP" (bytes): after the probes, download DOWN and upload UP
# bytes through the same path (observer GET /bytes, POST /sink) and print
# what the observer saw: used by the accounting tests.
xfer() { # curl options for the path...
  [ -n "${XFER:-}" ] || return 0
  set -- "$@"; local d=${XFER% *} u=${XFER#* } got sent
  got=$(curl -s --max-time 300 "$@" -o /dev/null -w '%{size_download}' "http://$ECHO:18080/bytes?n=$d")
  head -c "$u" /dev/urandom > /tmp/vt-up.bin
  sent=$(curl -s --max-time 300 "$@" -X POST --data-binary @/tmp/vt-up.bin "http://$ECHO:18080/sink" | tr -d '\n'); rm -f /tmp/vt-up.bin
  printf '   XFER down=%s up=%s\n' "${got:-0}" "${sent:-0}"
}
set -u
n=$1; sub=$2; hid=$3; ns=vtwg; ECHO=${ECHO:-91.107.244.174}
command -v wg >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools >/dev/null 2>&1
if [ -f "$sub" ]; then conf=$(cat "$sub"); else conf=$(curl -s "$sub/file/$hid/wg"); fi
pk=$(echo "$conf" | sed -n 's/^PrivateKey *= *//p'); addr=$(echo "$conf" | sed -n 's/^Address *= *//p' | cut -d, -f1)
pub=$(echo "$conf" | sed -n 's/^PublicKey *= *//p'); ep=$(echo "$conf" | sed -n 's/^Endpoint *= *//p'); psk=$(echo "$conf" | sed -n 's/^PresharedKey *= *//p')
ip netns del $ns 2>/dev/null; ip link del vtwg0 2>/dev/null
ip netns add $ns; ip link add vtwg0 type wireguard
umask 077; echo "$pk" > /tmp/vtwg.key
wg set vtwg0 private-key /tmp/vtwg.key peer "$pub" endpoint "$ep" allowed-ips 0.0.0.0/0 persistent-keepalive 5 ${psk:+preshared-key <(echo "$psk")}
rm -f /tmp/vtwg.key
ip link set vtwg0 netns $ns; ip -n $ns addr add $addr dev vtwg0; ip -n $ns link set lo up; ip -n $ns link set vtwg0 up; ip -n $ns route add default dev vtwg0
tcp=$(ip netns exec $ns curl -s --max-time 10 http://$ECHO:18080/ | tr -d '\n')
imds=$(ip netns exec $ns curl -s -o /dev/null -w "%{http_code}" --max-time 4 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token)
udp=$(ip netns exec $ns python3 -c "import socket; u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(6); u.sendto(b'x',('$ECHO',18054)); print(u.recvfrom(64)[0].decode().strip())" 2>/dev/null)
printf "%-8s WireGuard (%s) TCP=%-15s UDP=%-15s IMDS=%s\n" "$n" "$addr" "${tcp:-FAIL}" "${udp:-FAIL}" "${imds:-none}"
[ -n "${XFER:-}" ] && ip netns exec $ns bash -c "ECHO=$ECHO XFER='$XFER'; $(declare -f xfer); xfer"
ip netns del $ns
