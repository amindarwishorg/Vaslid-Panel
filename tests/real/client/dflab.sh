#!/usr/bin/env bash
# dflab.sh : netns-only lab (no host traffic touched). client(1500) -> router -> link MTU 1420 -> server.
# The client sends 1472-byte UDP payloads with DF set and drops ICMP "fragmentation needed"
# (filtered access network). Without the router's DF-clear rule the datagrams are lost; with
# it the router fragments them and the server receives them whole.
set -u
for n in dlc dlr dls; do ip netns del $n 2>/dev/null; ip netns add $n; ip -n $n link set lo up; done
ip link add dlc0 netns dlc type veth peer name dlr0 netns dlr
ip link add dlr1 netns dlr type veth peer name dls0 netns dls
ip -n dlc addr add 10.251.0.2/24 dev dlc0; ip -n dlc link set dlc0 up; ip -n dlc route add default via 10.251.0.1
ip -n dlr addr add 10.251.0.1/24 dev dlr0; ip -n dlr link set dlr0 up
ip -n dlr addr add 10.251.1.1/24 dev dlr1; ip -n dlr link set dlr1 mtu 1420 up
ip -n dls addr add 10.251.1.2/24 dev dls0; ip -n dls link set dls0 mtu 1420 up; ip -n dls route add default via 10.251.1.1
ip netns exec dlr sysctl -q -w net.ipv4.ip_forward=1
ip netns exec dlc iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j DROP
recv() { ip netns exec dls timeout 4 python3 -I -c '
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",9999)); s.settimeout(3); n=0
try:
  while True: d,_=s.recvfrom(65535); n+=1 if len(d)==1472 else 0
except Exception: pass
print(n)' & sleep 0.5
  ip netns exec dlc python3 -I -c '
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER = IP_PMTUDISC_DO (DF, like a VPN client)
for i in range(20): s.sendto(b"x"*1472, ("10.251.1.2",9999))'; wait; }
echo "without rule: $(recv)/20 received"
ip netns exec dlr nft -f - <<'NFT'
table ip vaslid_tun_df {
  chain pre {
    type filter hook prerouting priority -140; policy accept;
    iifname "dlr0" ip frag-off & 0x4000 != 0 ip frag-off set ip frag-off & 0xbfff
  }
}
NFT
echo "nft rc=$? : $(ip netns exec dlr nft list table ip vaslid_tun_df | grep frag-off | xargs)"
echo "with rule: $(recv)/20 received"
for n in dlc dlr dls; do ip netns del $n; done
