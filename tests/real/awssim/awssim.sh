#!/usr/bin/env bash
# awssim.sh — AWS EC2 topology SIMULATION on one Linux test host (no AWS involved).
#
# A privileged LXD system container ("ec2") plays the EC2 instance; the host
# plays the VPC router, the internet gateway and the instance metadata service:
#   - ENIs: bridged NICs ens5/ens6/ens7 on bridge vpcbr (172.31.16.0/20, MTU
#     9001 like AWS ENIs); DHCP (dnsmasq) gives each ENI its primary private
#     IP, the 9001 MTU and the gateway 172.31.16.1, like the VPC DHCP;
#     secondary private IPs are not handed out by DHCP (as on AWS).
#   - Source/destination check: a packet leaving an ENI with a source address
#     that is not one of that ENI's private IPs is dropped (nft bridge table),
#     as AWS does — this is what makes per-interface policy routing necessary.
#   - Internet gateway: 1:1 NAT public <-> private for every association
#     (EIPs = Hetzner Floating IPs routed to the host; the main public IP =
#     the host's own address, all ports but SSH); the host's uplink is MTU
#     1500, so an oversized DF packet from a 9001 ENI is answered with ICMP
#     "fragmentation needed", like the IGW.
#   - IMDSv2 on 169.254.169.254 (imds.py), token required.
# State: /etc/awssim/state.json (edited by the sub-commands below).
#
#   awssim.sh up                          host side + container (ENI 1 only)
#   awssim.sh apply                       re-render NAT, source check, DHCP from the state
#   awssim.sh add-eni DEV MAC ENI-ID PRIV attach a new ENI to the running container (hotplug)
#   awssim.sh add-ip MAC PRIV             secondary private IP on an ENI (AWS: assign-private-ip-addresses)
#   awssim.sh assoc PUB PRIV              associate an EIP (PUB must be routed to this host)
#   awssim.sh disassoc PUB                remove an association
#   awssim.sh status                      state, NAT and source-check summary
#   awssim.sh down                        remove everything (container included)
set -euo pipefail
D=/etc/awssim; S=$D/state.json; HERE=$(cd "$(dirname "$0")" && pwd)
UP=$(ip route show default | awk '{print $5; exit}'); HOSTIP=$(ip -4 -o addr show dev "$UP" scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
J() { python3 -I - "$S" "$@"; }

render() {
  # NAT (internet gateway) and the source/destination check, from the state
  J "$HOSTIP" "$UP" > $D/awssim.nft <<'PY'
import json,sys
s=json.load(open(sys.argv[1])); host,up=sys.argv[2],sys.argv[3]
o=["table ip awssim","delete table ip awssim","table ip awssim {",
   " chain pre { type nat hook prerouting priority -100; policy accept;",
   f'  iifname "{up}" ip daddr {host} tcp dport 22 return']
for e in s["enis"]:
  for pub,priv in e.get("assoc",{}).items():
    o.append(f'  iifname "{up}" ip daddr {pub} dnat to {priv}')
o+=[" }"," chain post { type nat hook postrouting priority 100; policy accept;"]
for e in s["enis"]:
  for pub,priv in e.get("assoc",{}).items():
    o.append(f'  oifname "{up}" ip saddr {priv} snat to {pub}')
o+=[" }"," chain gw_filter { type filter hook forward priority 0; policy accept;",
    # a private address without a public association has no internet (no NAT gateway here)
    f'  oifname "{up}" ip saddr 172.31.16.0/20 ct state new ip saddr != {{ {", ".join(sorted({p for e in s["enis"] for p in e.get("assoc",{}).values()} or {"127.0.0.1"}))} }} drop',
    " }","}",
    "table bridge awssim_sc","delete table bridge awssim_sc","table bridge awssim_sc {"]
for h in ("input","forward"):
  o.append(f" chain sc_{h} {{ type filter hook {h} priority 0; policy accept;")
  for e in s["enis"]:
    loc=", ".join(e["locals"]+["0.0.0.0"])
    o.append(f'  ether saddr {e["mac"]} ether type ip ip saddr != {{ {loc} }} counter drop')
  o.append(" }")
o.append("}")
print("\n".join(o))
PY
  nft -f $D/awssim.nft
  J > $D/dhcp-hosts <<'PY'
import json,sys
for e in json.load(open(sys.argv[1]))["enis"]: print(f'{e["mac"]},{e["primary"]}')
PY
  [ -s $D/dnsmasq.pid ] && kill -HUP "$(cat $D/dnsmasq.pid)" 2>/dev/null || true
}

case "${1:-}" in
up)
  mkdir -p $D; chmod 700 $D
  [ -f $S ] || cat > $S <<EOF
{"instance_id":"i-0a5e1500000000001","region":"us-west-1","instance_type":"c7i-flex.large","subnet":"172.31.16.0/20",
 "enis":[{"dev":"ens5","mac":"02:00:ac:1f:1b:56","eni":"eni-0a5e1500000000001","primary":"172.31.27.86","locals":["172.31.27.86"],"assoc":{"$HOSTIP":"172.31.27.86"}}]}
EOF
  sysctl -q -w net.ipv4.ip_forward=1
  ip link show vpcbr >/dev/null 2>&1 || { ip link add vpcbr type bridge; ip link set vpcbr mtu 9001 up; ip addr add 172.31.16.1/20 dev vpcbr; ip addr add 169.254.169.254/32 dev vpcbr; }
  render
  { [ -s $D/dnsmasq.pid ] && kill -0 "$(cat $D/dnsmasq.pid)" 2>/dev/null; } || dnsmasq --conf-file=/dev/null --user=root --pid-file=$D/dnsmasq.pid --interface=vpcbr --bind-interfaces --port=0 \
    --dhcp-range=172.31.16.10,static,255.255.240.0,1h --dhcp-hostsfile=$D/dhcp-hosts --dhcp-option=3,172.31.16.1 --dhcp-option=6,1.1.1.1 \
    --dhcp-option=26,9001 --dhcp-leasefile=$D/leases --log-facility=$D/dnsmasq-awssim.log
  systemctl is-active -q awssim-imds || systemd-run --unit awssim-imds --property=Restart=always python3 -I "$HERE/imds.py" $S 169.254.169.254 80 >/dev/null
  if ! lxc info ec2 >/dev/null 2>&1; then
    lxc profile show awssim >/dev/null 2>&1 || { lxc profile create awssim; lxc profile device add awssim root disk path=/ pool=default; }
    lxc init ubuntu:24.04 ec2 -p awssim
    lxc config set ec2 security.privileged=true security.nesting=true \
      linux.kernel_modules=wireguard,xfrm_user,xfrm_interface,esp4,ah4,xfrm4_tunnel,l2tp_ppp,l2tp_netlink,l2tp_ip,ppp_generic,ppp_async,ifb,sch_htb,sch_ingress,cls_fw,cls_matchall,act_mirred,act_connmark,act_police,act_skbedit,xt_policy,xt_TCPMSS,xt_connmark,xt_mark,tun
    lxc config set ec2 raw.lxc "lxc.apparmor.profile=unconfined
lxc.cgroup2.devices.allow=a
lxc.mount.auto=proc:rw sys:rw cgroup:rw"
    lxc config device add ec2 ppp unix-char path=/dev/ppp mode=0600 >/dev/null
    lxc config device add ec2 tun unix-char path=/dev/net/tun mode=0666 >/dev/null
    # an instance has the modules of the kernel it runs: share the host's (read only)
    lxc config device add ec2 modules disk source=/lib/modules path=/lib/modules readonly=true >/dev/null
    J > $D/netplan.yaml <<'PY'
import sys
# cloud-init on EC2 writes one DHCP entry per ENI, secondary ENIs with a higher route metric
print("network:\n  version: 2\n  ethernets:")
for i,dev in enumerate(("ens5","ens6","ens7","ens8")):
  print(f"    {dev}:\n      dhcp4: true\n      optional: true\n      dhcp4-overrides:\n        route-metric: {100*(i+1)}")
PY
    e1=$(J <<'PY'
import json,sys; e=json.load(open(sys.argv[1]))["enis"][0]; print(e["dev"], e["mac"])
PY
)
    set -- $e1; lxc config device add ec2 "$1" nic nictype=bridged parent=vpcbr name="$1" hwaddr="$2" mtu=9001 >/dev/null
    lxc start ec2; sleep 5
    # EC2's cloud-init renders every ENI at each boot and on hotplug; the
    # container's (NoCloud) renders only the first: the ENIs get their own
    # file that cloud-init never rewrites
    lxc exec ec2 -- sh -c 'cat > /etc/netplan/60-awssim-enis.yaml; chmod 600 /etc/netplan/60-awssim-enis.yaml; netplan apply' < $D/netplan.yaml
  fi
  lxc info ec2 2>/dev/null | grep -q "Status: RUNNING" || lxc start ec2   # after a host reboot
  lxc exec ec2 -- test -f /etc/netplan/60-awssim-enis.yaml || lxc exec ec2 -- sh -c 'cat > /etc/netplan/60-awssim-enis.yaml; chmod 600 /etc/netplan/60-awssim-enis.yaml; netplan apply' < $D/netplan.yaml
  echo "awssim up: host $HOSTIP, container ec2"; "$0" status ;;
apply) render; echo applied ;;
add-eni)
  dev=$2 mac=$3 eni=$4 priv=$5
  J "$dev" "$mac" "$eni" "$priv" <<'PY'
import json,sys
p,dev,mac,eni,priv=sys.argv[1:6]; s=json.load(open(p))
assert all(e["mac"]!=mac and e["dev"]!=dev for e in s["enis"]), "ENI exists"
s["enis"].append({"dev":dev,"mac":mac,"eni":eni,"primary":priv,"locals":[priv],"assoc":{}})
json.dump(s,open(p,"w"),indent=1)
PY
  render; lxc config device add ec2 "$dev" nic nictype=bridged parent=vpcbr name="$dev" hwaddr="$mac" mtu=9001 >/dev/null; echo "ENI $eni ($dev) attached" ;;
add-ip)
  J "$2" "$3" <<'PY'
import json,sys
p,mac,priv=sys.argv[1:4]; s=json.load(open(p)); e=[e for e in s["enis"] if e["mac"]==mac][0]
if priv not in e["locals"]: e["locals"].append(priv)
json.dump(s,open(p,"w"),indent=1)
PY
  render; echo "secondary $3 on $2" ;;
assoc|disassoc)
  J "$1" "$2" "${3:-}" <<'PY'
import json,sys
p,op,pub,priv=sys.argv[1:5]; s=json.load(open(p))
for e in s["enis"]: e.setdefault("assoc",{}).pop(pub,None)
if op=="assoc":
  e=[e for e in s["enis"] if priv in e["locals"]]
  assert e, "private IP not on any ENI"
  e[0]["assoc"][pub]=priv
json.dump(s,open(p,"w"),indent=1)
PY
  render; echo "$1 $2 ${3:-}" ;;
status)
  J <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
for e in s["enis"]: print(e["dev"], e["eni"], e["mac"], "locals="+",".join(e["locals"]), "assoc="+",".join(f"{k}->{v}" for k,v in e.get("assoc",{}).items()))
PY
  nft list table bridge awssim_sc 2>/dev/null | grep -c "counter" | sed 's/^/source-check rules: /' ;;
down)
  lxc delete -f ec2 2>/dev/null || true; systemctl stop awssim-imds 2>/dev/null || true
  [ -f $D/dnsmasq.pid ] && kill "$(cat $D/dnsmasq.pid)" 2>/dev/null || true
  nft delete table ip awssim 2>/dev/null || true; nft delete table bridge awssim_sc 2>/dev/null || true
  ip link del vpcbr 2>/dev/null || true; echo "awssim down (state kept in $S)" ;;
*) sed -n '2,30p' "$0"; exit 2 ;;
esac
