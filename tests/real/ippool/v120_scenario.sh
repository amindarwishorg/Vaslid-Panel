#!/usr/bin/env bash
# v1.2.0 §13 combined-access scenario on one node, through the panel API.
# usage: v120_scenario.sh NODE_ID MAIN_IP_ID IP2_ID IP3_ID IP4_ID IP5_ID
# API: $PAPI (a script "papi METHOD PATH [JSON]" authenticated to the TEST
# panel; credentials never in this repository).
# Result: users scA, scB, scC; main -> A (dedicated), IP2 -> B (dedicated),
# IP3 -> {A, C} (selected), IP4 public, IP5 available; the IP wizard on
# main, IP2, IP3, IP4 with REALITY, TLS (IPs with a domain), Hysteria2,
# WireGuard, IKEv2, XAuth and L2TP; the wizard's hosts made public (the IP
# ownership still decides who may use them).
set -euo pipefail
P=${PAPI:?set PAPI}; node=$1 main=$2 ip2=$3 ip3=$4 ip4=$5 ip5=$6
j() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
uid() { # create or find a user
  local id; id=$($P GET "/users?search=$1" | j "next((u['id'] for u in (d['users'] if isinstance(d,dict) else d) if u['username']=='$1'),'')")
  [ -n "$id" ] || id=$($P POST /users "{\"username\":\"$1\",\"data_limit_gb\":50}" | j "d['id']")
  echo "$id"
}
A=$(uid scA) B=$(uid scB) C=$(uid scC); echo "users A=$A B=$B C=$C"
$P POST "/nodes/$node/egress-mode" '{"owner_egress":false}' | j "d.get('owner_egress', d)"
status() { $P GET "/nodes/$node/ips" | j "next(i['status']+' '+i['access'] for i in d['ips'] if i['id']==$1)"; }
free() { # release and wait until the node confirmed
  local s; s=$(status "$1")
  case "$s" in available*) return 0;; esac
  $P POST "/nodes/$node/ips/$1/release" >/dev/null
  for _ in $(seq 1 40); do s=$(status "$1"); case "$s" in available*) echo "ip $1 free"; return 0;; esac; sleep 3; done
  echo "ip $1 not released: $s" >&2; return 1
}
for ip in $main $ip2 $ip5; do free $ip; done
$P POST "/nodes/$node/ips/$main/assign" "{\"user_id\":$A}" | j "d['status']+' '+str(d.get('owner_user_id'))"
$P POST "/nodes/$node/ips/$ip2/assign" "{\"user_id\":$B}" | j "d['status']+' '+str(d.get('owner_user_id'))"
$P POST "/nodes/$node/ips/$ip3/access" "{\"access\":\"selected\",\"user_ids\":[$A,$C]}" | j "d['access'] if 'access' in d else d"
$P POST "/nodes/$node/ips/$ip4/access" '{"access":"public"}' | j "d['access'] if 'access' in d else d"
for ip in $main $ip2 $ip3 $ip4; do
  dom=$($P GET "/nodes/$node/ips" | j "next(i.get('domain','') for i in d['ips'] if i['id']==$ip)")
  x='"vless-tcp-reality"'; [ -n "$dom" ] && x="$x,\"trojan-tcp-tls\""
  job=$($P POST "/nodes/$node/ips/$ip/provision" "{\"access\":\"keep\",\"xray\":[$x],\"hysteria2\":true,\"wireguard\":true,\"ikev2\":true,\"ipsec\":true,\"l2tp\":true}" | j "d['job']")
  echo "== wizard ip $ip ($dom)"
  # the job log is an event stream that ends when the job is done
  $P GET "/jobs/$job" | sed -n 's/^data: //p' | grep -E '^(✓|✗|⚠|\[|    aws|\{"status)' || true
done
hosts=$($P GET /hosts | j "','.join(str(h['id']) for h in d['hosts'] if h['node_id']==$node and not h['group_ids'] and not h.get('public'))")
[ -n "$hosts" ] && $P POST /hosts/bulk-access "{\"ids\":[$hosts],\"mode\":\"public\"}" | head -c 300; echo
echo done
