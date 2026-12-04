#!/usr/bin/env bash
# v1.3.0 §20: a disabled IP carries no traffic, on any protocol, and nothing
# leaks through another address; enabling it restores the same access.
#
# usage (from the operator's machine): disabled_ip_test.sh NODE_ID IP_ID USER
#   PAPI   script "papi METHOD PATH [JSON]" authenticated to the TEST panel
#   VT     script "vt panel CMD" that runs CMD on the client host (the
#          client scripts of this directory are in /opt/vaslid-test there)
#   ECHO   observer address (another host than the node under test)
# For every host bound to the IP (Xray/Hysteria2, WireGuard, IKEv2, XAuth,
# L2TP) the user's own subscription is used, as a client would. Phases:
# before (expect egress = the IP), disabled (expect no answer at all), enabled
# again (expect egress = the IP). Credentials never appear in the output.
set -uo pipefail
P=${PAPI:?set PAPI}; V=${VT:?set VT}; ECHO=${ECHO:?set ECHO}
node=$1 ipid=$2 user=$3
j() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
pub=$($P GET "/nodes/$node/ips" | j "next(i['public_ip'] for i in d['ips'] if i['id']==$ipid)")
uid=$($P GET "/users?search=$user" | j "next(u['id'] for u in (d['users'] if isinstance(d,dict) else d) if u['username']=='$user')")
sub=$($P GET "/users/$uid" | j "d.get('user',d)['sub_url']")
main=$($P GET "/nodes/$node/ips" | j "next(i['kind']=='primary' for i in d['ips'] if i['id']==$ipid)")
# hosts of the IP; the main IP also serves the node-wide cores (hosts without an IP)
hosts=$($P GET /hosts | j "'\n'.join(f\"{h['id']} {h['protocol']} {h['address']}\" for h in (d if isinstance(d,list) else d['hosts']) if h.get('node_id')==$node and not h.get('disabled') and (h.get('ip_id')==$ipid or ($main and h.get('ip_id') is None)))")
echo "IP $pub (id $ipid, node $node), user $user, observer $ECHO"
echo "$hosts" | awk '{print "  host "$1" "$2" "$3}'

xaddrs=$(echo "$hosts" | awk '$2~/^(vless|vmess|trojan|shadowsocks|hysteria2)$/{print $3}' | sort -u | paste -sd'|' -)
run() { # $1 = phase label, $2 = subscription URL; one line per host/link
  local id proto addr pr s=$2
  if [ -n "$xaddrs" ]; then # every Xray/Hysteria2 link of the IP, once
    printf '%s\n' "$s" | $V panel "read -r SUB; ECHO=$ECHO HTIME=20 FILTER='@($xaddrs):' bash /opt/vaslid-test/egress_test.sh $1 \"\$SUB\""
  fi
  while read -r id proto addr; do
    [ -n "$id" ] || continue
    case "$proto" in
      wireguard)
        printf '%s\n' "$s" | $V panel "read -r SUB; ECHO=$ECHO bash /opt/vaslid-test/wg_test.sh $1 \"\$SUB\" $id" ;;
      ikev2)
        printf '%s\n' "$s" | $V panel "read -r SUB; ECHO=$ECHO bash /opt/vaslid-test/ike_test.sh $1 \"\$SUB\" $id $addr" ;;
      xauth|l2tp|ipsec)
        pr=$proto; [ "$pr" = ipsec ] && pr=xauth
        printf '%s\n' "$s" | $V panel "read -r SUB; ECHO=$ECHO bash /opt/vaslid-test/pppsub.sh $1 \"\$SUB\" $id $pr $addr" ;;
    esac
  done <<< "$hosts" 2>&1 | grep -vE 'https?://'
}
wait_applied() { # until the node reports the panel's desired revision
  local k
  for k in $(seq 1 30); do
    sleep 2
    [ "$($P GET "/nodes/$node" | j "(lambda n: n.get('applied_revision')==n.get('desired_revision'))(d.get('node',d))")" = True ] && return 0
  done
  echo "  (node did not confirm the revision in 60 s)"
}

SNAP=http://127.0.0.1:18999/sub
files=$(echo "$hosts" | awk '$2=="wireguard"{print $1":wg"} $2=="ikev2"{print $1":mobileconfig"}' | paste -sd' ' -)
echo "== before"; run before "$sub" | tee /dev/stderr | grep -cE "(TCP|UDP)=$pub" | sed 's/^/  lines with egress = IP: /'
# the configuration a client already has (served from a local copy later)
printf '%s\n' "$sub" | $V panel "umask 077; rm -rf /root/vt-snap; python3 -I /opt/vaslid-test/subsnap.py save /root/vt-snap - $files && systemd-run --unit=vt-snap python3 -I /opt/vaslid-test/subsnap.py serve /root/vt-snap 18999 >/dev/null 2>&1"
$P POST "/nodes/$node/ips/$ipid/disable" >/dev/null; wait_applied
echo "== disabled: the panel's subscription"; run live "$sub"
echo "== disabled: the configuration fetched before (stale client)"; out=$(run stale "$SNAP"); echo "$out"
leak=$(echo "$out" | grep -oE '(TCP|UDP)=[0-9.]+' | cut -d= -f2 | grep -vE '^10\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^192\.168\.' | sort -u)
inner=$(echo "$out" | grep -oE '(TCP|UDP)=10\.[0-9.]+' | sort -u)
echo "  answers through the disabled IP or any other public address: ${leak:-none}"
[ -z "$inner" ] || echo "  WARNING inner addresses answered: $inner"
$V panel "systemctl stop vt-snap 2>/dev/null; rm -rf /root/vt-snap"
$P POST "/nodes/$node/ips/$ipid/enable" >/dev/null; wait_applied
echo "== enabled again"; run enabled "$sub" | tee /dev/stderr | grep -cE "(TCP|UDP)=$pub" | sed 's/^/  lines with egress = IP: /'
$P GET "/nodes/$node/ips" | j "next(f\"  final: {i['status']} {i['access']} owner={i.get('owner_name')} users={i.get('user_ids')}\" for i in d['ips'] if i['id']==$ipid)"
