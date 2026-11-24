#!/bin/bash
# Revocation of open sessions (run on the panel host): tuser3 has an open,
# slow download; the admin disables the user; how long until the transfer
# stops, and is a new connection refused?
#   xray-known : disabled 8 s after connecting (the panel has seen the session)
#   xray-fresh : disabled 1 s after connecting (newer than the panel's poll:
#                only the agent can end it — apply + collection sweep)
#   ikev2      : IKEv2 SA with a slow download through it, disabled after 3 s
# usage: revoke_test.sh [n2|n4]
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; U=3; N=${1:-n2}
TIP=78.46.170.2; TH=fsn1-speed.hetzner.com; RES="--resolve $TH:443:$TIP"
case $N in n2) SRV=n2.vaslid.com; SIP=91.107.240.43; P=14301;; n4) SRV=p2.vaslid.com; SIP=91.107.174.89; P=14302;; *) echo "usage: $0 n2|n4"; exit 1;; esac
C=$T/.creds$U.json; cd $T/m; umask 077
cred() { python3 -c "import json;print(json.load(open('$C'))['tuser$U $1 $N']['kv']['$2'])"; }
status() { $V POST /api/users/$U/status "{\"status\":\"$1\"}" >/dev/null; }
now() { date +%s.%N; }
cleanup() { status active; kill $XP 2>/dev/null; swanctl --terminate --ike vr >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vr.conf; swanctl --load-all >/dev/null 2>&1; ip route del $TIP/32 2>/dev/null; true; }
trap cleanup EXIT
status active; sleep 8
curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$U)/json" -o r.json
python3 -c "
import json; cs=json.load(open('r.json'))
c=[c for c in cs if c['remarks']=='tuser$U vmess-ws $N'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':$P,'protocol':'socks'}]
json.dump(c,open('r$P.json','w'))"
$X run -c r$P.json >/dev/null 2>&1 & XP=$!; sleep 2

xray_case() { # NAME DELAY
  curl -s -x socks5h://127.0.0.1:$P $RES -r 0-199999999 --limit-rate 1M --max-time 90 -o /dev/null -w "%{size_download} %{exitcode}" https://$TH/1GB.bin > r.out &
  local cp=$! t0 cut=""; sleep $2
  # the tunnel's TCP connections from this host to the node (not SSH, not the
  # panel's mTLS link to the agent port). The curl transfer itself is no
  # measure: at --limit-rate it keeps reading ~14 MB already buffered on this
  # host (TCP, xray client, socks) for seconds after the node cut it.
  tun() { ss -tnH state established dst $SIP 2>/dev/null | awk '$4 !~ /:(22|62050)$/' | wc -l; }
  local n0; n0=$(tun); t0=$(now); status disabled
  for i in $(seq 1 300); do [ "$(tun)" -lt "$n0" ] && { cut=$(now); break; }; sleep 0.1; done
  wait $cp; local t1; t1=$(now)
  local nc; nc=$(curl -s -x socks5h://127.0.0.1:$P $RES --max-time 8 -o /dev/null -w %{http_code} https://$TH/ || true)
  python3 -c "
c='$cut'; print('%-11s disabled %ss after connecting (%s tunnel connection(s)): node closed it %s after the disable; client buffer drained after %.1f s (bytes %s, curl exit %s); new connection: http=%s' % ('$1', '$2', '$n0', ('%.2f s' % (float(c)-$t0)) if c else 'NOT within 30 s', $t1-$t0, *open('r.out').read().split(), '$nc'))"
  status active; sleep 10
}
xray_case xray-known 8
xray_case xray-fresh 1

# IKEv2
cat > /etc/swanctl/conf.d/vr.conf <<CONF
connections { vr { version = 2
  remote_addrs = $SRV
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          id = $(cred ikev2 "نام کاربری")
          eap_id = $(cred ikev2 "نام کاربری") }
  remote { auth = pubkey
           id = $(cred ikev2 "Remote ID") }
  children { vr { remote_ts = $TIP/32 } } } }
secrets { eap-vr { id = $(cred ikev2 "نام کاربری")
                   secret = "$(cred ikev2 "رمز عبور")" } }
CONF
ip rule show | grep -q "lookup 220" || ip rule add pref 220 table 220
swanctl --load-all >/dev/null 2>&1
echo "ikev2 connect: $(swanctl --initiate --child vr 2>&1 | tail -1)"
curl -s $RES -r 0-199999999 --limit-rate 1M --max-time 90 -o /dev/null -w "%{size_download} %{exitcode}" https://$TH/1GB.bin > r.out &
cp=$!; sleep 3; t0=$(now); status disabled
gone=""
for i in $(seq 1 300); do swanctl --list-sas --ike vr 2>/dev/null | grep -q ESTABLISHED || { gone=$(now); break; }; sleep 0.1; done
kill $cp 2>/dev/null; wait $cp 2>/dev/null
re=$(swanctl --initiate --child vr 2>&1 | grep -oE "initiate (completed successfully|failed: .*)|AUTH_FAILED|EAP_FAILURE" | head -1)
G="$gone" T0="$t0" RE="${re:-no answer}" python3 -c "
import os; g=os.environ['G']; t0=float(os.environ['T0'])
print('ikev2      SA ended %s after the disable; re-login while disabled: %s' % (('%.2f s' % (float(g)-t0)) if g else 'NOT within 30 s', os.environ['RE']))"
