#!/bin/bash
# X-Forwarded-For handling of xray WebSocket inbounds on node N (run on the
# panel host). tuser3 = the user under test, tuser1 = a bystander.
#  A) direct connection with a forged X-Forwarded-For: the node must see this
#     host's real address; a disable closes the connection.
#  B) through a trusted proxy (xffproxy adds the panel's secret header and a
#     client address): the address is taken over; a disable still ends the
#     connection (escalation), a direct bystander keeps its download.
#  C) through the proxy WITHOUT the secret header: the forged address is
#     ignored (the proxy's own address is seen).
# usage: xff_test.sh n2|n4
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; N=${1:-n2}
case $N in n2) SRV=n2.vaslid.com; SIP=91.107.240.43; NID=1;; n4) SRV=p2.vaslid.com; SIP=91.107.174.89; NID=2;; *) echo "usage"; exit 1;; esac
ME=65.109.212.75; FAKE=198.51.100.50; TH=fsn1-speed.hetzner.com; RES="--resolve $TH:443:78.46.170.2"
cd $T/m; umask 077
status() { $V POST /api/users/3/status "{\"status\":\"$1\"}" >/dev/null; }
setting() { $V PUT /api/settings "{\"xray_proxy_header\":\"$1\"}" >/dev/null; }
seen_ips() { python3 -c "
import json,sys,subprocess
d=json.loads(subprocess.run(['$V','GET','/api/users/3/devices'],capture_output=True,text=True).stdout)
ss=[s for s in (d.get('sessions') or []) if s.get('node_id')==$NID]
print(' '.join(sorted(set(s.get('remote_ip','') for s in ss))) or '-')"; }
cleanup() { status active; setting ""; kill $XP $PP $BP 2>/dev/null; true; }
trap cleanup EXIT
SECRET="X-Vsl-Test-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
mk() { # USER PORT ADDR PORT2 HDRFORGE -> client config
  curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$1)/json" -o x$1.json
  python3 -c "
import json; cs=json.load(open('x$1.json'))
c=[c for c in cs if c['remarks']=='tuser$1 vmess-ws $N'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':$2,'protocol':'socks'}]
o=c['outbounds'][0]
if '$3': o['settings']['vnext'][0]['address']='$3'; o['settings']['vnext'][0]['port']=int('$4')
if '$5': o['streamSettings'].setdefault('wsSettings',{}).setdefault('headers',{})['X-Forwarded-For']='$5'
c.pop('routing',None)
json.dump(c,open('x$2.json','w'))"; }
conns() { ss -tnpH state established 2>/dev/null | grep -c "pid=$1,"; }
dl() { curl -s -x socks5h://127.0.0.1:$1 $RES -r 0-$2 --limit-rate 2M --max-time 60 -o /dev/null -w "%{size_download} %{exitcode} %{http_code}" https://$TH/1GB.bin; }
cut_case() { # NAME CLIENTPORT CLIENTPID
  dl $2 199999999 > xc.out & local cp=$!; sleep 6
  local ips; ips=$(seen_ips); local n0; n0=$(conns $3); local t0; t0=$(date +%s.%N); status disabled
  local cut=""; for i in $(seq 1 300); do [ "$(conns $3)" -lt "$n0" ] && { cut=$(date +%s.%N); break; }; sleep 0.1; done
  kill $cp 2>/dev/null; wait $cp 2>/dev/null
  python3 -c "c='$cut'; print('%-34s panel saw tuser3 from [%s]; connection closed %s after the disable' % ('$1', '$ips', ('%.2f s' % (float(c)-$t0)) if c else 'NOT within 30 s'))"
  status active; sleep 12
}
status active; setting ""; sleep 10
# A) direct, forged XFF
mk 3 14901 "" "" $FAKE; $X run -c x14901.json >/dev/null 2>&1 & XP=$!; sleep 2
cut_case "A direct + forged XFF" 14901 $XP; kill $XP; wait $XP 2>/dev/null
# B) trusted proxy (secret header) + bystander tuser1 direct
setting "$SECRET"; sleep 12
$T/bin/xffproxy -listen 127.0.0.1:18081 -to http://$SRV:8080 -client $FAKE -secret "$SECRET" >/dev/null 2>&1 & PP=$!
mk 3 14902 127.0.0.1 18081 ""; $X run -c x14902.json >/dev/null 2>&1 & XP=$!
mk 1 14903 "" "" ""; $X run -c x14903.json >/dev/null 2>&1 & BP=$!; sleep 2
dl 14903 19999999 > xb.out & BC=$!
cut_case "B trusted proxy" 14902 $XP
wait $BC; echo "  bystander tuser1 (direct) during B: $(cat xb.out) (want 20000000 0 206)"
kill $XP $PP; wait $XP $PP 2>/dev/null
# C) proxy without the secret header: the forged address must be ignored
$T/bin/xffproxy -listen 127.0.0.1:18081 -to http://$SRV:8080 -client $FAKE >/dev/null 2>&1 & PP=$!
mk 3 14904 127.0.0.1 18081 ""; $X run -c x14904.json >/dev/null 2>&1 & XP=$!; sleep 2
dl 14904 9999999 > xc2.out & C=$!; sleep 6; echo "C proxy without the secret header:  panel saw tuser3 from [$(seen_ips)] (must not be $FAKE)"; wait $C
