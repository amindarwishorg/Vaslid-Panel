#!/bin/bash
# Two users behind one IP (this host): tuser1 and tuser3 download through
# node N over xray (vmess-ws) at the same time; tuser3 is disabled. tuser3's
# connection must be closed by the node, tuser1's download must continue to
# the end without a reset (the cut is per connection, not per source IP).
# usage: shared_ip_test.sh n2|n4
T=/root/vaslid-tests; X=$T/bin/xray; V=/root/.vt/vapi.py; N=${1:-n2}
TH=fsn1-speed.hetzner.com; RES="--resolve $TH:443:78.46.170.2"
case $N in n2) SIP=91.107.240.43;; n4) SIP=91.107.174.89;; *) echo "usage: $0 n2|n4"; exit 1;; esac
cd $T/m; umask 077
status() { $V POST /api/users/3/status "{\"status\":\"$1\"}" >/dev/null; }
mk() { # USER PORT
  curl -fsS -A v2rayNG/1.9 "$(cat $T/.sub$1)/json" -o s$1.json
  python3 -c "
import json; cs=json.load(open('s$1.json'))
c=[c for c in cs if c['remarks']=='tuser$1 vmess-ws $N'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':$2,'protocol':'socks'}]
json.dump(c,open('s$2.json','w'))"
}
status active; sleep 8
mk 1 14601; mk 3 14603
$X run -c s14601.json >/dev/null 2>&1 & P1=$!
$X run -c s14603.json >/dev/null 2>&1 & P3=$!
trap 'kill $P1 $P3 2>/dev/null; status active' EXIT
sleep 2
# tuser1: 20 MB at 2 MB/s (~10 s); tuser3: long download
# tuser1 uses another speed server (a 429/403 page from a busy server once
# looked like a failed control transfer); the HTTP status is checked
curl -s -x socks5h://127.0.0.1:14601 -r 0-19999999 --limit-rate 2M --max-time 60 -o /dev/null -w "%{size_download} %{exitcode} %{http_code}" https://nbg1-speed.hetzner.com/1GB.bin > s1.out &
C1=$!
curl -s -x socks5h://127.0.0.1:14603 $RES -r 0-199999999 --limit-rate 2M --max-time 60 -o /dev/null -w "%{size_download} %{exitcode}" https://$TH/1GB.bin > s3.out &
C3=$!
sleep 3
# the tunnel connections of each xray client process to the node
conns() { ss -tnpH state established dst $SIP 2>/dev/null | grep -c "pid=$1,"; }
a1=$(conns $P1); a3=$(conns $P3)
echo "before: tuser1 $a1 connection(s), tuser3 $a3 connection(s), both from this host's address"
t0=$(date +%s.%N); status disabled
cut=""; for i in $(seq 1 200); do [ "$(conns $P3)" -lt "$a3" ] && { cut=$(date +%s.%N); break; }; sleep 0.1; done
b1=$(conns $P1)
wait $C1; r1=$(cat s1.out); wait $C3; r3=$(cat s3.out)
python3 -c "
c='$cut'; print('tuser3 (disabled): node closed its connection %s after the disable; curl: bytes %s exit %s' % (('%.2f s' % (float(c)-$t0)) if c else 'NOT within 20 s', *'$r3'.split()))
r1='$r1'.split()
print('tuser1 (same IP, still active): %s connection(s) right after the cut (before: $a1); download: bytes %s exit %s http %s' % ('$b1', *r1))
if int('$a1') < 1 or r1[2] != '206':
    print('RESULT: INVALID (the control download of tuser1 was not running before the cut; not a statement about the cut)')
else:
    ok = c != '' and r1[:2] == ['20000000','0'] and int('$b1') >= int('$a1')
    print('RESULT:', 'PASS (only the disabled user was cut)' if ok else 'FAIL')"
