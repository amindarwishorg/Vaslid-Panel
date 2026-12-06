#!/usr/bin/env bash
# fm.sh FAULT LIMIT_MIB [BYTES RATE] : W-12 failure matrix, one run on the Hetzner node (REALITY).
# FAULT: none | kill9 | restart | panel | partition. LIMIT_MIB 0 = unlimited (accounting accuracy).
# A paced download runs; the fault comes 10 s in; prints client bytes, charged bytes, status.
# Test user fm1 (created if missing). Test hosts only (vt).
P=${PAPI:-~/.vaslid-test/papi}; V=${VT:-~/.vaslid-test/vt}; fault=$1 lim=$2 n=${3:-150000000} rate=${4:-5000000}; ECHO=91.107.246.197
uid=$($P GET "/users?search=fm1" | python3 -I -c 'import json,sys; print(next((x["id"] for x in json.load(sys.stdin)["users"] if x["username"]=="fm1"),""))')
if [ -z "$uid" ]; then uid=$($P POST /users '{"username":"fm1","data_limit_gb":0,"note":"W-12 failure matrix test user"}' | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("user",d)["id"])'); fi
gb=$(python3 -c "print($lim/1024)")
$P PUT /users/$uid "{\"username\":\"fm1\",\"data_limit_gb\":$gb,\"note\":\"W-12 failure matrix test user\"}" >/dev/null
$P POST /users/$uid/reset-usage >/dev/null; $P POST /users/$uid/status '{"status":"active"}' >/dev/null
sleep 30
tok=$($P GET "/users?search=fm1" | python3 -I -c 'import json,sys; print(next(x["sub_token"] for x in json.load(sys.stdin)["users"] if x["username"]=="fm1"))')
used0=$($P GET /users/$uid | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("user",d)["used_bytes"])')
out=$(mktemp)
(printf 'https://paneltest.vaslid.com/sub/%s\n' "$tok" | $V panel "bash /opt/vaslid-test/fm_client.sh m-vless-tcp-reality $n $rate $ECHO" > "$out" 2>&1) &
cp=$!
sleep 18   # ~4 s start-up + ~14 s of transfer
case $fault in
  kill9)     $V node "systemctl kill -s KILL vaslid-agent" >/dev/null 2>&1 ;;
  restart)   $V node "systemctl restart vaslid-agent" >/dev/null 2>&1 ;;
  panel)     $V panel "systemctl restart vaslid-panel" >/dev/null 2>&1 ;;
  partition) $V node "systemd-run --on-active=30 --unit vt-unpart iptables -D INPUT -s 91.107.244.251 -p tcp --dport 62050 -j DROP >/dev/null 2>&1; iptables -I INPUT -s 91.107.244.251 -p tcp --dport 62050 -j DROP" >/dev/null 2>&1 ;;
esac
echo "fault $fault at $(date -u +%T)"
wait $cp
[ "$fault" = panel ] && sleep 10 && $P login >/dev/null 2>&1
sleep 40
read used st < <($P GET /users/$uid | python3 -I -c 'import json,sys; d=json.load(sys.stdin); u=d.get("user",d); print(u["used_bytes"], u["status"])')
got=$(grep -o 'GOT [0-9]* [0-9.]* [0-9]*' "$out" | tail -1); rm -f "$out"
python3 -I - "$fault" "$lim" "$got" "$used0" "$used" "$st" <<'PY'
import sys
f,lim,got,u0,u1,st=sys.argv[1],int(sys.argv[2]),sys.argv[3].split(),int(sys.argv[4]),int(sys.argv[5]),sys.argv[6]
g=int(got[1]) if len(got)>1 else 0; secs=got[2] if len(got)>2 else '?'; rc=got[3] if len(got)>3 else '?'
c=u1-u0; mib=1048576
line=f"{f:9s} limit={lim:4d}MiB client={g/mib:8.2f}MiB charged={c/mib:8.2f}MiB charged-client={(c-g)/mib:+7.2f}MiB ({(100*(c-g)/g if g else 0):+.2f}%) secs={secs} rc={rc} status={st}"
if lim: line+=f" overshoot={(c-lim*mib)/mib:+.2f}MiB"
print(line)
PY
