#!/bin/bash
# Load: N users with a data limit (leases on both nodes) and a device limit.
# Measures bulk create, node sync, API latency, steady CPU/RAM; deletes them.
# usage: load_test.sh N
N=${1:-5000}; V=/root/.vt/vapi.py
# HOLD=1: keep the users (to run other tests under load); delete with HOLD=0 later
synced() { $V GET /api/nodes | python3 -c "import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d['nodes']; print(all(n.get('applied_revision')==n.get('desired_revision') and n['status']=='online' for n in d))"; }
t0=$(date +%s.%N)
for start in $(seq 1 1000 $N); do
  c=$(( N - start + 1 )); [ $c -gt 1000 ] && c=1000
  $V POST /api/users/bulk "{\"prefix\":\"load\",\"count\":$c,\"start_from\":$start,\"data_limit_gb\":5,\"group_ids\":[],\"device_limit\":2,\"speed_limit_mbps\":0,\"on_hold\":false,\"note\":\"load\"}" >/dev/null || echo "bulk failed at $start"
done
t1=$(date +%s.%N); echo "created $N users in $(echo "$t1 - $t0" | bc | cut -c1-5) s"
for i in $(seq 1 120); do [ "$(synced)" = True ] && [ $i -gt 1 ] && break; sleep 2; done
echo "both nodes in sync $(echo "$(date +%s.%N) - $t1" | bc | cut -c1-5) s after the last bulk call"
cred() { python3 -c "import json; s=json.load(open('/root/.vt/session.json')); print('; '.join('%s=%s'%kv for kv in s['cookies'].items()))"; }
$V GET /api/auth/me >/dev/null; CK=$(cred)
lat() { for i in $(seq 1 20); do curl -s -o /dev/null -w "%{time_total}\n" -H "Cookie: $CK" "https://p.vaslid.com$1"; done | sort -n | awk '{a[NR]=$1} END {printf "median %.0f ms, max %.0f ms", a[int(NR/2)+1]*1000, a[NR]*1000}'; }
echo "API GET /api/users?per_page=50: $(lat '/api/users?per_page=50')"
echo "API GET /api/users?search=load4999: $(lat '/api/users?search=load4999')"
echo "API GET /api/dashboard: $(lat /api/dashboard)"
echo "API GET /api/nodes: $(lat /api/nodes)"
python3 - <<'P'
import os,time
def t(n):
    s=0
    for p in os.listdir('/proc'):
        if p.isdigit():
            try:
                if open('/proc/%s/comm'%p).read().strip()==n:
                    f=open('/proc/%s/stat'%p).read().split(')')[1].split(); s+=int(f[11])+int(f[12])
            except Exception: pass
    return s/os.sysconf('SC_CLK_TCK')
def rss(n):
    for p in os.listdir('/proc'):
        if p.isdigit():
            try:
                if open('/proc/%s/comm'%p).read().strip()==n:
                    for l in open('/proc/%s/status'%p):
                        if l.startswith('VmRSS'): return int(l.split()[1])//1024
            except Exception: pass
a=t('vaslid-panel'); time.sleep(60); print("panel steady: CPU %.1f%% of one core, RSS %d MB" % ((t('vaslid-panel')-a)/60*100, rss('vaslid-panel')))
P
echo "db: $(du -sh /var/lib/vaslid/vaslid.db* | awk '{print $1}' | tr '\n' ' ')"
# remove the load users again unless HOLD=1 (a leftover run distorted the next tests)
[ "${HOLD:-0}" = 1 ] && { echo "load users kept (HOLD=1)"; exit 0; }
t2=$(date +%s.%N)
$V POST /api/users/actions '{"all":true,"filter":{"search":"load"},"action":"delete"}' >/dev/null
for i in $(seq 1 90); do [ "$(synced)" = True ] && [ $i -gt 1 ] && break; sleep 2; done
echo "load users deleted; nodes in sync after $(echo "$(date +%s.%N) - $t2" | bc | cut -c1-5) s"
# remove the load users again (they must not leak into later tests)
t2=$(date +%s.%N)
$V POST /api/users/actions '{"all":true,"filter":{"search":"load"},"action":"delete"}' >/dev/null
for i in $(seq 1 90); do [ "$(synced)" = True ] && [ $i -gt 1 ] && break; sleep 2; done
echo "deleted again, nodes in sync after $(echo "$(date +%s.%N) - $t2" | bc | cut -c1-5) s"
