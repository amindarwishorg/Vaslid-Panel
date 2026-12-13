#!/bin/bash
# acct.sh USER UID : accounting matrix. Each step moves a known payload (8 MB up + 20 MB down
# against vt-echo) through one path; prints the panel's charge for that step per node/protocol
# (usage_daily deltas) and the change of used_bytes. Runs on the panel host (/root/vt).
set -u
U=$1 ID=$2; T=/root/vt; cd $T
snap() { python3 -I $T/usage2.py $ID; }
delta() { python3 -I - "$1" "$2" <<'PY'
import json,sys
a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2])
d={}
for k,v in b["rows"].items():
    o=a["rows"].get(k,[0,0]); du,dd=v[0]-o[0],v[1]-o[1]
    if du or dd: d[k]="up %.2f MB down %.2f MB" % (du/1e6, dd/1e6)
print("  charged:", d or "nothing", "| used_bytes +%.2f MB" % ((b["used"]-a["used"])/1e6))
PY
}
step() { local name=$1; shift; local s0=$(snap); echo "== $name"; "$@" 2>&1 | grep -E "PASS|FAIL|upload|download|exit" | sed 's/^/  /' | head -4; sleep 12; delta "$s0" "$(snap)"; }
step "xray Hetzner REALITY" bash $T/speed1.sh $U nodetest.vaslid.com 2083
step "xray AWS REALITY" bash $T/speed1.sh $U node.californiatest.vaslid.com 2083
step "wireguard via relay" bash $T/tunwg.sh $U tun.vaslid.com
step "ikev2 via relay" bash $T/tunipsec.sh $U tun.vaslid.com ikev2
step "ikev2 Hetzner direct" bash $T/tunipsec.sh $U nodetest.vaslid.com ikev2
