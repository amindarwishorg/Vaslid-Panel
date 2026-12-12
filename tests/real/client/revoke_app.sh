#!/usr/bin/env bash
# revoke_app.sh ACTION : W-48. The release app (com.vaslid.vpn) is connected as lease2 through node 1.
# ACTION = disable | revoke | logout | net (airplane mode 10 s). Measures apart: data plane (on-device probe
# through the VPN to the observer, which answers the source address), the node's kick, and the app UI.
# Prints no secrets (the observer's answer is an address; the Mac's own address is shown as "direct").
set -u
A=$1; ADB=~/Library/Android/sdk/platform-tools/adb; S="-s emulator-5580"; OBS=104.16.185.241; NODEIP=91.107.244.174; UID_=52; DEV=${DEV:-6}
P=~/.vaslid-test/papi; out=~/.vaslid-test/revoke-$A-$(date +%H%M%S).log
$ADB $S shell "rm -f /data/local/tmp/probe.log; nohup sh -c 'i=0; while [ \$i -lt 400 ]; do t=\$(date +%s.%N | cut -c1-14); r=\$(printf \"GET / HTTP/1.0\r\nHost: icanhazip.com\r\n\r\n\" | nc -w 2 $OBS 80 2>/dev/null | tail -1); echo \"\$t \${r:-FAIL}\"; i=\$((i+1)); sleep 0.5; done > /data/local/tmp/probe.log' >/dev/null 2>&1 &"
sleep 4
ui() { $ADB $S exec-out uiautomator dump /dev/tty 2>/dev/null | python3 -I ~/.vaslid-test/uistate.py; }
pre=$($ADB $S shell tail -3 /data/local/tmp/probe.log | awk '{print $2}' | sort -u | tr '\n' ' ')
[ "$pre" = "$NODEIP " ] || { echo "ABORT: not connected through node 1 before the action (probe: $(echo "$pre" | sed "s/$NODEIP/node/; s/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/direct/g"))"; $ADB $S shell pkill -f probe.log; exit 1; }
echo "before: ui=$(ui) probe=$($ADB $S shell tail -1 /data/local/tmp/probe.log | awk '{print $2}' | sed "s/$NODEIP/node/")"
t0=$(python3 -c 'import time; print("%.2f"%time.time())')
case $A in
  disable) $P POST /users/$UID_/status '{"status":"disabled"}' >/dev/null ;;
  enable)  $P POST /users/$UID_/status '{"status":"active"}' >/dev/null ;;
  revoke|logout) $P POST /app/devices/$DEV/$A '' >/dev/null ;;
  net) $ADB $S shell cmd connectivity airplane-mode enable; sleep 10; $ADB $S shell cmd connectivity airplane-mode disable ;;
esac
echo "t0 $t0 action $A" > $out
last=""; end=$(( $(date +%s) + ${WAIT:-100} ))
while [ $(date +%s) -lt $end ]; do s=$(ui); [ "$s" != "$last" ] && { echo "ui $(python3 -c 'import time; print("%.2f"%time.time())') $s" >> $out; last=$s; }; sleep 0.5; done
$ADB $S shell cat /data/local/tmp/probe.log | sed "s/$NODEIP/node/; s/ [0-9.]*\.[0-9]*$/ direct/" > $out.probe
since=$(date -u -r ${t0%.*} '+%Y-%m-%d %H:%M:%S')
~/.vaslid-test/vt node "journalctl -u vaslid-agent --since '$since' -o short-unix --no-pager | grep -E 'kick user=$UID_|lease.*$UID_|users=\[$UID_\]' | head -3" | awk '{print "node", $1, substr($0, index($0,"msg="), 60)}' >> $out
python3 -I - "$out" <<'PY'
import sys
out=sys.argv[1]; L=open(out).read().split("\n"); t0=float(L[0].split()[1])
pr=[l.split() for l in open(out+".probe") if l.strip()]
after=[(float(a),b) for a,b in pr if float(a)>=t0]
before=[b for a,b in pr if float(a)<t0]
cut=next((a for a,b in after if b!="node"),None)
back=None
if cut: back=next((a for a,b in after if a>cut and b=="node"),None)
leak=sorted(set(b for a,b in after if b not in ("node","FAIL")))
print("before t0 probes:", {k:before.count(k) for k in set(before)})
print("data plane: first non-VPN result %+.1f s" % (cut-t0) if cut else "data plane: never cut in window", "| VPN traffic again %+.1f s" % (back-t0) if back else "")
print("leak (answered from another address after t0):", leak or "none")
for l in L[1:]:
    p=l.split()
    if p and p[0] in ("ui","node"): print("%s %+.1f s %s" % (p[0], float(p[1])-t0, " ".join(p[2:])))
PY
