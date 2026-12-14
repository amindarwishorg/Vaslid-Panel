#!/bin/bash
# ipcheck.sh USER TARGET_IP [DOMAIN] — real traffic through every Xray
# config and Hysteria2 link of USER whose server is TARGET_IP or DOMAIN
# (a hot-added IP). Per config: exit IP (must be TARGET_IP), 8 MB upload
# counted by the receiver (vt-echo /sink on $OBS:18080), 20 MB download,
# HTTPS POST. TLS is verified by the client (no allowInsecure): a
# self-signed certificate fails the config. Credentials never printed.
# Through a relay tunnel: TARGET_IP = the relay ingress, PORTS=p1,p2,... the
# tunnel's ingress ports, EXIT = the exit IP the traffic must leave from.
set -u
U=$1; IP=$2; D=${3:-}; EXIT=${EXIT:-$IP}; PORTS=${PORTS:-}; T=/root/vt; X=$T/bin/xray; H=$T/bin/hysteria
OBS=${OBS:-91.107.254.132}
S=$(cat $T/.sub-$U); W=$(mktemp -d); trap 'rm -rf $W; kill $(jobs -p) 2>/dev/null' EXIT
cd $W; curl -fsS -A v2rayNG/1.9 "$S/json" -o all.json || { echo "sub fetch failed"; exit 1; }
python3 -I - "$IP" "$D" "$PORTS" <<'PY'
import json,sys
ip,d,ports=sys.argv[1],sys.argv[2],[int(p) for p in sys.argv[3].split(',') if p]
c=json.load(open('all.json')); n=0
def port_of(o):
    st=o.get('settings',{})
    for k in ('vnext','servers'):
        if st.get(k): return st[k][0].get('port')
    return st.get('port')
for i,x in enumerate(c):
    ob=x.get('outbounds',[])[:1]; s=json.dumps(ob)
    if ports and (not ob or port_of(ob[0]) not in ports): continue
    if ('"%s"'%ip) in s or (d and ('"%s"'%d) in s):
        x['inbounds']=[{'listen':'127.0.0.1','port':15000+n,'protocol':'socks','settings':{'udp':True}}]
        x.pop('log',None); json.dump(x,open('c%d.json'%n,'w')); open('c%d.name'%n,'w').write(x.get('remarks','?')); n+=1
open('n','w').write(str(n))
PY
n=$(cat n); echo "xray configs for $IP${D:+ / $D}: $n"
check() { # socks-port name
  local p=$1 nm=$2 ex up dl po
  ex=$(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:$p https://icanhazip.com)
  r0=$(curl -s --max-time 5 http://$OBS:18080/sinkstat 2>/dev/null)
  up=$(head -c 8388608 /dev/zero | curl -s --max-time 60 -x socks5h://127.0.0.1:$p -X POST --data-binary @- -o /dev/null -w '%{http_code}/%{size_upload}' http://$OBS:18080/sink)
  dl=$(curl -s --max-time 60 -x socks5h://127.0.0.1:$p -o /dev/null -w '%{size_download}' "http://$OBS:18080/bytes?n=20971520")
  # POST target: Cloudflare (never an AWS-hosted service, owner order 2026-12-14)
  po=$(head -c 65536 /dev/urandom | curl -s --max-time 30 -x socks5h://127.0.0.1:$p -X POST --data-binary @- -o /dev/null -w '%{http_code}' https://speed.cloudflare.com/__up)
  v=FAIL; [ "$ex" = "$EXIT" ] && [ "${up%%/*}" = 200 ] && [ "$dl" = 20971520 ] && [ "$po" = 200 ] && v=PASS
  printf '%-4s %-48s exit=%s up=%s down=%s post=%s\n' "$v" "$nm" "${ex:-none}" "$up" "$dl" "$po"
}
for i in $(seq 0 $((n-1))); do
  $X run -c c$i.json >x$i.log 2>&1 & p=$!; sleep 1.5
  check $((15000+i)) "$(cat c$i.name)"; kill $p 2>/dev/null; wait $p 2>/dev/null
done
curl -fsS -A v2rayNG/1.9 "$S" | base64 -d > links.txt 2>/dev/null
PRE='[0-9]+'; [ -n "$PORTS" ] && PRE="(${PORTS//,/|})"
grep '^hysteria2://' links.txt | grep -E "@($IP|${D:-none}):$PRE[^0-9]" | while read -r L; do
  printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:15900\n' "${L%%#*}" > h.yaml; chmod 600 h.yaml
  $H client -c h.yaml >h.log 2>&1 & p=$!; sleep 3
  check 15900 "hysteria2 $(echo "$L" | grep -o 'sni=[^&#]*')$(echo "$L" | grep -q insecure && echo ' INSECURE')"; kill $p 2>/dev/null; wait $p 2>/dev/null
done
