#!/usr/bin/env bash
# load_test.sh: "NAME SUB" lines on stdin -> concurrent 100 MB downloads, one xray client per user
X=/opt/vaslid-test/bin/xray; i=0; : > /tmp/ld.map
while read -r n s; do i=$((i+1)); port=$((22000+i))
  curl -fsS -A v2rayNG/1.9 "$s/json" -o /tmp/ld$i.sub
  python3 - "$i" "$port" "$n" <<'PY'
import json,sys
i,port,n=sys.argv[1],int(sys.argv[2]),sys.argv[3]
cs=json.load(open(f'/tmp/ld{i}.sub'))
want='shared-reality' if n=='ip_a' else None
c=[c for c in cs if (want and want in c['remarks']) or (not want and ('-reality' in c['remarks'] and 'AWS' in c['remarks']))][0]
c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'udp':True}}]
c.pop('routing',None); json.dump(c,open(f'/tmp/ld{i}.json','w'))
PY
  (timeout 150 $X run -c /tmp/ld$i.json </dev/null >/dev/null 2>&1 &)
  echo "$n $port" >> /tmp/ld.map; done
sleep 3; t0=$(date +%s.%N)
while read -r n port; do (r=$(curl -s -x socks5h://127.0.0.1:$port --max-time 90 -o /dev/null -w '%{size_download} %{speed_download}' -r 0-99999999 https://fsn1-speed.hetzner.com/1GB.bin); e=$(curl -s --max-time 8 -x socks5h://127.0.0.1:$port http://91.107.244.174:18080/); printf '%-8s bytes=%s B/s=%s egress-after=%s\n' "$n" ${r% *} ${r#* } "$e") & done < /tmp/ld.map
wait; echo "wall $(python3 -c "import time; print(round(time.time()-$t0,1))") s"; pkill -f 'xray run -c /tmp/ld'; rm -f /tmp/ld*.json /tmp/ld*.sub /tmp/ld.map
