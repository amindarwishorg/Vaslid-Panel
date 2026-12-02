#!/usr/bin/env bash
# load_test.sh : concurrent transfers, one Xray client per user (run on the test client host).
# stdin: "NAME SUB_URL REMARK_SUBSTRING" lines; env: D (bytes per user, default 200 MiB),
# U (upload bytes, default 0), ECHO (observer host), X (xray binary).
# Prints per user: bytes received, speed, egress address after the transfer; and the wall time.
X=${X:-/opt/vaslid-test/bin/xray}; D=${D:-209715200}; U=${U:-0}; ECHO=${ECHO:-91.107.243.97}
dir=$(mktemp -d); i=0; : > $dir/map
while read -r n s want; do
  [ -n "$n" ] || continue
  i=$((i+1)); port=$((22000+i))
  curl -fsS -A v2rayNG/1.9 "$s/json" -o $dir/sub$i.json || { echo "$n: no json subscription"; continue; }
  python3 - "$dir" "$i" "$port" "$want" <<'PY' || { echo "$n: no config matching $want"; continue; }
import json,sys
d,i,port,want=sys.argv[1],sys.argv[2],int(sys.argv[3]),sys.argv[4]
cs=json.load(open(f'{d}/sub{i}.json'))
c=[c for c in cs if want in c.get('remarks','')][0]
c['inbounds']=[{'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'udp':True}}]
c.pop('routing',None); c.pop('dns',None)
json.dump(c,open(f'{d}/c{i}.json','w'))
PY
  (timeout 600 $X run -c $dir/c$i.json </dev/null >/dev/null 2>&1 &)
  echo "$n $port" >> $dir/map
done
sleep 3; [ "$U" -gt 0 ] && head -c "$U" /dev/urandom > $dir/up.bin
t0=$(date +%s.%N)
while read -r n port; do
  (
    r=$(curl -s -x socks5h://127.0.0.1:$port --max-time 500 -o /dev/null -w '%{size_download} %{speed_download}' "http://$ECHO:18080/bytes?n=$D")
    up=0; [ "$U" -gt 0 ] && up=$(curl -s -x socks5h://127.0.0.1:$port --max-time 500 -X POST --data-binary @$dir/up.bin "http://$ECHO:18080/sink" | tr -d '\n')
    e=$(curl -s --max-time 8 -x socks5h://127.0.0.1:$port "http://$ECHO:18080/")
    printf '%-8s down=%-11s up=%-10s MB/s=%-7s egress=%s\n' "$n" "${r% *}" "$up" "$(python3 -c "print(round(${r#* }/1e6,1))")" "$e"
  ) &
done < $dir/map
wait
echo "wall $(python3 -c "import time; print(round(time.time()-$t0,1))") s"
pkill -f "xray run -c $dir/c" 2>/dev/null; rm -rf "$dir"
