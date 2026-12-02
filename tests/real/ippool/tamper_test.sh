#!/usr/bin/env bash
# tamper_test.sh SUB_A SUB_B SUB_SHARED : try to use another owner's dedicated IP
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core; ECHO=91.107.244.174
get() { curl -s -A HiddifyNext "$1" | base64 -d; }
run() { # NAME LINK
  printf '%s\n' "$2" > /tmp/t.txt; timeout 25 $H run -c /tmp/t.txt --in-proxy-port 21950 >/tmp/t.log 2>&1 & local p=$!
  for k in $(seq 1 30); do sleep 0.3; ss -ltn | grep -q ':21950 ' && break; done
  local r=$(curl -s --max-time 8 -x socks5h://127.0.0.1:21950 http://$ECHO:18080/ | tr -d '\n')
  printf '%-62s -> %s\n' "$1" "${r:-REFUSED}"; kill $p 2>/dev/null; wait $p 2>/dev/null; }
A=$(get "$1"); B=$(get "$2"); S=$(get "$3")
a_shared=$(echo "$A" | grep -m1 'shared-reality'); s_shared=$(echo "$S" | grep -m1 'shared-reality')
a_ip1=$(echo "$A" | grep -m1 'ip1-reality'); b_uuid=$(echo "$B" | grep -m1 'ip2-reality' | sed 's|vless://\([^@]*\)@.*|\1|')
run "A: own shared link, dialing the primary address (baseline)" "$a_shared"
run "A: own shared link re-pointed to IP-B address (13.63.32.110:8443)" "$(echo "$a_shared" | sed 's|@[^:]*:8443|@13.63.32.110:8443|')"
run "shared user: shared link re-pointed to IP-A address" "$(echo "$s_shared" | sed 's|@[^:]*:8443|@51.20.171.160:8443|')"
run "B: B's UUID on A's dedicated core (ip1-reality, IP-A)" "$(echo "$a_ip1" | sed "s|vless://[^@]*@|vless://$b_uuid@|")"
run "B: B's UUID on A's dedicated core via the primary address :443" "$(echo "$a_ip1" | sed "s|vless://[^@]*@[^:]*:|vless://$b_uuid@13.62.128.241:|")"
run "A: own dedicated link (ip1-reality) baseline" "$a_ip1"
