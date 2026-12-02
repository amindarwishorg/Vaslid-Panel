H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core; ECHO=91.107.244.174
vip=$1; bas=$2
run() { printf '%s\n' "$2" > /tmp/h.txt; timeout 25 $H run -c /tmp/h.txt --in-proxy-port 21980 >/dev/null 2>&1 & p=$!; for k in $(seq 1 30); do sleep 0.3; ss -ltn | grep -q ':21980 ' && break; done
  r=$(curl -s --max-time 8 -x socks5h://127.0.0.1:21980 https://api.ipify.org | tr -d '\n'); printf '%-58s -> %s\n' "$1" "${r:-REFUSED}"; kill $p; wait $p 2>/dev/null; }
V=$(curl -s -A HiddifyNext "$vip" | base64 -d); B=$(curl -s -A HiddifyNext "$bas" | base64 -d)
echo "$V" | grep -E '^(vless|vmess|trojan|ss|hysteria2)' | while read -r l; do run "u_vip $(printf '%s' "$l" | sed 's/.*#//' | cut -c1-30)" "$l"; done
sec=$(echo "$B" | grep -m1 '^hysteria2://' | sed 's|hysteria2://\([^@]*\)@.*|\1|')
tro=$(echo "$V" | grep -m1 '^trojan://')
run "u_basic's own secret on the vip-only trojan inbound" "$(echo "$tro" | sed "s|trojan://[^@]*@|trojan://$sec@|")"
