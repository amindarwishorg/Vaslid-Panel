#!/usr/bin/env bash
# v120_tamper.sh : reads the subscription URLs of A, B, C (one per line) on
# stdin. §13 scenario on the AWS node: main -> A, IP2 -> B, IP3 -> {A,C},
# IP4 public, IP5 available. Every line must be REFUSED except baselines.
# Addresses of the test node (adapt): MAIN IP2 IP3 IP4 IP5.
MAIN=13.63.157.39 IP2=13.61.70.13 IP3=13.63.243.249 IP4=51.20.221.254 IP5=86.112.0.33
H=/opt/vaslid-test/hiddify/hiddify-core-linux-amd64/hiddify-core; ECHO=${ECHO:?set ECHO to an observer host that is not the node under test (finding 106: tunnel clients cannot reach the node itself)}
read -r SA; read -r SB; read -r SC
get() { curl -s -A HiddifyNext "$1" | base64 -d; }
run() { # NAME LINK
  [ -n "$2" ] || { printf '%-70s -> (no link)\n' "$1"; return; }
  printf '%s\n' "$2" > /tmp/t.txt; timeout 25 $H run -c /tmp/t.txt --in-proxy-port 21950 >/tmp/t.log 2>&1 & local p=$!
  for k in $(seq 1 30); do sleep 0.3; ss -ltn | grep -q ':21950 ' && break; done
  local r; r=$(curl -s --max-time 8 -x socks5h://127.0.0.1:21950 http://$ECHO:18080/ | tr -d '\n')
  printf '%-70s -> %s\n' "$1" "${r:-REFUSED}"; kill $p 2>/dev/null; wait $p 2>/dev/null; }
A=$(get "$SA"); B=$(get "$SB"); C=$(get "$SC")
uuid() { sed 's|vless://\([^@]*\)@.*|\1|'; }
a_main=$(echo "$A" | grep -m1 '%C2%B7%20aws-vless-reality$'); a_ip3=$(echo "$A" | grep -m1 '%C2%B7%20ip3-reality')
b_ip4=$(echo "$B" | grep -m1 '%C2%B7%20ip4-reality'); b_ip2=$(echo "$B" | grep -m1 '%C2%B7%20ip2-reality')
bu=$(echo "$b_ip2" | uuid); cu=$(echo "$C" | grep -m1 '%C2%B7%20ip3-reality' | uuid)
run "baseline A main core (main)" "$a_main"
run "baseline B public ip4 core" "$b_ip4"
run "C's UUID on the main core (main dedicated to A)" "$(echo "$a_main" | sed "s|vless://[^@]*@|vless://$cu@|")"
run "B's UUID on the main core" "$(echo "$a_main" | sed "s|vless://[^@]*@|vless://$bu@|")"
run "B's UUID on ip3's core (selected A,C)" "$(echo "$a_ip3" | sed "s|vless://[^@]*@|vless://$bu@|")"
run "C's UUID on ip2's core (dedicated B)" "$(echo "$b_ip2" | sed "s|vless://[^@]*@|vless://$cu@|")"
run "A's main link dialled at ip2's address" "$(echo "$a_main" | sed "s|@[^:]*:|@$IP2:|")"
run "A's main link dialled at ip5 (available)" "$(echo "$a_main" | sed "s|@[^:]*:|@$IP5:|")"
run "B's ip4 link dialled at ip3's address" "$(echo "$b_ip4" | sed "s|@[^:]*:|@$IP3:|")"
run "B's ip4 link dialled at the main address" "$(echo "$b_ip4" | sed "s|@[^:]*:|@$MAIN:|")"
run "A's ip3 link dialled at ip5 (available)" "$(echo "$a_ip3" | sed "s|@[^:]*:|@$IP5:|")"
