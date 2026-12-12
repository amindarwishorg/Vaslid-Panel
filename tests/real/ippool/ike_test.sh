#!/usr/bin/env bash
# ike_test.sh NAME SUB HOSTID ADDR : IKEv2 (PSK + EAP) to ADDR, only the echo test ports through the tunnel

# XFER="DOWN UP" (bytes): after the probes, download DOWN and upload UP
# bytes through the same path (observer GET /bytes, POST /sink) and print
# what the observer saw: used by the accounting tests.
# REVOKE=UID (API key in /root/.vt-apikey, test panel): a 2 MB/s download
# runs; after 6 s the user is disabled through the panel API; prints how
# long the transfer still ran after the disable returned, then re-enables.
revoke() { # curl options for the path...
  [ -n "${REVOKE:-}" ] || return 0
  local k t0 t1 n
  k=$(cat /root/.vt-apikey)
  # a cut tunnel drops packets silently (no reset): curl stops after 2 s
  # without data and the 2 s are subtracted (resolution about 1 s)
  ( ${RVRUN:-} curl -s --max-time 120 --speed-limit 1000 --speed-time 2 --limit-rate 2M "$@" -o /dev/null "http://$ECHO:18080/bytes?n=200000000"; rc=$?; t=$(date +%s.%N); [ $rc = 28 ] && t=$(echo "$t - 2" | bc); echo $t > /tmp/vt-rv.end ) &
  sleep 6
  curl -s -o /dev/null -H "Authorization: Bearer $k" -H 'Content-Type: application/json' -X POST --data '{"status":"disabled"}' "https://${PANEL_HOST:-paneltest.vaslid.com}/api/users/$REVOKE/status"
  t0=$(date +%s.%N)
  wait
  t1=$(cat /tmp/vt-rv.end); rm -f /tmp/vt-rv.end
  printf '   REVOKE cut %.2f s after the disable returned\n' "$(echo "$t1 - $t0" | bc)"
  curl -s -o /dev/null -H "Authorization: Bearer $k" -H 'Content-Type: application/json' -X POST --data '{"status":"active"}' "https://${PANEL_HOST:-paneltest.vaslid.com}/api/users/$REVOKE/status"
}

xfer() { # curl options for the path...
  [ -n "${XFER:-}" ] || return 0
  set -- "$@"; local d=${XFER% *} u=${XFER#* } got sent
  local gt st
  read -r got gt < <(curl -s --max-time 300 "$@" -o /dev/null -w '%{size_download} %{time_total}' "http://$ECHO:18080/bytes?n=$d")
  head -c "$u" /dev/urandom > /tmp/vt-up.bin
  read -r sent st < <(curl -s --max-time 300 "$@" -X POST --data-binary @/tmp/vt-up.bin -w ' %{time_total}' "http://$ECHO:18080/sink" | tr -s '\n' ' '); rm -f /tmp/vt-up.bin
  printf '   XFER down=%s up=%s\n' "${got:-0}" "${sent:-0}"
  # rates: the download as received, the upload as acknowledged by the observer (full body read)
  python3 -I -c 'import sys; f=lambda b,t: float(b or 0)*8/max(float(t or 0),0.001)/1e6; print("   XFERT down %.2f Mbit/s (%s s) up %.2f Mbit/s (%s s)" % (f(sys.argv[1],sys.argv[2]), sys.argv[2], f(sys.argv[3],sys.argv[4]), sys.argv[4]))' "${got:-0}" "${gt:-0}" "${sent:-0}" "${st:-0}"
}
n=$1 sub=$2 hid=$3 addr=$4; ECHO=${ECHO:?set ECHO to an observer host that is not the node under test (finding 106: tunnel clients cannot reach the node itself)}; umask 077
prof=$(curl -fsS "$sub/file/$hid/mobileconfig" 2>/dev/null)
read -r user pw psk rid < <(printf '%s' "$prof" | python3 -c "
import plistlib,sys,base64
p=plistlib.loads(sys.stdin.buffer.read())
i=[x['IKEv2'] for x in p['PayloadContent'] if x.get('IKEv2')][0]
ca=[x['PayloadContent'] for x in p['PayloadContent'] if x.get('PayloadType')=='com.apple.security.root']
if ca: open('/etc/swanctl/x509ca/vt-ike-ca.der','wb').write(ca[0])
print(i.get('AuthName',''), i.get('AuthPassword',''), i.get('SharedSecret','') or '-', i.get('RemoteIdentifier',''))" 2>/dev/null)
# certificate mode (no SharedSecret): the node proves itself with its
# certificate, trusted through the CA of the profile (as iOS does)
remote_auth="psk"; [ "$psk" = "-" ] && remote_auth="pubkey"
if [ -z "$user" ]; then printf '%-8s IKEv2 -> %-24s no profile (host not in subscription)\n' "$n" "$addr"; exit 0; fi
cat > /etc/swanctl/conf.d/vt-ike.conf <<CONF
connections { vtike { version = 2
  remote_addrs = $addr
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          eap_id = $user }
  remote { auth = $remote_auth
           id = $rid }
  children { vtike { remote_ts = $ECHO/32[tcp/18080],$ECHO/32[udp/18054]
                     start_action = none } } } }
secrets { eap-vt { id = $user
                   secret = "$pw" }
          ike-vt { id = $rid
                   secret = "$psk" } }
CONF
swanctl --load-all >/dev/null 2>&1
up=$(swanctl --initiate --child vtike --timeout 15 2>&1 | tail -1)
vip=$(swanctl --list-sas 2>/dev/null | grep -oE '\[10\.[0-9.]+\]' | head -1)
v=${vip//[\[\]]/}
tcp=""; udp=""
if [ -n "$v" ]; then
  tcp=$(curl -s --max-time 8 --interface "$v" http://$ECHO:18080/ | tr -d '\n')
  udp=$(python3 -c "import socket; u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('$v',0)); u.settimeout(5); u.sendto(b'x',('$ECHO',18054)); print(u.recvfrom(64)[0].decode().strip())" 2>/dev/null)
fi
printf '%-8s IKEv2 -> %-24s %s vip=%s TCP=%-15s UDP=%s\n' "$n" "$addr" "$(echo "$up" | grep -q successfully && echo up || echo DOWN)" "$vip" "${tcp:-FAIL}" "${udp:-FAIL}"
[ -n "$v" ] && xfer --interface "$v"
[ -n "$v" ] && revoke --interface "$v"
# HOLD=SECONDS: keep the session and probe the egress every 2 s (fail-closed
# tests: something is broken on the node meanwhile)
if [ -n "$v" ] && [ -n "${HOLD:-}" ]; then
  end=$(( $(date +%s) + HOLD ))
  while [ "$(date +%s)" -lt "$end" ]; do
    printf '   %s egress=%s\n' "$(date +%T)" "$(curl -s --max-time 2 --interface "$v" http://$ECHO:18080/ | tr -d '\n' || true)"
    sleep 2
  done
fi
swanctl --terminate --ike vtike --timeout 5 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt-ike.conf /etc/swanctl/x509ca/vt-ike-ca.der; swanctl --load-all >/dev/null 2>&1
