#!/usr/bin/env bash
# ike_test.sh NAME SUB HOSTID ADDR : IKEv2 (PSK + EAP) to ADDR, only the echo test ports through the tunnel

# XFER="DOWN UP" (bytes): after the probes, download DOWN and upload UP
# bytes through the same path (observer GET /bytes, POST /sink) and print
# what the observer saw: used by the accounting tests.
xfer() { # curl options for the path...
  [ -n "${XFER:-}" ] || return 0
  set -- "$@"; local d=${XFER% *} u=${XFER#* } got sent
  got=$(curl -s --max-time 300 "$@" -o /dev/null -w '%{size_download}' "http://$ECHO:18080/bytes?n=$d")
  head -c "$u" /dev/urandom > /tmp/vt-up.bin
  sent=$(curl -s --max-time 300 "$@" -X POST --data-binary @/tmp/vt-up.bin "http://$ECHO:18080/sink" | tr -d '\n'); rm -f /tmp/vt-up.bin
  printf '   XFER down=%s up=%s\n' "${got:-0}" "${sent:-0}"
}
n=$1 sub=$2 hid=$3 addr=$4; ECHO=${ECHO:-91.107.244.174}; umask 077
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
swanctl --terminate --ike vtike --timeout 5 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt-ike.conf /etc/swanctl/x509ca/vt-ike-ca.der; swanctl --load-all >/dev/null 2>&1
