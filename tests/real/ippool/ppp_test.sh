#!/usr/bin/env bash
# ppp_test.sh NAME PROTO(xauth|l2tp|pptp) ADDR ; reads "USER PW PSK" from stdin. Egress of the echo test ports only.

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
n=$1 P=$2 addr=$3; read -r USER PW PSK; ECHO=${ECHO:?set ECHO to an observer host that is not the node under test (finding 106: tunnel clients cannot reach the node itself)}; umask 077
srvip=$(getent ahostsv4 "$addr" | awk 'NR==1{print $1}')
probe() { # SRC -> "TCP=.. UDP=.."
  local tcp udp; tcp=$(curl -s --max-time 8 --interface "$1" http://$ECHO:18080/ | tr -d '\n')
  udp=$(python3 -c "import socket; u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('$1',0)); u.settimeout(5); u.sendto(b'x',('$ECHO',18054)); print(u.recvfrom(64)[0].decode().strip())" 2>/dev/null)
  printf 'TCP=%-15s UDP=%s' "${tcp:-FAIL}" "${udp:-FAIL}"; }
# a client daemon left by an interrupted earlier run shares UDP 1701 and
# keeps its old tunnel (real test: a new L2TP session landed on another
# dedicated IP's daemon and was refused): start clean, clean up on exit
pkill -x xl2tpd 2>/dev/null; pkill -x pptp 2>/dev/null
trap 'pkill -x xl2tpd 2>/dev/null; pkill -x pptp 2>/dev/null' EXIT
case $P in
xauth)
  cat > /etc/swanctl/conf.d/vt-x.conf <<CONF
connections { vtx { version = 1
  remote_addrs = $addr
  vips = 0.0.0.0
  proposals = aes256-sha256-modp2048,aes256-sha1-modp2048
  local { auth = psk }
  local-2 { auth = xauth
            xauth_id = $USER }
  remote { auth = psk }
  # IKEv1: one traffic selector per child, so the whole observer host (a
  # third machine, never the node or the management path)
  children { vtx { remote_ts = $ECHO/32
                   esp_proposals = aes256-sha256,aes256-sha1 } } } }
secrets { ike-vtx { secret = "$PSK" }
          xauth-vtx { id = $USER
                      secret = "$PW" } }
CONF
  swanctl --load-all >/dev/null 2>&1; swanctl --initiate --child vtx --timeout 15 >/dev/null 2>&1
  v=$(swanctl --list-sas 2>/dev/null | grep -oE '\[10\.[0-9.]+\]' | head -1 | tr -d '[]')
  printf '%-8s XAuth -> %-24s vip=%-11s %s\n' "$n" "$addr" "${v:-none}" "$( [ -n "$v" ] && probe $v || echo refused)"
  [ -n "$v" ] && xfer --interface "$v"
  [ -n "$v" ] && revoke --interface "$v"
  swanctl --terminate --ike vtx --timeout 5 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt-x.conf; swanctl --load-all >/dev/null 2>&1 ;;
l2tp|pptp)
  command -v xl2tpd >/dev/null && command -v pptp >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xl2tpd pptp-linux ppp >/dev/null 2>&1
  modprobe l2tp_ppp 2>/dev/null; before=$(ls /sys/class/net | grep ^ppp | sort)
  if [ $P = l2tp ]; then
    cat > /etc/swanctl/conf.d/vt-l.conf <<CONF
connections { vtl { version = 1
  remote_addrs = $addr
  proposals = aes256-sha1-modp2048,aes128-sha1-modp2048
  local { auth = psk }
  remote { auth = psk }
  children { vtl { mode = transport
                   local_ts = dynamic[udp/1701]
                   remote_ts = dynamic[udp/1701]
                   esp_proposals = aes256-sha1,aes128-sha1 } } } }
secrets { ike-vtl { secret = "$PSK" } }
CONF
    swanctl --load-all >/dev/null 2>&1; swanctl --initiate --child vtl --timeout 15 >/dev/null 2>&1
    mkdir -p /var/run/xl2tpd
    printf "[lac vt]\nlns = %s\npppoptfile = /etc/ppp/options.vt\nautodial = no\n" "$srvip" > /etc/xl2tpd/xl2tpd.vt.conf
    printf "name %s\npassword \"%s\"\nnoauth\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnodefaultroute\nnoipdefault\nmtu 1400\nmru 1400\n" "$USER" "$PW" > /etc/ppp/options.vt
    xl2tpd -c /etc/xl2tpd/xl2tpd.vt.conf -p /var/run/xl2tpd.vt.pid -C /var/run/xl2tpd/vt-control -D > /tmp/xl2tpd.log 2>&1 & XP=$!; sleep 2
    echo "c vt" > /var/run/xl2tpd/vt-control
  else
    printf "pty \"pptp %s --nolaunchpppd\"\nname %s\npassword \"%s\"\nremotename vaslid-pptp\nrequire-mppe-128\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnoauth\nnodefaultroute\nnoipdefault\nnodetach\n" "$srvip" "$USER" "$PW" > /etc/ppp/peers/vt-pptp
    pppd call vt-pptp > /tmp/pptp.log 2>&1 & PP=$!
  fi
  ifc=""; for i in $(seq 1 20); do for x in $(ls /sys/class/net | grep ^ppp); do echo "$before" | grep -qx "$x" || ifc=$x; done; [ -n "$ifc" ] && ip -4 addr show $ifc | grep -q inet && break; sleep 1; done
  v=$([ -n "$ifc" ] && ip -4 -o addr show $ifc | awk '{print $4}' | cut -d/ -f1)
  # only the echo test ports leave through ppp: policy route for packets sourced from the ppp address
  [ -n "$v" ] && { ip rule add from $v table 1777 priority 1777 2>/dev/null; ip route replace $ECHO/32 dev $ifc table 1777; }
  printf '%-8s %-5s -> %-24s ip=%-11s %s\n' "$n" "$P" "$addr" "${v:-none}" "$( [ -n "$v" ] && probe $v || echo refused)"
  # SELF="IP..." (finding 106): also route these addresses into the tunnel and probe them, the node side included
  if [ -n "$v" ] && [ -n "${SELF:-}" ]; then
    gw=$(ip -4 -o addr show $ifc | grep -o 'peer [0-9.]*' | cut -d' ' -f2)
    for t in $SELF; do ip route replace $t/32 dev $ifc table 1777; done
    echo "   ppp gateway (node side of the tunnel): ${gw:-?}"
    sp=$(dirname "$0")/selfprobe.py; [ -f "$sp" ] || sp=$(dirname "$0")/../client/selfprobe.py # flat copy on a test host, or the repo
    python3 -I "$sp" $v $ECHO $SELF $gw
  fi
  [ -n "$v" ] && xfer --interface "$v"
  [ -n "$v" ] && revoke --interface "$v"
  [ -n "$v" ] && { ip rule del from $v table 1777 2>/dev/null; ip route flush table 1777 2>/dev/null; }
  if [ $P = l2tp ]; then echo "d vt" > /var/run/xl2tpd/vt-control; sleep 1; kill $XP 2>/dev/null; swanctl --terminate --ike vtl --timeout 5 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt-l.conf /etc/xl2tpd/xl2tpd.vt.conf /etc/ppp/options.vt; swanctl --load-all >/dev/null 2>&1
  else kill $PP 2>/dev/null; rm -f /etc/ppp/peers/vt-pptp; fi
  sleep 2 ;;
esac
