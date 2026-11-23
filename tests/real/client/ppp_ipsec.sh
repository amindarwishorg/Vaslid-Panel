#!/bin/bash
# IKEv2 / IPsec XAuth / L2TP / PPTP tests against n3 for nuser1 (u1). usage: ppp_ipsec.sh ikev2|xauth|l2tp|pptp [MB]
T=/root/vt; P=$1; MB=${2:-10}; SRV=n3.vaslid.com; SRVIP=91.107.254.118
TIP=78.46.170.2; TH=fsn1-speed.hetzner.com
cred() { python3 -c "import json;print(json.load(open(\"$T/.creds.json\"))[\"$1\"][\"kv\"][\"$2\"])"; }
snap() { python3 $T/usage.py > $T/$1.json; }
get() { curl -4 -s -r 0-$(($1*1000000-1)) --resolve $TH:443:$TIP --max-time 25 -o /dev/null -w "%{size_download} B in %{time_total} s" https://$TH/1GB.bin; }
egress() { echo n/a; }
report() { python3 -c "
import json; a=json.load(open(\"$T/a.json\")); b=json.load(open(\"$T/b.json\")); p=\"$1\"
x=a[\"rows\"].get(p,[0,0]); y=b[\"rows\"].get(p,[0,0]); print(f\"{p}: charged up {y[0]-x[0]} down {y[1]-x[1]} (used +{b[\"used\"]-a[\"used\"]}) status={b[\"status\"]}\")"; }
umask 077; snap a
case $P in
ikev2)
  USER=$(cred ikev2 "نام کاربری"); PW=$(cred ikev2 "رمز عبور"); RID=$(cred ikev2 "Remote ID")
  curl -fsS "$(cat /root/.vt-sub1)/file/8/mobileconfig" | python3 -c "
import plistlib,sys,base64; p=plistlib.loads(sys.stdin.buffer.read())
c=[x for x in p[\"PayloadContent\"] if x.get(\"PayloadType\",\"\").startswith(\"com.apple.security.\")][0][\"PayloadContent\"]
b=base64.b64encode(c).decode(); print(\"-----BEGIN CERTIFICATE-----\"); print(\"\n\".join(b[i:i+64] for i in range(0,len(b),64))); print(\"-----END CERTIFICATE-----\")" > /etc/swanctl/x509ca/vt-ca.pem
  cat > /etc/swanctl/conf.d/vt.conf <<CONF
connections { vt { version = 2
  remote_addrs = $SRV
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          id = $USER
          eap_id = $USER }
  remote { auth = pubkey
           id = $RID }
  children { vt { remote_ts = $TIP/32 } } } }
secrets { eap-vt { id = $USER
                   secret = "$PW" } }
CONF
  swanctl --load-all >/dev/null 2>&1; echo "connect: $(swanctl --initiate --child vt 2>&1 | tail -1)"; sleep ${WAIT:-0}
  echo "egress: $(egress)"; echo "downloaded: $(get $MB)"
  swanctl --terminate --ike vt >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf; swanctl --load-all >/dev/null 2>&1 ;;
xauth)
  USER=$(cred ipsec "نام کاربری"); PW=$(cred ipsec "رمز عبور"); PSK=$(cred ipsec "کلید مشترک (IPsec PSK)")
  cat > /etc/swanctl/conf.d/vt.conf <<CONF
connections { vx { version = 1
  remote_addrs = $SRV
  vips = 0.0.0.0
  proposals = aes256-sha256-modp2048
  local-1 { auth = psk }
  local-2 { auth = xauth
            xauth_id = $USER }
  remote { auth = psk }
  children { vx { remote_ts = $TIP/32
                  esp_proposals = aes256-sha256 } } } }
secrets { ike-vx { secret = "$PSK" }
          xauth-vx { id = $USER
                     secret = "$PW" } }
CONF
  swanctl --load-all >/dev/null 2>&1; echo "connect: $(swanctl --initiate --child vx 2>&1 | tail -1)"
  echo "egress: $(egress)"; echo "downloaded: $(get $MB)"
  swanctl --terminate --ike vx >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf; swanctl --load-all >/dev/null 2>&1 ;;
l2tp)
  USER=$(cred l2tp "نام کاربری"); PW=$(cred l2tp "رمز عبور"); PSK=$(cred l2tp "کلید مشترک (IPsec PSK)")
  cat > /etc/swanctl/conf.d/vt.conf <<CONF
connections { vl { version = 1
  remote_addrs = $SRV
  proposals = aes256-sha1-modp2048,aes128-sha1-modp2048
  local { auth = psk }
  remote { auth = psk }
  children { vl { mode = transport
                  local_ts = dynamic[udp/1701]
                  remote_ts = dynamic[udp/1701]
                  esp_proposals = aes256-sha1,aes128-sha1 } } } }
secrets { ike-vl { secret = "$PSK" } }
CONF
  swanctl --load-all >/dev/null 2>&1; echo "ipsec: $(swanctl --initiate --child vl 2>&1 | tail -1)"
  mkdir -p /var/run/xl2tpd
  printf "[lac vt]\nlns = %s\npppoptfile = /etc/ppp/options.vt\nautodial = no\n" $SRVIP > /etc/xl2tpd/xl2tpd.vt.conf
  printf "name %s\npassword \"%s\"\nnoauth\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnodefaultroute\nnoipdefault\nmtu 1400\nmru 1400\n" "$USER" "$PW" > /etc/ppp/options.vt
  xl2tpd -c /etc/xl2tpd/xl2tpd.vt.conf -p /var/run/xl2tpd.vt.pid -C /var/run/xl2tpd/vt-control -D > $T/xl2tpd.log 2>&1 & XP=$!; sleep 2
  echo "c vt" > /var/run/xl2tpd/vt-control
  for i in $(seq 1 20); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done
  ip route replace $TIP/32 dev ppp0 && echo "ppp0 up"
  echo "egress: $(egress)"; echo "downloaded: $(get $MB)"
  echo "d vt" > /var/run/xl2tpd/vt-control; sleep 2; kill $XP; ip route del $TIP/32 2>/dev/null
  swanctl --terminate --ike vl >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf /etc/xl2tpd/xl2tpd.vt.conf /etc/ppp/options.vt; swanctl --load-all >/dev/null 2>&1 ;;
pptp)
  USER=$(cred pptp "نام کاربری"); PW=$(cred pptp "رمز عبور")
  printf "pty \"pptp %s --nolaunchpppd\"\nname %s\npassword \"%s\"\nremotename vaslid-pptp\nrequire-mppe-128\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnoauth\nnodefaultroute\nnoipdefault\nnodetach\n" $SRVIP "$USER" "$PW" > /etc/ppp/peers/vt-pptp
  pppd call vt-pptp > $T/pptp.log 2>&1 & PP=$!
  for i in $(seq 1 20); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done
  ip route replace $TIP/32 dev ppp0 && echo "ppp0 up"
  echo "egress: $(egress)"; echo "downloaded: $(get $MB)"
  kill $PP; sleep 2; ip route del $TIP/32 2>/dev/null; rm -f /etc/ppp/peers/vt-pptp ;;
esac
sleep 30; snap b
case $P in xauth) report ipsec ;; *) report $P ;; esac
