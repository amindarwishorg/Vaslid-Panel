#!/bin/bash
# rc_matrix.sh n2|n4 [proto...] — every protocol for tuser1 on one node:
# connect, egress IP, MB download, bytes charged by the panel for it.
# Tunnels never carry the management SSH: socks (xray/hy2), a netns (wg) or
# a /32 route to the test target (IPsec/PPP).
T=/root/vaslid-tests; X=$T/bin/xray; H=$T/bin/hysteria; U=${U:-1}; MB=${MB:-10}; V=/root/.vt/vapi.py
case $1 in n2) NID=1; SRV=n2.vaslid.com; SIP=91.107.240.43; SIP6=2a01:4f8:1c1b:759::1;; n4) NID=2; SRV=p2.vaslid.com; SIP=91.107.174.89; SIP6=2a01:4f8:c010:32b6::1;; *) echo "usage: $0 n2|n4"; exit 1;; esac
N=$1; shift; ONLY="$*"
TIP=78.46.170.2; TH=fsn1-speed.hetzner.com; SUB=$(cat $T/.sub$U); C=$T/.creds$U.json
umask 077; mkdir -p $T/m; cd $T/m
cred() { python3 -c "import json;print(json.load(open('$C'))['tuser$U $1 $N']['kv']['$2'])"; }
hid() { python3 -c "import json;print(json.load(open('$C'))['tuser$U $1 $N']['host_id'])"; }
snap() { python3 -c "
import sqlite3,json; c=sqlite3.connect('file:/var/lib/vaslid/vaslid.db?mode=ro',uri=True)
print(json.dumps({p:u+d for p,u,d in c.execute('select protocol,sum(up),sum(down) from usage_daily where user_id=$U and node_id=$NID group by 1')}))"; }
get() { curl -4 -s -r 0-$((MB*1000000-1)) --resolve $TH:443:$TIP --max-time 60 -o /dev/null -w "%{size_download} %{time_total}" "$@" https://$TH/1GB.bin > $T/m/get.out; cut -d" " -f1 $T/m/get.out; }
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
row() { # NAME PROTO EGRESS BYTES BEFORE
  sleep 15; local a="$5" b; b=$(snap)
  python3 -c "
import json; a=json.loads('$a'); b=json.loads('$b'); d=b.get('$2',0)-a.get('$2',0); got=int('${4:-0}' or 0)
ok='PASS' if got>=$MB*1000000*0.99 and '$3' in ('$SIP','$SIP6') and d>=got else 'FAIL'
p=open('$T/m/get.out').read().split(); t=float(p[1]) if len(p)>1 else 0.0  # a refused login: no transfer
print('%-26s egress %-15s got %6.2f MB in %5.1f s (%6.1f Mbit/s)  charged %6.2f MB  %s' % ('$1', '$3', got/1e6, t, got*8/1e6/max(t,0.01), d/1e6, ok))"; }
# ---- xray ----
curl -fsS -A v2rayNG/1.9 "$SUB/json" -o all.json
for tag in vless-reality vless-ws-tls vmess-ws trojan-grpc-tls ss2022; do want $tag || continue
  proto=$(python3 -c "
import json; c=[c for c in json.load(open('all.json')) if c['remarks']=='tuser$U $tag $N'][0]
c['inbounds']=[{'listen':'127.0.0.1','port':14100,'protocol':'socks'}]; json.dump(c,open('x.json','w')); print(c['outbounds'][0]['protocol'])")
  [ "$proto" = shadowsocks ] || [ "$proto" = vless ] || [ "$proto" = vmess ] || [ "$proto" = trojan ] || { echo "$tag: no config"; continue; }
  B=$(snap); $X run -c x.json >/dev/null 2>&1 & p=$!; sleep 2
  e=$(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:14100 https://icanhazip.com); g=$(get -x socks5h://127.0.0.1:14100); kill $p
  row "xray $tag" $proto "$e" "$g" "$B"
done
# ---- hysteria2 ----
if want hy2; then
  L=$(curl -fsS -A v2rayNG/1.9 "$SUB" | base64 -d | grep '^hysteria2://' | grep "$SRV" | head -1)
  printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:14101\n' "${L%%#*}" > h.yaml
  B=$(snap); $H client -c h.yaml >/dev/null 2>&1 & p=$!; sleep 3
  e=$(curl -4 -s --max-time 12 -x socks5h://127.0.0.1:14101 https://icanhazip.com); g=$(get -x socks5h://127.0.0.1:14101); kill $p
  row "hysteria2" hysteria2 "$e" "$g" "$B"
fi
# ---- wireguard (netns) ----
if want wg; then
  W=$($V GET /api/hosts | python3 -c "import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d['hosts']; print([h['id'] for h in d if h['remark']=='{USERNAME} wg $N'][0])")
  curl -fsS -A WireGuard/1.0 "$SUB/file/$W/wg" -o w.conf
  ip netns del vwg 2>/dev/null; ip netns add vwg; ip link add vwg0 type wireguard; wg setconf vwg0 <(wg-quick strip ./w.conf); ip link set vwg0 netns vwg
  A=$(awk -F' = ' '/^Address/{print $2}' w.conf | cut -d, -f1); ip -n vwg addr add $A dev vwg0; ip -n vwg link set lo up; ip -n vwg link set vwg0 mtu 1420 up; ip -n vwg route add default dev vwg0
  mkdir -p /etc/netns/vwg; echo 'nameserver 1.1.1.1' > /etc/netns/vwg/resolv.conf
  B=$(snap); e=$(ip netns exec vwg curl -4 -s --max-time 12 https://icanhazip.com); g=$(ip netns exec vwg bash -c "$(declare -f get); T=$T MB=$MB TIP=$TIP TH=$TH get"); ip netns del vwg
  row "wireguard" wireguard "$e" "$g" "$B"
fi
systemctl is-active --quiet strongswan || systemctl start strongswan
# egress of IPsec: the target cannot echo our address, so the client's IPsec
# SA counters must grow by >= 90 % of the download (a policy alone proved
# nothing: with charon's "lookup 220" rule gone — removed by a
# systemd-networkd restart during an unattended upgrade — the traffic left
# outside the tunnel and the node rightly charged nothing; rc.13 run)
xfrm_bytes() { ip -s xfrm state 2>/dev/null | python3 -c "
import sys,re
tot=0; cur=False
for l in sys.stdin:
    m=re.match(r'src (\S+) dst (\S+)', l)
    if m: cur='$SIP' in (m.group(1), m.group(2)); continue
    m=re.match(r'\s+(\d+)\(bytes\)', l)
    if m and cur: tot+=int(m.group(1))
print(tot)"; }
ppp_bytes() { cat /sys/class/net/ppp0/statistics/rx_bytes 2>/dev/null || echo 0; }
ike_get() {
  ip rule show | grep -q "lookup 220" || { ip rule add pref 220 table 220; echo "  note: charon's client rule (lookup 220) was missing; re-added" >&2; }
  # PPP (L2TP/PPTP): the bytes received on ppp0; IPsec tunnel: the SA counters
  local cnt=xfrm_bytes; ip route get $TIP 2>/dev/null | grep -q "dev ppp0" && cnt=ppp_bytes
  local x0 x1; x0=$($cnt); g=$(get); x1=$($cnt)
  e=$(python3 -c "g=int('${g:-0}' or 0); print('$SIP' if g>0 and $x1-$x0>=0.9*g else 'bypass(%d of %d bytes in the tunnel)' % ($x1-$x0, g))")
}
if want ikev2; then
  [ -n "$SKIP_CA" ] || curl -fsS "$SUB/file/$(hid ikev2)/mobileconfig" | python3 -c "
import plistlib,sys,base64; p=plistlib.loads(sys.stdin.buffer.read())
c=[x for x in p['PayloadContent'] if x.get('PayloadType','').startswith('com.apple.security.')][0]['PayloadContent']
b=base64.b64encode(c).decode(); print('-----BEGIN CERTIFICATE-----'); print('\n'.join(b[i:i+64] for i in range(0,len(b),64))); print('-----END CERTIFICATE-----')" > /etc/swanctl/x509ca/vt-ca.pem.new && mv /etc/swanctl/x509ca/vt-ca.pem.new /etc/swanctl/x509ca/vt-ca.pem
  cat > /etc/swanctl/conf.d/vt.conf <<CONF
connections { vt { version = 2
  remote_addrs = $SRV
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          id = $(cred ikev2 "نام کاربری")
          eap_id = $(cred ikev2 "نام کاربری") }
  remote { auth = pubkey
           id = $(cred ikev2 "Remote ID") }
  children { vt { remote_ts = $TIP/32 } } } }
secrets { eap-vt { id = $(cred ikev2 "نام کاربری")
                   secret = "$(cred ikev2 "رمز عبور")" } }
CONF
  swanctl --load-all >/dev/null 2>&1; B=$(snap); c=$(swanctl --initiate --child vt 2>&1 | tail -1); ike_get
  swanctl --terminate --ike vt >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf; swanctl --load-all >/dev/null 2>&1
  echo "  ikev2 connect: $c"; row "ikev2" ikev2 "$e" "$g" "$B"
fi
if want ipsec; then
  cat > /etc/swanctl/conf.d/vt.conf <<CONF
connections { vx { version = 1
  remote_addrs = $SRV
  vips = 0.0.0.0
  proposals = aes256-sha256-modp2048
  local-1 { auth = psk }
  local-2 { auth = xauth
            xauth_id = $(cred ipsec "نام کاربری") }
  remote { auth = psk }
  children { vx { remote_ts = $TIP/32
                  esp_proposals = aes256-sha256 } } } }
secrets { ike-vx { secret = "$(cred ipsec "کلید مشترک (IPsec PSK)")" }
          xauth-vx { id = $(cred ipsec "نام کاربری")
                     secret = "$(cred ipsec "رمز عبور")" } }
CONF
  swanctl --load-all >/dev/null 2>&1; B=$(snap); c=$(swanctl --initiate --child vx 2>&1 | tail -1); ike_get
  swanctl --terminate --ike vx >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf; swanctl --load-all >/dev/null 2>&1
  echo "  xauth connect: $c"; row "ipsec xauth" ipsec "$e" "$g" "$B"
fi
ppp_up() { for i in $(seq 1 25); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done; ip route replace $TIP/32 dev ppp0 2>/dev/null; }
if want l2tp; then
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
secrets { ike-vl { secret = "$(cred l2tp "کلید مشترک (IPsec PSK)")" } }
CONF
  swanctl --load-all >/dev/null 2>&1; c=$(swanctl --initiate --child vl 2>&1 | tail -1)
  mkdir -p /var/run/xl2tpd
  printf "[lac vt]\nlns = %s\npppoptfile = /etc/ppp/options.vt\nautodial = no\n" $SIP > /etc/xl2tpd/xl2tpd.vt.conf
  printf "name %s\npassword \"%s\"\nnoauth\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnodefaultroute\nnoipdefault\nmtu 1400\nmru 1400\n" "$(cred l2tp "نام کاربری")" "$(cred l2tp "رمز عبور")" > /etc/ppp/options.vt
  xl2tpd -c /etc/xl2tpd/xl2tpd.vt.conf -p /var/run/xl2tpd.vt.pid -C /var/run/xl2tpd/vt-control -D > $T/m/xl2tpd.log 2>&1 & XP=$!; sleep 2
  B=$(snap); echo "c vt" > /var/run/xl2tpd/vt-control; ppp_up; ike_get
  echo "d vt" > /var/run/xl2tpd/vt-control; sleep 2; kill $XP; ip route del $TIP/32 2>/dev/null
  swanctl --terminate --ike vl >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt.conf /etc/xl2tpd/xl2tpd.vt.conf /etc/ppp/options.vt; swanctl --load-all >/dev/null 2>&1
  echo "  l2tp ipsec: $c"; row "l2tp" l2tp "$e" "$g" "$B"
fi
if want pptp; then
  printf "pty \"pptp %s --nolaunchpppd\"\nname %s\npassword \"%s\"\nremotename vaslid-pptp\nrequire-mppe-128\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnoauth\nnodefaultroute\nnoipdefault\nnodetach\n" $SIP "$(cred pptp "نام کاربری")" "$(cred pptp "رمز عبور")" > /etc/ppp/peers/vt-pptp
  B=$(snap); pppd call vt-pptp > $T/m/pptp.log 2>&1 & PP=$!; ppp_up; ike_get
  kill $PP; sleep 2; ip route del $TIP/32 2>/dev/null; rm -f /etc/ppp/peers/vt-pptp
  row "pptp" pptp "$e" "$g" "$B"
fi
