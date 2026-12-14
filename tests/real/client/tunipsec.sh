#!/usr/bin/env bash
# tunipsec.sh USER SERVER ikev2|xauth [icmp|noicmp] [INNER_MTU] : kernel IPsec client like a phone's
# native VPN (charon in netns vtc on this host, NAT'ed like a mobile network). With "noicmp" the client
# never sees ICMP "fragmentation needed". INNER_MTU caps the inner route MTU (Android's native IKEv2
# uses a TUN of ~1360; default = whatever the kernel picks, i.e. sized for a 1500-byte path).
# Credentials come from the user's subscription page (the entry whose server is SERVER), never printed.
# Prints exit IP, DNS, receiver-counted upload and download (observer = vt-echo on this host).
set -u
# VIA=address: connect there with SRV's profile (through a relay tunnel)
U=$1 SRV=$2 MODE=$3 IC=${4:-icmp} IMTU=${5:-}; T=/root/vt; NS=vtc
OBS=${OBS:-$(curl -4 -s --max-time 5 https://icanhazip.com)}; D=$(ip route show default | awk '{print $5; exit}')
E=/etc/netns/$NS; rm -rf $E; mkdir -p $E/swanctl/x509ca $E/swanctl/conf.d; chmod 700 $E
PG=$(mktemp); chmod 600 $PG; curl -fsS -H 'Accept: text/html' -A 'Mozilla/5.0' "$(cat $T/.sub-$U)" > $PG
python3 -I - "$SRV" "$MODE" "$E/swanctl/swanctl.conf" $PG <<'PY' || { rm -f $PG; exit 1; }
import sys,re,html,socket
srv,mode,out,pg=sys.argv[1:5]; s=open(pg).read(); want={"ikev2":"IKEv2","xauth":"Xauth","l2tp":"L2TP"}[mode]
for m in re.finditer(r"<pre[^>]*>(.*?)</pre>", s, re.S):
  ls=[l for l in html.unescape(m.group(1)).splitlines() if l.strip()]
  if not ls or want not in ls[0]: continue
  f={l.split(":",1)[0].strip(): l.split(":",1)[1].strip() for l in ls if ":" in l}
  if f.get("سرور")!=srv: continue
  import os; ip=os.environ.get("VIA") or socket.gethostbyname(srv); user=f["نام کاربری"]; pw=f["رمز عبور"]
  def conf(d, ind=""):
    o=""
    for k,v in d.items():
      o+= (ind+k+" {\n"+conf(v,ind+"  ")+ind+"}\n") if isinstance(v,dict) else (ind+k+" = "+v+"\n")
    return o
  if mode=="ikev2":
    psk=f.get("کلید مشترک")
    conn={"version":"2","remote_addrs":ip,"vips":"0.0.0.0","proposals":"aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,default",
      "local":{"auth":"eap-mschapv2","eap_id":user},"remote":{"auth":"psk" if psk else "pubkey","id":f["Remote ID"]},
      "children":{"t":{"remote_ts":"0.0.0.0/0","esp_proposals":"aes256gcm16,aes256-sha256,default"}}}
    sec={"eap-1":{"id":user,"secret":'"%s"' % pw}}
    if psk: sec["ike-1"]={"secret":'"%s"' % psk}
  elif mode=="l2tp":
    psk=f["کلید مشترک (IPsec PSK)"]
    conn={"version":"1","remote_addrs":ip,"proposals":"aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,default",
      "local":{"auth":"psk"},"remote":{"auth":"psk"},
      "children":{"t":{"mode":"transport","local_ts":"dynamic[udp/1701]","remote_ts":"dynamic[udp/1701]","esp_proposals":"aes256-sha256,aes256-sha1,aes128-sha1,default"}}}
    sec={"ike-1":{"secret":'"%s"' % psk}}
    open(out+".ppp","w").write('name %s\npassword "%s"\n' % (user, pw))
  else:
    psk=f["کلید مشترک (IPsec PSK)"]
    conn={"version":"1","remote_addrs":ip,"vips":"0.0.0.0","proposals":"aes256-sha256-modp2048,aes128-sha1-modp2048,default",
      "local-1":{"auth":"psk"},"local-2":{"auth":"xauth","xauth_id":user},"remote":{"auth":"psk"},
      "children":{"t":{"remote_ts":"0.0.0.0/0","esp_proposals":"aes256-sha256,aes128-sha1,default"}}}
    sec={"ike-1":{"secret":'"%s"' % psk},"xauth-1":{"id":user,"secret":'"%s"' % pw}}
  import os
  if os.environ.get("REKEY"):  # V-28: the client rekeys IKE and child SAs this often
    conn["rekey_time"]=os.environ["REKEY"]; conn["children"]["t"]["rekey_time"]=os.environ["REKEY"]
  c=conf({"connections":{"t":conn},"secrets":sec})
  open(out,"w").write(c); sys.exit(0)
print("no %s entry for %s" % (mode, srv)); sys.exit(1)
PY
rm -f $PG; chmod 600 $E/swanctl/swanctl.conf
cp /etc/ssl/certs/ISRG_Root_X1.pem /etc/ssl/certs/ISRG_Root_X2.pem $E/swanctl/x509ca/ 2>/dev/null
cat > $E/strongswan.conf <<'EOF'
charon-systemd {
  load_modular = yes
  install_virtual_ip = yes
  plugins {
    include strongswan.d/charon/*.conf
    resolve { load = no }   # never touch the host's resolver
  }
}
EOF
fw0=$(sysctl -n net.ipv4.ip_forward); swan0=$(systemctl is-active strongswan)
cleanup() { ip netns pids $NS 2>/dev/null | xargs -r kill; sleep 1; ip netns del $NS 2>/dev/null; ip link del vtc0 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.250.0.2/32 -o $D -j MASQUERADE 2>/dev/null
  iptables -D FORWARD -i vtc0 -j ACCEPT 2>/dev/null; iptables -D FORWARD -o vtc0 -j ACCEPT 2>/dev/null
  sysctl -q -w net.ipv4.ip_forward=$fw0; rm -rf $E ${PD:-}; [ "$swan0" = active ] && systemctl start strongswan; true; }
trap cleanup EXIT
ip netns del $NS 2>/dev/null; ip link del vtc0 2>/dev/null
[ "$swan0" = active ] && systemctl stop strongswan   # one charon (pid file, vici socket) per host
rm -f /run/charon.vici
ip netns add $NS; ip link add vtc0 type veth peer name vtc1; ip link set vtc1 netns $NS
ip addr add 10.250.0.1/30 dev vtc0; ip link set vtc0 up
ip -n $NS addr add 10.250.0.2/30 dev vtc1; ip -n $NS link set vtc1 up; ip -n $NS link set lo up
ip -n $NS route add default via 10.250.0.1
# NETEM="delay 80ms 20ms loss 1%": impair the client's access link only (vtc1 egress = upload,
# vtc0 egress = download; a simulation, never the management path). CC=bbr|cubic: client TCP.
if [ -n "${NETEM:-}" ]; then ip netns exec $NS tc qdisc add dev vtc1 root netem $NETEM; tc qdisc add dev vtc0 root netem $NETEM; fi
[ -n "${CC:-}" ] && ip netns exec $NS sysctl -q -w net.ipv4.tcp_congestion_control=$CC
sysctl -q -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.250.0.2/32 -o $D -j MASQUERADE
iptables -I FORWARD -i vtc0 -j ACCEPT; iptables -I FORWARD -o vtc0 -j ACCEPT
[ "$IC" = noicmp ] && ip netns exec $NS iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j DROP
echo 'nameserver 1.1.1.1' > $E/resolv.conf
X="ip netns exec $NS"
$X /usr/sbin/charon-systemd >/dev/null 2>&1 &
for i in $(seq 20); do [ -S /run/charon.vici ] && break; sleep 0.5; done
$X swanctl --load-all 2>&1 | grep -v -E -i "secret|plugin" | tail -6
up=$($X timeout 25 swanctl --initiate --child t 2>&1 | tee /dev/shm/vtc-initiate.log | grep -E 'completed successfully|established successfully|initiate failed|AUTH_FAILED|NO_PROPOSAL' | tail -2 | tr '\n' ' ')
echo "== $U $MODE via $SRV icmp=$IC inner_mtu=${IMTU:-auto}: ${up:-no answer}"
case "$up" in *successfully*) ;; *) echo "SA not up: abort"; exit 1;; esac
if [ "$MODE" = l2tp ]; then  # PPP over L2TP over the transport-mode SA, all inside the netns
  # VIA applies to L2TP too (the IPsec transport SA goes there; v1.8.0: a direct
  # run dialled the relay name, ppp0 never came up and the checks ran unprotected)
  SIP=${VIA:-$(getent ahostsv4 "$SRV" | awk '{print $1; exit}')}; mkdir -p /run/xl2tpd; PD=$(mktemp -d)
  printf "[lac vt]\nlns = %s\npppoptfile = $PD/ppp.opts\nautodial = no\n" $SIP > $PD/xl2tpd.conf
  { cat $E/swanctl/swanctl.conf.ppp; printf "noauth\nrefuse-eap\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nnodefaultroute\nnoipdefault\nmtu ${IMTU:-1400}\nmru ${IMTU:-1400}\nusepeerdns\n"; } > $PD/ppp.opts; chmod 600 $PD/ppp.opts
  # a client of an interrupted run would keep the control file (ppp0 never comes up)
  [ -f /run/xl2tpd-vtc.pid ] && kill "$(cat /run/xl2tpd-vtc.pid)" 2>/dev/null; rm -f /run/xl2tpd/vtc-control; sleep 0.5
  $X xl2tpd -c $PD/xl2tpd.conf -p /run/xl2tpd-vtc.pid -C /run/xl2tpd/vtc-control -D >/dev/null 2>&1 &
  sleep 2; echo "c vt" > /run/xl2tpd/vtc-control
  for i in $(seq 1 25); do $X ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 1; done
  $X ip -4 addr show ppp0 2>/dev/null | grep -q inet || { echo "abort: ppp0 not up"; exit 1; }
  $X ip route add $SIP/32 via 10.250.0.1 2>/dev/null; $X ip route replace default dev ppp0 && echo "ppp0 up (mtu ${IMTU:-1400})" || { echo "abort: no default route over ppp0"; exit 1; }
  IMTU=""
fi
if [ -n "$IMTU" ]; then  # cap the inner path like a phone's TUN
  r=$($X ip route show table 220 | head -1); [ -n "$r" ] && $X ip route replace table 220 $r mtu lock $IMTU
fi
# on failure: curl's exit code and message (28 = timeout: a stall; 6/7 = DNS/connect)
EX=$($X curl -4 -sS --max-time 10 https://icanhazip.com 2>&1 | tail -1 | tr -d '\n'; r=${PIPESTATUS[0]}; [ "$r" = 0 ] || echo " FAIL rc=$r")
echo "exit: $EX"
# the client host's own address as exit = the checks would run outside the tunnel
[ "$EX" = "$OBS" ] && { echo "abort: exit is the client host itself (no tunnel; not a valid run)"; exit 1; }
echo "dns:  $($X timeout 5 python3 -I -c 'import socket;print(socket.gethostbyname("example.com"))' 2>/dev/null || echo FAIL)"
head -c 8000000 /dev/urandom > /dev/shm/vtc-up.bin
echo "upload 8 MB: receiver got $($X curl -4 -s --max-time 30 -o - -w ' %{time_total}' --data-binary @/dev/shm/vtc-up.bin http://$OBS:18080/sink 2>/dev/null | tr '\n' ' ' || echo FAIL)"
echo "download 20 MB: $($X curl -4 -s --max-time 30 -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=20000000")"
if [ -n "${REKEY:-}" ]; then  # a long, paced transfer spanning several rekeys
  echo "paced download ${SLOWMB:-60} MB at 1 MB/s: $($X curl -4 -s --max-time 200 --limit-rate 1M -o /dev/null -w '%{size_download} %{time_total}' "http://$OBS:18080/bytes?n=$(( ${SLOWMB:-60} * 1000000 ))")"
  echo "child SA now: $($X swanctl --list-sas 2>/dev/null | grep -o -E ' t: #[0-9]+' | tail -1) ike: $($X swanctl --list-sas 2>/dev/null | grep -o -E '^t: #[0-9]+' | tail -1)"
fi
if [ -n "${FLOWS:-}" ]; then . $T/flows.sh; for n in $FLOWS; do run_flows "$X" $n $OBS; done; fi  # V-31
# HTTPS POST target: Cloudflare (never an AWS-hosted service: no AWS contact at all, owner order 2026-12-14)
echo "https post 64 kB: $($X curl -4 -sS --max-time 15 -o /dev/null -w '%{http_code} t=%{time_total} up=%{size_upload}' --data-binary @<(head -c 65536 /dev/urandom) https://speed.cloudflare.com/__up 2>&1 | tr '\n' ' '; r=${PIPESTATUS[0]}; [ "$r" = 0 ] || echo "FAIL rc=$r")"
rm -f /dev/shm/vtc-up.bin
