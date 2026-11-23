# IKEv2 test client (strongSwan on the panel host). Traffic only to a /32 test endpoint.
T=/root/vaslid-tests; CFIP=78.46.170.2; CF2=78.47.119.196
CF="https://speed.cloudflare.com/__down?bytes"; R="--resolve speed.cloudflare.com:443:$CFIP"
ike_pw() { # U HOSTID -> password from the subscription profile (cached: a limited user gets no profile)
  local f=$T/ike/.pw$1 p; umask 077
  p=$(curl -fsS "$(cat $T/.sub$1)/file/$2/mobileconfig" 2>/dev/null | python3 -c "import plistlib,sys; p=plistlib.loads(sys.stdin.buffer.read()); print([x[\"IKEv2\"][\"AuthPassword\"] for x in p[\"PayloadContent\"] if x.get(\"IKEv2\")][0])" 2>/dev/null) && echo "$p" > $f; cat $f; }
ike_up() { # NAME U HOSTID ADDR LOCALID(ip|user) [TARGET_IP]
  local PW; PW=$(ike_pw $2 $3); local LID=""; [ "$5" = user ] && LID="id = u$2"
  umask 077; cat > /etc/swanctl/conf.d/vt-$1.conf <<CONF
connections { $1 { version = 2
  remote_addrs = $4
  vips = 0.0.0.0
  local { auth = eap-mschapv2
          $LID
          eap_id = u$2 }
  remote { auth = pubkey
           id = n.vaslid.com }
  children { $1 { remote_ts = ${6:-$CFIP}/32
                  start_action = none } } } }
secrets { eap-$1 { id = u$2
                   secret = "$PW" } }
CONF
  swanctl --load-all >/dev/null; swanctl --initiate --child $1 2>&1 | tail -1; }
ike_down() { swanctl --terminate --ike $1 >/dev/null 2>&1; rm -f /etc/swanctl/conf.d/vt-$1.conf; swanctl --load-all >/dev/null; }
ike_get() { # BYTES [IP] [RATE] ranged download from a Hetzner speed server through the tunnel
  local ip=${2:-$CFIP} h=fsn1-speed.hetzner.com; [ "$ip" = "$CF2" ] && h=nbg1-speed.hetzner.com
  curl -4 -s -r 0-$(($1-1)) ${3:+--limit-rate $3} --resolve $h:443:$ip --max-time 120 -o /dev/null -w "%{size_download}\n" https://$h/1GB.bin; }
ike_ca() { # U HOSTID -> trust the IKEv2 CA from the profile
  curl -fsS "$(cat $T/.sub$1)/file/$2/mobileconfig" | python3 -c "
import plistlib,sys,base64; p=plistlib.loads(sys.stdin.buffer.read())
c=[x for x in p[\"PayloadContent\"] if x.get(\"PayloadType\",\"\").startswith(\"com.apple.security.\")]
d=c[0][\"PayloadContent\"]; print(\"-----BEGIN CERTIFICATE-----\"); b=base64.b64encode(d).decode()
print(\"\n\".join(b[i:i+64] for i in range(0,len(b),64))); print(\"-----END CERTIFICATE-----\")" > /etc/swanctl/x509ca/vt-ca.pem; }
