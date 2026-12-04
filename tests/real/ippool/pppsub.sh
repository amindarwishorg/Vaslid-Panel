#!/usr/bin/env bash
# pppsub.sh NAME SUB HOSTID PROTO(xauth|l2tp) ADDR : reads the user's own
# credentials for HOSTID from the subscription page (as the user would) and
# runs ppp_test.sh; "no item" when the host is not in the user's page.
# PSKHID=ID: use the PSK of another host of the page instead (wrong-key test).
n=$1 sub=$2 hid=$3 proto=$4 addr=$5
creds=$(curl -s -A 'Mozilla/5.0 (X11; Linux x86_64)' -H 'Accept: text/html' -H 'Accept-Language: en' "$sub" | python3 -I -c '
import sys,re,html
s=sys.stdin.read(); hid=sys.argv[1]
m=re.search(r"<pre id=\"t-"+hid+r"(?:-en)?\"[^>]*>(.*?)</pre>",s,re.S)
if not m: sys.exit(1)
t=html.unescape(m.group(1)); g=lambda k: re.search(k+r": (.*)",t).group(1).strip()
psk=g("IPsec PSK")
if len(sys.argv)>2 and sys.argv[2]:
    m=re.search(r"<pre id=\"t-"+sys.argv[2]+r"(?:-en)?\"[^>]*>(.*?)</pre>",s,re.S)
    if not m: sys.exit(1)
    psk=re.search(r"IPsec PSK: (.*)",html.unescape(m.group(1))).group(1).strip()
print(g("Username"),g("Password"),psk)' "$hid" "${PSKHID:-}") || { printf '%-8s %-5s -> %-24s no item (host not in the subscription)\n' "$n" "$proto" "$addr"; exit 0; }
printf '%s\n' "$creds" | bash /opt/vaslid-test/ppp_test.sh "$n" "$proto" "$addr"
