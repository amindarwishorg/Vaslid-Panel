#!/usr/bin/env bash
# pppsub.sh NAME SUB HOSTID PROTO(xauth|l2tp) ADDR : reads the user's own
# credentials for HOSTID from the subscription page (as the user would) and
# runs ppp_test.sh; "no item" when the host is not in the user's page.
n=$1 sub=$2 hid=$3 proto=$4 addr=$5
creds=$(curl -s -A 'Mozilla/5.0 (X11; Linux x86_64)' -H 'Accept: text/html' -H 'Accept-Language: en' "$sub" | python3 -I -c '
import sys,re,html
s=sys.stdin.read(); hid=sys.argv[1]
m=re.search(r"<pre id=\"t-"+hid+r"(?:-en)?\"[^>]*>(.*?)</pre>",s,re.S)
if not m: sys.exit(1)
t=html.unescape(m.group(1)); g=lambda k: re.search(k+r": (.*)",t).group(1).strip()
print(g("Username"),g("Password"),g("IPsec PSK"))' "$hid") || { printf '%-8s %-5s -> %-24s no item (host not in the subscription)\n' "$n" "$proto" "$addr"; exit 0; }
printf '%s\n' "$creds" | bash /opt/vaslid-test/ppp_test.sh "$n" "$proto" "$addr"
