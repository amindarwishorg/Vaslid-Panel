#!/usr/bin/env python3
# Extract per-host manual credentials (IKEv2/IPsec/L2TP/PPTP) from a user's
# subscription page into a root-only JSON file. Prints only the remarks.
import json, os, re, sys, html, urllib.request
uid = sys.argv[1]
url = open("/root/vaslid-tests/.sub%s" % uid).read().strip()
t = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "text/html"}), timeout=30).read().decode()
out = {}
for m in re.finditer(r'<div class="remark">([^<]+)</div>.*?<pre id="t-(\d+)">(.*?)</pre>', t, re.S):
    kv = {}
    for line in html.unescape(m.group(3)).splitlines():
        if ": " in line:
            k, v = line.split(": ", 1); kv[k.strip()] = v.strip()
    out[m.group(1).strip()] = {"host_id": int(m.group(2)), "kv": kv}
fd = os.open("/root/vaslid-tests/.creds%s.json" % uid, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, json.dumps(out, ensure_ascii=False).encode()); os.close(fd)
print("hosts with credentials:", sorted(out))
