#!/usr/bin/env python3
# link2xray.py PORT < vless-reality-link : Xray client config (SOCKS on PORT)
import sys, json, urllib.parse as up
l = sys.stdin.read().strip()
u = up.urlparse(l); q = dict(up.parse_qsl(u.query))
uid, host = u.netloc.split('@')[0], u.hostname
out = {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": u.port,
       "users": [{"id": uid, "encryption": "none", "flow": q.get("flow", "")}]}]},
       "streamSettings": {"network": q.get("type", "tcp"), "security": q.get("security", "none")}}
if q.get("security") == "reality":
    out["streamSettings"]["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
        "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
print(json.dumps({"log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": int(sys.argv[1]), "protocol": "socks", "settings": {"udp": True}}],
    "outbounds": [out]}))
