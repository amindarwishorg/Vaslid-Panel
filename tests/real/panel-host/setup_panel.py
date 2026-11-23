#!/usr/bin/env python3
# Configure a fresh test panel: 7 protocol families on nodes 1 and 2, hosts
# per node, test users. Subscription URLs go to root-only files only.
import json, subprocess, os, sys, secrets
def api(m, p, b=None):
    r = subprocess.run(["/root/.vt/vapi.py", m, p] + ([json.dumps(b)] if b is not None else []), capture_output=True, text=True)
    if r.returncode: sys.exit("%s %s -> %s" % (m, p, r.stdout[:300]))
    return json.loads(r.stdout) if r.stdout.strip() else {}
NODES = {1: "n2.vaslid.com", 2: "p2.vaslid.com"}
keys = api("POST", "/api/tools/reality-keys", {})
existing = {c["name"]: c for c in api("GET", "/api/cores")["cores"]}
cores = {}
PSK = secrets.token_hex(16)  # shared by IPsec (XAuth) and L2TP; stays in the panel
def core(name, proto, cfg, sec=None):
    if name in existing:
        cores[name] = existing[name]["id"]; return cores[name]
    c = api("POST", "/api/cores", {"name": name, "note": "", "protocol": proto, "config": cfg, "secrets": sec or {}})
    cores[name] = c["id"]; return c["id"]
x = core("xray", "xray", {"rules": []})
inb = {i["tag"]: i["id"] for i in (existing.get("xray") or {}).get("inbounds") or []}
for spec in [
    dict(tag="vless-reality", protocol="vless", transport="tcp", security="reality", port=443, sni="www.apple.com", fingerprint="chrome", reality_dest="www.apple.com:443", reality_private_key=keys["private_key"], short_ids=["a1b2c3d4"]),
    dict(tag="vless-ws-tls", protocol="vless", transport="ws", security="tls", port=2083, sni="n2.vaslid.com", fingerprint="chrome", path="/vlws", tls_mode="acme"),
    dict(tag="vmess-ws", protocol="vmess", transport="ws", security="none", port=8080, path="/vmws"),
    dict(tag="trojan-grpc-tls", protocol="trojan", transport="grpc", security="tls", port=2087, sni="n2.vaslid.com", fingerprint="chrome", service_name="tg", tls_mode="acme"),
    dict(tag="ss2022", protocol="shadowsocks", transport="tcp", security="none", port=8388, ss_method="2022-blake3-aes-128-gcm")]:
    if spec["tag"] not in inb:
        inb[spec["tag"]] = api("POST", "/api/cores/%d/inbounds" % x, spec)["id"]
core("wg", "wireguard", {"port": 51820, "mtu": 1420, "subnet": "10.66.0.0/16"})
core("hy2", "hysteria2", {"port": 8443, "bandwidth_mbps": 0, "sni": "n2.vaslid.com", "tls_mode": "acme"})
core("ikev2", "ikev2", {"auth_mode": "cert", "server_address": "n2.vaslid.com", "cert_source": "self"})
core("ipsec", "ipsec", {}, {"psk": PSK}); core("l2tp", "l2tp", {}, {"psk": PSK}); core("pptp", "pptp", {})
for name, cid in cores.items():
    api("PUT", "/api/cores/%d/nodes" % cid, {"node_ids": list(NODES)})
proto = {"wg": "wireguard", "hy2": "hysteria2", "ikev2": "ikev2", "ipsec": "ipsec", "l2tp": "l2tp", "pptp": "pptp"}
xproto = {"vless-reality": "vless", "vless-ws-tls": "vless", "vmess-ws": "vmess", "trojan-grpc-tls": "trojan", "ss2022": "shadowsocks"}
sfx = {1: "n2", 2: "n4"}
hl = api("GET", "/api/hosts"); hl = hl if isinstance(hl, list) else hl.get("hosts", [])
n = 0
for nid, dom in (NODES.items() if not hl else []):
    for tag, iid in inb.items():
        sni = "www.apple.com" if tag == "vless-reality" else (dom if "tls" in tag else "")
        api("POST", "/api/hosts", {"remark": "{USERNAME} %s %s" % (tag, sfx[nid]), "address": dom, "protocol": xproto[tag], "core_id": x, "inbound_id": iid, "node_id": nid, "sni": sni, "fingerprint": "chrome" if sni else "", "alpn": "", "path": "", "host_header": "", "security": "", "allow_insecure": False}); n += 1
    for name, p in proto.items():
        api("POST", "/api/hosts", {"remark": "{USERNAME} %s %s" % (name, sfx[nid]), "address": dom, "protocol": p, "core_id": cores[name], "node_id": nid, "sni": dom if name == "hy2" else ""}); n += 1
users = {}
ul = api("GET", "/api/users?per_page=50"); ul = {u["username"]: u for u in (ul.get("users", ul) if isinstance(ul, dict) else ul)}
for i in (1, 2, 3):
    u = ul.get("tuser%d" % i) or api("POST", "/api/users", {"username": "tuser%d" % i, "data_limit_gb": 0, "device_limit": 0, "speed_limit_mbps": 0, "note": "test", "on_hold": False, "group_ids": []})
    users[i] = u
    full = api("GET", "/api/users/%d" % u["id"]); uu = full.get("user", full)
    url = uu.get("sub_url") or ("https://p.vaslid.com/sub/" + uu["sub_token"])
    os.makedirs("/root/vaslid-tests", exist_ok=True)
    fd = os.open("/root/vaslid-tests/.sub%d" % i, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, url.encode()); os.close(fd)
print("cores:", cores, "inbounds:", list(inb), "hosts:", n, "users:", {i: u["id"] for i, u in users.items()})
