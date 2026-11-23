#!/usr/bin/env python3
# Test helper on the panel host: authenticated panel API calls.
# usage: vapi.py METHOD PATH [JSON]   (credentials from /root/.vt/claudetest.cred)
import json, sqlite3, ssl, sys, urllib.request, http.cookiejar, os
db = sqlite3.connect("file:/var/lib/vaslid/vaslid.db?mode=ro", uri=True)
st = dict(db.execute("select key,value from settings"))
base = "https://%s" % st["panel_domain"]   # the API is not under the secret UI path
cred = dict(l.split(": ", 1) for l in open("/root/.vt/claudetest.cred").read().splitlines() if ": " in l)
jar_f = "/root/.vt/session.json"
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, body=None, csrf=None):
    r = urllib.request.Request(base + p, method=m, data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Origin": "https://" + st["panel_domain"], **({"X-CSRF-Token": csrf} if csrf else {})})
    try:
        with op.open(r, timeout=60) as resp: return resp.status, resp.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
s = json.load(open(jar_f)) if os.path.exists(jar_f) else None
def login():
    code, b = req("POST", "/api/auth/login", {"username": cred["username"], "password": cred["password"]})
    if code != 200: sys.exit("login failed %d" % code)
    ck = {c.name: c.value for c in cj}
    s = {"cookies": ck, "csrf": json.loads(b)["csrf"]}
    fd = os.open(jar_f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, json.dumps(s).encode()); os.close(fd)
    return s
if s:
    for k, v in s["cookies"].items():
        cj.set_cookie(http.cookiejar.Cookie(0, k, v, None, False, st["panel_domain"], False, False, "/", True, True, None, False, None, None, {}))
m, p = sys.argv[1], sys.argv[2]
body = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
if not s: s = login()
code, b = req(m, p, body, s["csrf"])
if code == 401:
    cj.clear(); s = login(); code, b = req(m, p, body, s["csrf"])
sys.stdout.write(b.decode(errors="replace") + "\n")
sys.exit(0 if code < 300 else 1)
