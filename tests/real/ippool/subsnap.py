#!/usr/bin/env python3
"""subsnap.py: replay a saved subscription to the client test scripts.

  subsnap.py save DIR SUB_URL HOSTID:KIND ...   (KIND = wg | mobileconfig)
  subsnap.py serve DIR PORT                     (127.0.0.1 only)

A client that fetched its configuration before an IP was disabled keeps
using it; the panel then leaves the host out of the subscription, so to
test the data plane the old configuration is served from a local copy:
GET /sub (HiddifyNext user agent: links, other agents: the HTML page) and
GET /sub/file/<id>/<kind>. The copy holds credentials: DIR is created with
mode 700 and removed by the caller.
"""
import http.server
import os
import sys
import urllib.request


def fetch(url, ua):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "text/html", "Accept-Language": "en"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read()


def save(d, sub, items):
    os.makedirs(d, mode=0o700, exist_ok=True)
    open(os.path.join(d, "links"), "wb").write(fetch(sub, "HiddifyNext/2.5.7 (linux)"))
    open(os.path.join(d, "page"), "wb").write(fetch(sub, "Mozilla/5.0 (X11; Linux x86_64)"))
    for it in items:
        hid, kind = it.split(":")
        try:
            body = fetch(f"{sub}/file/{int(hid)}/{kind}", "curl/8")
        except Exception:
            continue
        open(os.path.join(d, f"{int(hid)}.{kind}"), "wb").write(body)


def serve(d, port):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = self.path.split("?")[0].rstrip("/").split("/")
            name = None
            if p == ["", "sub"]:
                name = "links" if "Hiddify" in self.headers.get("User-Agent", "") else "page"
            elif len(p) == 5 and p[1] == "sub" and p[2] == "file" and p[3].isdigit() and p[4] in ("wg", "mobileconfig"):
                name = f"{p[3]}.{p[4]}"
            f = os.path.join(d, name) if name else None
            if not f or not os.path.exists(f):
                self.send_error(404)
                return
            b = open(f, "rb").read()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass

    http.server.HTTPServer(("127.0.0.1", int(port)), H).serve_forever()


if __name__ == "__main__":
    if sys.argv[1] == "save":
        save(sys.argv[2], sys.stdin.readline().strip() if sys.argv[3] == "-" else sys.argv[3], sys.argv[4:])
    else:
        serve(sys.argv[2], sys.argv[3])
