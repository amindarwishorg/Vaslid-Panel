#!/usr/bin/env python3
"""appload.py: load on the app download and App API of a TEST panel (Z-39).

Reads the subscription URL of a test user (app access and downloads
enabled) from stdin, never prints it. Phases:
  1. subscription page (HTML, app section) GETs at concurrency C
  2. GET /api/app/v1/info (unauthenticated) at concurrency C
  3. one download ticket from the page form, then D concurrent full GETs
     and D ranged GETs of that ticket (counted once by the panel)
Prints request counts, errors, latency percentiles and throughput.
Usage: python3 -I appload.py [C=50] [N=2000] [D=20] < sub_url
"""
import concurrent.futures as cf
import hashlib
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request

C = int(sys.argv[1]) if len(sys.argv) > 1 else 50
N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
D = int(sys.argv[3]) if len(sys.argv) > 3 else 20
SUB = sys.stdin.readline().strip()
u = urllib.parse.urlsplit(SUB)
BASE = f"{u.scheme}://{u.netloc}"
CTX = ssl.create_default_context()
UA = "Mozilla/5.0 (Linux; Android 15) appload"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def get(url, headers=None, method="GET", data=None, opener=None):
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": UA, **(headers or {})})
    t = time.monotonic()
    try:
        with (opener or urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))).open(req, timeout=120) as r:
            n = 0
            h = hashlib.sha256()
            while True:
                b = r.read(1 << 16)
                if not b:
                    break
                n += len(b)
                h.update(b)
            return r.status, n, time.monotonic() - t, h.hexdigest(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, 0, time.monotonic() - t, "", e.headers
    except Exception as e:  # noqa: BLE001
        return f"ERR {type(e).__name__}", 0, time.monotonic() - t, "", None


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p))] if v else 0


def run(name, fn, n, c):
    t0 = time.monotonic()
    with cf.ThreadPoolExecutor(c) as ex:
        res = list(ex.map(lambda _: fn(), range(n)))
    el = time.monotonic() - t0
    codes = {}
    for r in res:
        codes[r[0]] = codes.get(r[0], 0) + 1
    lat = [r[2] for r in res]
    by = sum(r[1] for r in res)
    print(f"{name}: {n} req, conc {c}, {el:.1f} s, {n/el:.0f} req/s, codes {codes}, "
          f"p50 {pct(lat,.5)*1000:.0f} ms p95 {pct(lat,.95)*1000:.0f} ms p99 {pct(lat,.99)*1000:.0f} ms, "
          f"{by/1048576:.1f} MiB ({by*8/el/1e6:.0f} Mbit/s)")
    return res


page = lambda: get(SUB, {"Accept": "text/html"})
pres = run("subscription page", page, N // 4, C)
limited = sum(1 for r in pres if r[0] == 429)
run("app info", lambda: get(BASE + "/api/app/v1/info"), N, C)

# the page allows 120 requests per client IP per minute (internal/api/sub.go):
# after a limited burst, wait for the window before the page form is read
if limited:
    print(f"  {limited} answered 429 by the page's per-IP limit; waiting 61 s")
    time.sleep(61)

# one ticket through the page form (csrf from the page)
req = urllib.request.Request(SUB, headers={"User-Agent": UA, "Accept": "text/html"})
body = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX)).open(req, timeout=60).read().decode()
m = re.search(r'<form[^>]*action="([^"]*app/ticket)"[^>]*>.*?name="csrf"\s+value="([^"]+)"', body, re.S) or \
    re.search(r'<form[^>]*action="([^"]*app/ticket)"[^>]*>.*?value="([^"]+)"\s+name="csrf"', body, re.S)
if not m:
    print("no download form on the page (app access or downloads disabled?)")
    sys.exit(1)
action = urllib.parse.urljoin(SUB, m.group(1))
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect)
code, _, _, _, hdr = get(action, {"Content-Type": "application/x-www-form-urlencoded"}, "POST",
                         urllib.parse.urlencode({"csrf": m.group(2)}).encode(), op)
loc = hdr.get("Location") if hdr else None
if code != 303 or not loc:
    print(f"ticket request: {code}")
    sys.exit(1)
dl = urllib.parse.urljoin(SUB, loc)
full = run("APK full downloads, one ticket", lambda: get(dl), D, D)
hashes = {r[3] for r in full if r[0] == 200}
print(f"  distinct sha256 of the 200 responses: {len(hashes)}")
run("APK ranged GETs (resume), one ticket", lambda: get(dl, {"Range": "bytes=1000000-1999999"}), D, D)
run("APK HEAD", lambda: get(dl, method="HEAD"), D, D)
