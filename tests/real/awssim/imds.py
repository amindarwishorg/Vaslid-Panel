#!/usr/bin/env python3
"""IMDSv2 mock for the AWS topology simulation (tests/real/awssim).

Serves the EC2 instance-metadata paths the Vaslid agent reads, from a JSON
state file that awssim.sh edits for hot-add scenarios (new ENI, new EIP,
secondary private IP, main public IP change). IMDSv2 only: a GET without a
token from PUT /latest/api/token is refused with 401, like an instance with
"HttpTokens: required". SIMULATION — not AWS.

    imds.py STATE.json [BIND_ADDR] [PORT]
"""
import http.server
import json
import secrets
import sys
import time

STATE = sys.argv[1]
BIND = sys.argv[2] if len(sys.argv) > 2 else "169.254.169.254"
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 80
TOKENS = {}  # token -> expiry


def load():
    with open(STATE) as f:
        return json.load(f)


def meta(path):
    s = load()
    macs = {e["mac"]: e for e in s["enis"]}
    if path == "instance-id":
        return s["instance_id"]
    if path == "instance-type":
        return s.get("instance_type", "c7i-flex.large")
    if path == "placement/region":
        return s.get("region", "us-west-1")
    if path in ("local-ipv4",):
        return s["enis"][0]["primary"]
    if path == "public-ipv4":
        e = s["enis"][0]
        for pub, priv in e.get("assoc", {}).items():
            if priv == e["primary"]:
                return pub
        return None
    if path == "mac":
        return s["enis"][0]["mac"]
    if path in ("network/interfaces/macs", "network/interfaces/macs/"):
        return "\n".join(m + "/" for m in macs)
    pre = "network/interfaces/macs/"
    if path.startswith(pre):
        rest = path[len(pre):]
        mac, _, key = rest.partition("/")
        e = macs.get(mac)
        if e is None:
            return None
        if key in ("", "/"):
            return "device-number\ninterface-id\nipv4-associations/\nlocal-ipv4s\nmac\nsubnet-ipv4-cidr-block"
        if key == "device-number":
            return str(s["enis"].index(e))
        if key == "interface-id":
            return e["eni"]
        if key == "mac":
            return mac
        if key == "local-ipv4s":
            return "\n".join(e["locals"])
        if key == "subnet-ipv4-cidr-block":
            return s.get("subnet", "172.31.16.0/20")
        if key in ("ipv4-associations", "ipv4-associations/"):
            a = e.get("assoc", {})
            return "\n".join(a) if a else None
        if key.startswith("ipv4-associations/"):
            return e.get("assoc", {}).get(key[len("ipv4-associations/"):])
    return None


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=""):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_PUT(self):
        if self.path != "/latest/api/token":
            return self.send(404)
        try:
            ttl = int(self.headers.get("X-aws-ec2-metadata-token-ttl-seconds", "0"))
        except ValueError:
            ttl = 0
        if not 1 <= ttl <= 21600:
            return self.send(400)
        t = secrets.token_urlsafe(32)
        TOKENS[t] = time.time() + ttl
        self.send(200, t)

    def do_GET(self):
        t = self.headers.get("X-aws-ec2-metadata-token", "")
        if TOKENS.get(t, 0) < time.time():
            return self.send(401)
        if not self.path.startswith("/latest/meta-data/"):
            return self.send(404)
        v = meta(self.path[len("/latest/meta-data/"):])
        if v is None:
            return self.send(404)
        self.send(200, v)


http.server.ThreadingHTTPServer((BIND, PORT), H).serve_forever()
