#!/usr/bin/env python3
# socks5udp.py PROXY_PORT ECHO_IP ECHO_PORT -> source address seen by the plain UDP echo (UDP through SOCKS5)
import socket, struct, sys, os
pp, eip, eport = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
t = socket.create_connection(("127.0.0.1", pp), timeout=8)
t.sendall(b"\x05\x01\x00"); assert t.recv(2) == b"\x05\x00"
t.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", 0))
r = t.recv(64); assert r[1] == 0, "associate refused"
rip, rport = socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0]
if rip == "0.0.0.0": rip = "127.0.0.1"
q = b"vaslid-udp-echo"
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(8)
u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(eip) + struct.pack(">H", eport) + q, (rip, rport))
d, _ = u.recvfrom(2048)
print(d[10:].decode().strip())
