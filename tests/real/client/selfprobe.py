#!/usr/bin/env python3
# selfprobe.py SRC TARGET... : from source address SRC (a tunnel address), per target:
# tcp22 banner, tcp18080 echo, udp18054 echo, icmp ping, dns (udp 53 query).
import socket, subprocess, sys, struct, os
src = sys.argv[1]
def tcp(t, port, send=b""):
    s = socket.socket(); s.bind((src, 0)); s.settimeout(5)
    try:
        s.connect((t, port))
        if send: s.sendall(send)
        d = s.recv(40)
        return "OPEN(" + d.decode(errors="replace").strip().splitlines()[0][:20] + ")" if d else "OPEN(empty)"
    except ConnectionRefusedError: return "REFUSED(rst)"
    except socket.timeout: return "TIMEOUT"
    except OSError as e: return "ERR(%s)" % (e.strerror or e)
    finally: s.close()
def udp(t, port, payload):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((src, 0)); u.settimeout(4)
    try:
        u.sendto(payload, (t, port)); d = u.recvfrom(512)[0]; return "ANSWER(%dB)" % len(d)
    except socket.timeout: return "TIMEOUT"
    except OSError as e: return "ERR(%s)" % (e.strerror or e)
    finally: u.close()
def ping(t):
    r = subprocess.run(["ping", "-c", "2", "-W", "3", "-I", src, t], capture_output=True, text=True)
    return "REPLY" if r.returncode == 0 else "NO-REPLY"
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
for t in sys.argv[2:]:
    print("   %-15s ssh22=%-26s http18080=%-22s udp18054=%-12s icmp=%-8s dns53=%s" % (
        t, tcp(t, 22), tcp(t, 18080, b"GET / HTTP/1.0\r\n\r\n"), udp(t, 18054, b"x"), ping(t), udp(t, 53, q)))
