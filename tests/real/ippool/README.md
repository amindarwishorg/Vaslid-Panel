# IP pool / v1.0.1 real-server tests (session 8)

Run on the test client host (here: the test panel host). Every script takes
the subscription URL of a test user (never stored in the repository) and
routes only the echo observer's test ports through a tunnel, so the
management path is never tunnelled.

- `../echo` — independent egress observer (TCP 18080, plain UDP 18054)
- `egress_test.sh NAME SUB` — every Xray/Hysteria2 config of the user through Hiddify core: TCP and UDP egress address
- `wg_test.sh NAME SUB|FILE HOSTID` — WireGuard in a network namespace: TCP, UDP, metadata service
- `ike_test.sh NAME SUB HOSTID ADDR` — IKEv2 (PSK + EAP), sockets bound to the virtual IP
- `ppp_test.sh NAME xauth|l2tp|pptp ADDR` (credentials on stdin) — XAuth, L2TP/IPsec, PPTP
- `tamper_test.sh SUB_A SUB_B SUB_SHARED` — using another owner's address or core
- `load_test.sh` — concurrent downloads, one Xray client per user
- `xff_test.sh`, `xff_case.sh` — X-Forwarded-For cases A/B/C (with `../panel-host/xffproxy`)
- `hz_test.sh` — migrated v1.0.0 hosts and the group rule on a non-pool node
- `socks5udp.py` — UDP through SOCKS5 (UDP ASSOCIATE)
Results: docs/test-evidence.md, session 8.
