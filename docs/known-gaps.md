# Known gaps and risks (honest list)

Updated after the real-server validation of session 2 (docs/test-evidence.md).

1. **Speed limits are per node.** A user connected to two nodes at the same
   time gets the limit on each node (measured 2 × 4.9 Mbit/s at 5 Mbit/s).
   Quota and device limits are global. A global speed limit would need the
   nodes to share live per-user rates (or split the limit by active nodes).
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. **Kicks by IP affect other users behind the same IP**: closing the sockets
   of a kicked/cut-off Xray user (`ss -K`) also resets connections of other
   users sharing that public IP (they reconnect immediately). Before this, a
   restart dropped every user of the node.
4. **Quota overshoot** up to one collection cycle (10 s agent + 5 s panel):
   measured 8 MB at 2 MB/s on 2 nodes.
11. **Per-node TLS domains** come from the host SNI: a TLS (ACME) inbound
   used on several nodes needs a host per node whose SNI is that node's
   domain; otherwise the node requests the inbound SNI (node 1's domain).
12. Adding a user with a speed limit (or changing it) still restarts xray
   on the node (new shaped outbound); quota cut-offs and disables do not.
5. **IKEv2 PSK mode, iOS/Android/Windows native clients** not yet tested on
   real devices (Linux strongSwan/xl2tpd/pptp clients were used).
6. **Panel update rollback and node update rollback** are implemented but the
   failure path has not been forced on a real server yet.
7. **WARP registration, GeoIP lookups via third parties, Clash/sing-box
   subscription formats, IPv6 client pools** — unchanged from session 1.
8. **L2TP + IPsec XAuth** on one node must share the PSK (IKEv1 limitation, enforced).
9. **PPTP is insecure** (MS-CHAPv2/MPPE). It is offered only for legacy
   devices, off by default, with a warning on the subscription page.
10. **Single admin session store in SQLite**; no SSO.
