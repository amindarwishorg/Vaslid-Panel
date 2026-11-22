# Known gaps and risks (honest list)

Updated after the real-server validation of session 2 (docs/test-evidence.md).

1. **Single node only.** Shared quota, device limits and node install were
   exercised with one panel and one node. Multi-node behaviour (quota summed
   across nodes, device limit across nodes, SSH install of a second node) is
   covered by automated tests only until a second node server is available.
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. **Kicks by IP affect other users behind the same IP**: closing the sockets
   of a kicked/cut-off Xray user (`ss -K`) also resets connections of other
   users sharing that public IP (they reconnect immediately). Before this, a
   restart dropped every user of the node.
4. **Quota overshoot** up to one collection cycle (10 s agent + 5 s panel):
   ~15 MB at 1 MB/s.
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
