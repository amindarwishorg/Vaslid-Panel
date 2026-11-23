# Known gaps and risks (honest list)

Updated after session 4 (docs/test-evidence.md).

1. **Cross-node (aggregate) speed limit is only approximate.** Default:
   the limit applies on **each node independently** (a user on 2 nodes can
   get 2×). The *shared total* setting splits the limit **evenly** across the
   nodes the user currently has sessions on (8 Mbit/s → 7.0 alone, ~3.5 + ~4
   on two nodes, measured); it does not follow actual demand (a user idle on
   one node still reserves half there) and a re-split takes about one poll
   (~5 s). A demand-based global limiter is not implemented.
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. **Kicks by IP affect other users behind the same IP**: closing the sockets
   of a kicked/cut-off Xray user (`ss -K`) also resets connections of other
   users sharing that public IP (they reconnect immediately). Before this, a
   restart dropped every user of the node.
4. **Quota overshoot** (byte leases, session 7): each node enforces its own
   share of the remaining quota locally, so the overshoot is only what passes
   between the watch read (every 0.25–0.5 s) and the cut (~50 ms), per node:
   measured on 2 nodes +0.24 MiB at 5 Mbit/s, +3.3 MiB at 20, +4.7 MiB at 100,
   +38 MiB at 500 Mbit/s per node, +46…148 MiB with no speed limit
   (~1 Gbit/s+ per node). IKEv2/XAuth/L2TP/PPTP are watched at the 1–5 s
   collection (their rates are lower). When one node is exhausted first, a
   client may be cut there and must reconnect to use its new share.
11. **Per-node TLS domains** come from the host SNI: a TLS (ACME) inbound
   used on several nodes needs a host per node whose SNI is that node's
   domain; otherwise the node requests the inbound SNI (node 1's domain).
12. Adding a user with a speed limit (or changing it) still restarts xray
   on the node (new shaped outbound); quota cut-offs and disables do not.
5. **Real devices**: the owner connected an iPhone (IKEv2, V2Box, Hiddify);
   Android, Windows and IKEv2 PSK mode are untested; V2Box with the new
   Hysteria2 certificate mode must be re-tested by the owner.
6. **Hysteria2 self-signed mode** (default for cores created before alpha.4)
   only works in clients that honour `pinSHA256`; switch cores to the
   Let's Encrypt mode (needs a domain per node and free port 80).
13. **IKEv2 server identity is per core**, not per node: all nodes present the
   certificate/ID of the core's server address (works, but a per-node ID
   would need per-node certificates).
14. **strongSwan restart loses at most one poll interval** of IKEv2 bytes if
   charon is killed before it reports the SAs (a graceful restart reported
   everything in the test).
7. **WARP registration, GeoIP lookups via third parties, Clash/sing-box
   subscription formats, IPv6 client pools** — unchanged from session 1.
8. **L2TP + IPsec XAuth** on one node must share the PSK (IKEv1 limitation, enforced).
9. **PPTP is insecure** (MS-CHAPv2/MPPE). It is offered only for legacy
   devices, off by default, with a warning on the subscription page.
10. **Single admin session store in SQLite**; no SSO.
15. **Ubuntu 26.04 is not supported yet.** The installer refuses it (only
   24.04 is validated); some providers now offer 26.04 as the default image.
   Panel support is likely simple (static binary); node support needs
   pptpd/strongSwan/kernel-module validation.
16. **New PPP (L2TP/PPTP) sessions** are shaped at the next collection
   (≤ 5 s); IKEv2/XAuth are shaped at once (VICI events), Xray/WireGuard/
   Hysteria2 by configuration.
17. **Real devices**: confirmed by the owner on an iPhone in the earlier
   environment (IKEv2 accounting, Hysteria2 in V2Box); Android, Windows and
   IKEv2 PSK mode are untested; the n3/p2 results come from Linux clients.
18. **The three main servers still run alpha.4** (not updated during these
   tests on purpose); they lack the alpha.5–alpha.8 fixes (VLESS-Vision quota,
   SS-2022 server-key access, IKEv2 shaping, backup/restore fixes) until the
   owner approves updating them.
