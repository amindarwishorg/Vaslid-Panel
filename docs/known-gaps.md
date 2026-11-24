# Known gaps and risks (honest list)

Updated after session 4 (docs/test-evidence.md).

1. **Cross-node (aggregate) speed limit** (*shared total*): split by demand —
   the only active node gets the cap at once, several active nodes share it
   by demand (max-min fair), an idle node keeps a 5 % floor. Measured on rc.6
   over a real path with 40 Mbit/s: 38 on one node, 20 + 20 on two; a re-split
   takes ~2 poll cycles (10–20 s) and the total stays at or below the cap.
   Download limits are enforced by policing: a single TCP flow reaches only
   part of its share on long paths (measured 13 of 20 and 25 of 38 Mbit/s
   through one node). Default scope is still *per node*.
1b. **Device limit reacts within one poll cycle**, not instantly: measured on
   2 nodes (rc.2) the extra device was cut 3.9 s after it connected (panel
   decision ~4–5 s after the first packet, agent kick ~0.3 s). At line rate an
   extra device can therefore move data for those seconds (measured: 20 MB at
   ~1 Gbit/s before the cut); with a 4 Mbit/s limit, 1.16 MB.
1c. **Disk full on a node**: usage is kept in memory and charged once the
   disk has space; Xray, WireGuard and Hysteria2 still enforce leases and
   cut-offs (live API / `wg set` / agent auth). IKEv2/XAuth/L2TP/PPTP sessions
   are cut, but a held user can log in again until the disk has space, because
   their credentials are config files that cannot be rewritten. The node shows
   the journal error in the panel.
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
12. ~~Adding a speed limit restarted xray~~ — fixed (live `ado`/`adrules`/
   `rmo`; verified on 2 real nodes, xray PID unchanged).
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
