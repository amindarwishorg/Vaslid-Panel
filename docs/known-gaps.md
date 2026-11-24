# Known gaps and risks (honest list)

Updated after session 7, round 2 (rc.15; docs/test-evidence.md).

1. **Cross-node (aggregate) speed limit** (*shared total*): split by demand —
   the only active node gets the cap at once, several active nodes share it
   by demand (max-min fair), an idle node keeps a 5 % floor. Measured on rc.6
   over a real path with 40 Mbit/s: 38 on one node, 20 + 20 on two; a re-split
   takes ~2 poll cycles (10–20 s) and the total stays at or below the cap.
   Xray downloads are shaped on an IFB device (round 2): one TCP connection
   reaches ~95 % of the limit also on a long path (19.0 of 20, 94.8 of 100
   Mbit/s). Client uploads are still policed. Default scope is *per node*.
1b. **Device limit** (device leases, round 2): the node itself refuses a
   device beyond the limit — at login for Hysteria2, at `ip-up` for
   L2TP/PPTP, on the up event for IKEv2/XAuth (ms after the handshake),
   within ~0.2–0.7 s for Xray (no login hook in xray; measured: 0.51 s,
   131 KB through before the cut). Two new devices on two nodes within one
   poll cycle can both get in; the panel then rejects the newer one (~4 s).
   One device = one source IP (several phones behind one NAT address count
   as one device); a device that changes its address while its old session
   is still open is refused until the old one ends.
1c. **Disk full on a node** (round 2): fail-closed on every protocol — Xray
   and WireGuard remove users live, Hysteria2 and L2TP/PPTP decide in the
   agent, IKEv2/XAuth secrets are removed from charon's memory (measured:
   all four refused for a disabled user while the stale files still listed
   it). Usage is kept in memory and charged once the disk has space; the
   node shows the journal error. While the agent restarts, new Hysteria2 and
   L2TP/PPTP logins are refused (fail-closed). Re-verified on rc.15: 4/4
   refused, 0 charged. **PPP window:** L2TP/PPTP are refused in pppd's
   `ip-up` hook, i.e. after the interface is up; in the PPTP test ~0.16 MB
   reached the client in those milliseconds (not charged). Deciding in
   `ip-pre-up` (interface not yet up) would close it — next step.
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. **Kicks by IP affect other users behind the same IP**: closing the sockets
   of a kicked/cut-off Xray user (`ss -K`) also resets connections of other
   users sharing that public IP (they reconnect immediately). Before this, a
   restart dropped every user of the node.
4. **Quota overshoot** (byte leases): each node enforces its own share of
   the remaining quota locally; the overshoot is what passes between the
   100 ms counter read and the cut. It is **never zero**. Measured on rc.15
   (2 nodes, 4 streams per node, maximum of the runs): **+0.64 MiB** at
   20 Mbit/s per node, **+3.5 MiB** at 100, **+14.4 MiB (1.4 %)** at 500,
   **+23 MiB (4.6 % of 500 MiB)** without a speed limit (~1.1 Gbit/s per
   node). With 5000 extra users on the nodes: +17.3 MiB at 500 Mbit/s and
   **+72 MiB (14 %) without a speed limit** (the cut takes 125–212 ms on a
   loaded node). IKEv2/XAuth/L2TP/PPTP are read at the 1–5 s collections
   (lower rates). An early hold (before the ceiling) would remove most of it
   but deny bytes the user paid for; not adopted.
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
18. ~~The three main servers still run alpha.4~~ — obsolete: the earlier
   environment's servers were replaced; the three current test servers run
   rc.15.
19. **Revocation of open sessions** (disable, delete, expiry, quota): the
   node removes the user and closes its open connections itself (Xray at the
   apply, every other protocol at the next collection); measured on rc.15:
   Xray 0.36–0.38 s, IKEv2 0.8–1.8 s after the admin's action; with 5000
   extra users 2.0 s and 2.6 s. Closing Xray sockets is per source IP: other
   users behind the same IP reconnect (item 3).
20. **Automatic OS upgrades restart systemd-networkd** (seen on all three
   servers). Nodes are unaffected (the agent's interfaces are not managed by
   networkd; checked after the restarts), but a host that is also an IPsec
   *client* loses charon's `lookup 220` rule — this broke the test client
   (traffic bypassed the tunnel, correctly charged 0); the test harness now
   re-adds the rule and verifies egress by traffic.
21. **Very large bulk operations** (thousands of users created/deleted at
   once): node applies take 7–16 s (strongSwan loads/unloads ~10,000
   secrets, xray adds/removes thousands of users); collection and leases keep
   running meanwhile (rc.11 fix), nodes in sync within ~30 s.
