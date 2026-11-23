# Known gaps and risks (honest list)

Updated after session 4 (docs/test-evidence.md).

1. **Shared speed limit is an even split** (setting *total*): the limit is
   divided by the number of nodes the user is connected to, not by actual
   demand, and a re-split takes one poll (~5 s). Default scope is per node.
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. **Kicks by IP affect other users behind the same IP**: closing the sockets
   of a kicked/cut-off Xray user (`ss -K`) also resets connections of other
   users sharing that public IP (they reconnect immediately). Before this, a
   restart dropped every user of the node.
4. **Quota overshoot** = user's speed × detection delay. The delay is the
   agent collection interval (≤ 5 s) + the panel poll (≤ 5 s) + pushing the
   new state and the kick (~1 s): about 6 s on average, at most ~11 s.
   Measured: 8 MB at 2 MB/s (Xray, 2 nodes), 19 MB at 3 MB/s (VLESS-Vision,
   alpha.7). Set limits accordingly; a user at 100 Mbit/s can exceed the limit
   by up to ~130 MB. (Before alpha.7 VLESS Vision connections were charged
   only when they closed — fixed.)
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
