# Known gaps and risks (honest list)

## v1.6.0 / Vaslid VPN 1.3.0 (V-34, docs/test-evidence.md, v1.6.0 sections)

67. **Many concurrent uploads through the relay's IPsec engine** — Fixed
    and Verified. With 32 or more flows every upload stalled: fragments of
    client ESP packets shared IP ID 0, and the exit's reassembly mixed
    them up. The relay now gives each DF-cleared packet a fresh ID, and
    client SAs use a 1024-packet replay window. Real: 8/32/64 flows, ICMP
    passed or filtered, client MTU 1280/1420/1500 (V-31).
68. **Tunnel engines on lossy paths** (simulation, V-07). wg-reality
    (WireGuard over TCP) collapses at 3 % loss (TCP over TCP), while
    WireGuard and wg-hysteria2 keep working. With UDP blocked only
    wg-reality works, and when WireGuard is fingerprinted, wg-reality and
    wg-hysteria2 both work. The UI explains the choice. No single engine
    suits every network.
69. **Shared (total) speed limit, an online node that serves nothing**
    keeps a 5 % floor of the cap (gap 1, V-20). Two serving nodes reach
    their fair shares within 8–12 s.
70. **Battery drain** is measured on the emulator only. Doze keeps the VPN
    connected, and the app's wakelocks and alarms are negligible (V-30).
    Real radio and battery use needs a physical phone: NOT TESTED.
71. **IKEv1 PSK per address** (L2TP/XAuth on one IP share it): EXTERNAL
    LIMITATION of IKEv1 Main Mode (V-26, gap 8/51, unchanged).
72. **TCP half-close through Xray**: unchanged on Xray 26.11.9 (gap 59,
    V-27).
73. **Restore ends every app session** (by design, W-55): users of the app
    sign in again with their code after a restore. A device revoked after
    the backup stays revoked (V-23, fixed).
74. **Owner-reported IKEv2/WireGuard Tunnel failures on the phone**: the
    causes reproduced with Linux clients are fixed (V-01/V-02 DF, V-31 IP
    ID and replay window). Confirmation on the owner's phone is pending
    (OWNER REPORTED → to be re-checked by the owner).
75. **Hysteria2 self-signed on an IP that got its domain later** (found by the
    V-37 matrix on rc.1): fixed in rc.2, the core follows the IP's domain
    (Let's Encrypt). Verified on the real tunnel-5 exit: the client verifies
    `sni=ip3.californiatest.vaslid.com`.

## v1.3.0 / Vaslid VPN 1.0.0

58. **Google developer verification / Play Protect for the direct APK**
    (External Limitation): on a Google-certified emulator Play Protect
    rejected the in-app update of the release-signed APK
    (`INSTALL_FAILED_VERIFICATION_FAILURE`); installs over ADB are exempt.
    Google enforces developer verification for installs on certified
    devices from 2026-09-30 in Brazil, Indonesia, Singapore and Thailand and
    plans it worldwide in 2027. The owner should register the app's signing
    key (SHA-256 in `dist/android/Vaslid-VPN-SIGNER.txt`, also attached to the release) under a verified Android
    developer account; until then users may see a Play Protect warning or a
    block and need the "install anyway" path where Android offers it.
    **v1.4.0 re-test (emulator, Play Protect on):** the verdict for an
    unseen APK is now "App scan recommended"; *Scan app* sent it to Google,
    the scan answered SAFE and the in-app update 1.0.0 → 1.1.0-rc.1
    installed (`result=ALLOW`). No setting was changed. Every new APK hash
    needs that scan until the developer is verified (still External).
59. **TCP half-close through Xray** (External Limitation, Xray-core;
    re-measured v1.5.0): a client that half-closes its side (e.g.
    `printf | nc` to a server that answers after EOF) loses the answer.
    v1.4 recorded it for Shadowsocks 2022 on the app's TUN path; the
    v1.5.0 harness (`TestXrayHalfClose`, real Xray 26.11.9 server and
    client, SOCKS and HTTP client inbounds) shows it for every protocol
    measured: VLESS-WS, VMess-WS, SS-2022 and SS classic — Xray's relay ends
    the connection at the first EOF. A normal request/answer exchange works
    on all of them (control case in the same test). Browsers and apps do
    not half-close and are not affected. Fixing it means patching
    Xray-core on nodes and in the app (not done: no divergence from
    upstream); the test logs the result, so an Xray update that keeps
    half-close shows up at once. Re-measured v1.6.0 with the official
    v26.11.9, v26.10.31 and v26.2.6 binaries: unchanged.

60. **Node Xray stays on v26.3.27** — closed in v1.4.0: nodes install
    Xray v26.11.9 (GO-2026-6651 fixed). Its new default refuses private
    targets; the agent already blocks them, and the freedom outbound moved
    to `sockopt.domainStrategy`. Real regression on the Hetzner node: 24/24
    app-engine variants PASS (W-23); both online test nodes report 26.11.9.
61. **Unencrypted VLESS/Trojan** (no TLS/REALITY/VLESS encryption) to a
    public address is refused by Xray ≥ 26.11 clients (the app, and
    third-party clients once they update). The app lists such endpoints as
    unsupported with the reason (v1.4.0: unless the admin enables "Allow
    insecure Xray configurations", default off); subscription links are
    unchanged. Use REALITY or TLS inbounds for VLESS/Trojan.
62. **First connection after an IP is re-enabled** — Fixed and Verified in
    v1.6.0 (V-29). The cause: enabling or disabling an IP restarted xray,
    and a restarted xray holds every authenticated REALITY client until its
    REALITY listener has probed the target (Xray-core/REALITY: 5 s read
    deadline, then 5 s sleeps): 5–10 s for every REALITY user of the node,
    not only the re-enabled IP (measured: first OK 6.5/10.5/10.4 s after the
    enable). The address outbound and the routing rules are now applied
    live (no restart): first OK 0.61–0.77 s after the enable (the next
    probe), 0 failures after it, 0 xray restarts. Still true for any change
    that does restart xray (new core, port or transport, Xray version
    switch): REALITY clients can wait up to ~10 s right after it
    (upstream behaviour).
63. **Kernel quota backstop (plan D3)** — implemented in v1.4.0: a per-user
    kernel byte bound backs the byte lease on every plane (Xray, Hysteria2,
    WireGuard, IKEv2, XAuth, L2TP). Real overshoot within 2 % + 256 KiB of
    the lease (test-evidence session 16, W-05).
64. **In-app IKEv2** (v1.3.0: Android's built-in client, cert mode, RSA,
    server identity = host address only) — extended in v1.4.0: the app
    runs IKEv2 (cert, EAP, PSK, PSK+EAP, RSA/ECDSA) and IPsec XAuth through
    its own strongSwan charon (W-25/W-26; emulator only, a real phone was
    not tested). L2TP stays panel-only. The app shows no traffic counters
    for IPsec; the panel counts as usual.
65. **Finding 106 for L2TP/PPP** — closed in v1.4.0: tunnel-tested on the
    real Hetzner node (dev.268). From the L2TP pool the node's main IP and
    PPP gateway refuse TCP; ICMP and DNS pass; the reject counter matches
    (test-evidence session 16).
66. **Revoking one app device** — fixed in v1.4.0 (W-16): every app
    device has its own VPN credentials; revoking or signing out the device
    removes them from every node and closes that device's connections at
    once (the app's own sign-out still follows at its next heartbeat). The
    user's other devices and external clients keep working. Remaining
    limit: the subscription link is visible in the app; whatever a person
    copied from it into another client is the user's credential and needs
    a link reset. On a node whose agent is older than v1.4.0 the app uses
    the user's credentials (v1.3.0 behaviour) until the node is updated.

## v1.2.0 (measured on v1.2.0-rc.2 … rc.4 and dev builds, docs/test-evidence.md session 11)

50. **Speed limits on an IP of a second network interface** — Fixed and
    Verified (security review 97): shaped only on the main interface
    before (533 Mbit/s with 40); now 37.4 Mbit/s on the second ENI.
51. **Independent IKEv1 PSKs per IP** — Fixed and Verified (security review
    98): on a real charon the main IP's key was used for every IP; now each
    IP accepts only its own key (5/5 wrong-key attempts refused).
52. **Device-limit block outlived a limit change** — Fixed and Verified: a
    refused device stayed blocked for 10 minutes after the admin removed
    the limit; now admitted at once.
53. **Refused core change was saved** — Fixed (security review 99): the
    node check runs before the save; the PSK of an IP's XAuth/L2TP pair is
    changed in one request.
54. **IKEv2 in PSK mode next to per-IP IKEv1 keys**: the key layout is
    covered by the render test only; no PSK-mode IKEv2 core on the test
    nodes (cert mode verified on real servers). Supported with Limitation.
55. **1000 Mbit/s speed limit** could not be measured: the test path
    (Hetzner ↔ AWS Stockholm, one stream) reached about 620 Mbit/s without a
    limit (External Limitation). Overshoot measured: +0.42 MiB at 100,
    +10.8 MiB at 500 (2.2 %), +25.4 MiB at ~620 Mbit/s (2.5 %); client and
    panel agree within 0.02 MiB.
57. **Idle node collected continuously** — Fixed and Verified: idle users
    with a quota kept the agent collecting every 100 ms (28 % CPU of 2
    vCPUs on an idle node); now 11.5 %, one collection per 5 s.
56. **Byte lease split after recent use** (design, item 40): a node used in
    the last 15 minutes keeps a share of the remaining quota; a user who
    then downloads through only one node is cut early on it (measured: the
    whole quota usable again after the 15 minutes, or by connecting to the
    other node).

## v1.1.0 (measured on v1.1.0-rc.1/rc.2, docs/test-evidence.md session 10)

Status of every item: **Fixed and Verified**, **Supported with
Limitation**, **Not Supported**, **Requires Manual Device Test** or
**Requires Provider Capability**.

39. **Quota overshoot is rate × detection time** (Supported with
   Limitation). Measured on one node, single stream: 100 Mbit/s +2.3 MiB,
   394 Mbit/s +4.9 MiB, 869 Mbit/s (no speed limit) +16.1 MiB; client and
   panel agree within 0.04 MiB. The agent reads near-limit users every
   25 ms and cuts in ~10 ms; the rest is the transfer during detection. It
   happens once per quota (the user is then limited); zero is not possible
   with per-node leases and asynchronous counters.
40. **Early cut near the end of the quota** (item 31, improved, Supported
   with Limitation): while the user is active on a node, idle nodes keep at
   most 1 MiB of the rest (v1.0.2: a proportional slice, measured 1.3–1.5
   MiB early on 100 MiB at 20 Mbit/s). The user can be cut up to 1 MiB
   before the end and gets it after reconnecting. Starting a fast download
   on a node that holds only the idle slice (or a quota so small that half
   of it lasts less than the panel's ~5 s rebalance) costs one cut and a
   reconnect; nothing of the quota is lost (measured: 2000 MiB, two nodes).
41. **Shared (selected/public) IPs need agent v1.1.0** (feature
   `ip-access`); on older agents they are inactive (nobody served on them,
   fail-closed). Rolling a node back below v1.1.0 makes its shared IPs
   unusable until it is updated again (dedicated IPs keep v1.0.2's guard).
42. **Main IP access** — FIXED in v1.2.0: with a v1.2.0 agent in the
   endpoint model the main IP is an entity like the others (public,
   dedicated, selected, free, disabled); the management plane on it is never
   filtered. With a v1.1.0 agent or the v1.1.0 egress model it stays public
   and cannot be changed (a mode kept after an agent rollback still limits
   the node-wide cores: security review item 96).
43. **Member removal from an IP** — FIXED in v1.2.0: only the sessions on
   that IP's cores end; the user's sessions on other IPs continue. Measured
   on rc.2 (server-paced observer): transfer through the removed IP cut
   0.30–0.31 s after the API call, the transfer through another IP of the
   same node completed (test-evidence session 11). The v1.1.0 figure of
   6.5 s was mostly data already queued in socket buffers (client-side rate
   limit), not revocation delay.
44. **Wizard connection check** is TCP and TLS from the panel; UDP
   protocols (Hysteria2, WireGuard, IKEv2/XAuth/L2TP) are reported as
   "tested by a real client", and ports closed by the provider's firewall
   (e.g. an AWS security group) are reported, not opened (Requires
   Provider Capability: the panel holds no cloud credentials).
45. **Hetzner Floating IPs** are found by the sync only once they are
   configured on the server's interface (Hetzner requires that anyway);
   the panel holds no Hetzner token and does not call the Hetzner API.
46. **iOS Connect On Demand** profile (new): connects on Wi-Fi/cellular and
   after network changes; not a kill switch (Apple's Always-On VPN needs a
   supervised device and MDM). Generated profile validated as XML/plist;
   **Requires Manual Device Test** on an iPhone.
47. **Android Always-on / Block connections without VPN** is an OS setting
   the user turns on (guidance on the subscription page); a subscription
   cannot enable it. **Requires Manual Device Test**.
48. **Device identity** (subscription devices) is what the app sends
   (User-Agent, HWID) and can be forged; the device limit is a sharing
   deterrent. OS versions are shown only when the client states them.
49. **Release publication**: the publish job runs in the GitHub
   environment `release` (tags `v*` only). By the owner's decision there is
   no required reviewer: a `v*` tag pushed by an admin (tag rulesets)
   publishes after the build, tests, SHA256SUMS and provenance. Tags stay
   immutable.

### Status of the listed limitations (v1.1.0)

| Limitation | Status | Note |
|---|---|---|
| Cross-node aggregate speed limit | Supported with Limitation | demand-based split (item 1); not a single global shaper; v1.2.0: 40 Mbit/s total → 17.6 + 15.7 = 33.3 Mbit/s over two nodes (60 s average) |
| Dedicated IPv6 | Not Supported | owners' outbounds are IPv4-only, tunnels carry no IPv6 (item 24) |
| DNS resolver egress | Supported with Limitation | proxied DNS follows the user's egress; names resolved by the node itself use the main address (item 25) |
| Xray client port detection | Supported with Limitation | devices grouped by source address (PPP by session) |
| Hysteria2 agent dependency | Supported with Limitation | logins need the agent (item 2); agent down = new Hysteria2 logins refused (fail-closed, measured) |
| Hysteria2 self-signed certificate | Supported with Limitation | `acme` mode recommended; self-signed links carry pinSHA256 (item 6) |
| IKEv2 server identity per core | Supported with Limitation | one identity per core for every node/IP (items 13, 28) |
| strongSwan accounting during restart | Supported with Limitation | at most one poll interval of IKEv2 bytes (item 14); v1.2.0 measurement: restart during 1.48 GB charged 104.13 % (clean run 104.11 %), nothing lost |
| L2TP/XAuth PSK | Supported with Limitation | v1.2.0: one PSK per IP for both (IKEv1, enforced); different IPs independent (verified on charon, item 51) |
| PPTP | Removed in v1.2.0 | insecure (MS-CHAPv2/MPPE); cores/hosts deleted by migration 0012, usage history kept (item 9) |
| PPP shaping delay | Supported with Limitation | new PPP sessions shaped at the next collection (item 16) |
| Delayed session revocation | Supported with Limitation | node kick 2–3 s; removal from one IP 0.3 s, other IPs kept (items 32, 43) |
| Bulk operation latency | Supported with Limitation | thousands of users: 7–16 s applies (item 21) |
| systemd-networkd restart (unattended upgrades) | Supported with Limitation | agent re-applies within a minute (item 20) |
| Ubuntu 26.04 | Not Supported | installer refuses it (item 15) |
| Panel migration to another domain | Supported with Limitation | keep the old domain pointing to the new panel until nodes are re-enrolled (item 33) |
| Multi-node quota | Supported with Limitation | overshoot ≈ rate × 0.1–0.15 s per node; ≤ 1 MiB early stop (items 39–40) |
| Per-node TLS SNI | Fixed and Verified | each node/IP obtains a certificate for its own host domain (acme mode); wizard TLS only with a domain whose A record is the IP |
| iOS / Android kill switch | Requires Manual Device Test | items 46–47 |
| Cloud provider firewall (security group) | Requires Provider Capability | ports are reported, not opened (item 44) |

Hiddify (item from v1.0.2: 31 of 33 configs): with rc.2 the Hiddify
Android app 5.9.15 (emulator) reports all 44 configs of own1 working; the
unidentified failure did not reproduce. A physical phone was not used.

## v1.0.2 (measured on v1.0.2-rc.1 … rc.5, docs/test-evidence.md session 9)

31. **Quota near the end, several nodes**: a node keeps a share of the
   remaining quota (byte lease). A user idle for more than 15 minutes on
   every node gets an even split, so the first download near the end of
   the quota can be cut once at about half of what is left; the user
   reconnects and the node in use then gets the rest (measured: 200 MiB
   left, two nodes: one cut, then to the quota; overshoot +1.99 MB).
   Before v1.0.2 every reconnect was cut at half (five cuts).
32. **Revocation time**: a disabled user is kicked by the node about 2–3 s
   after the admin's action (node log); clients notice after 5–8 s (Xray:
   the client's own reconnect logic; tunnels: a silently dropped flow).
   New logins are refused at once.
33. **Panel migration to another domain**: nodes admit the agent port only
   from the addresses of the panel domain they were enrolled with (and
   addresses the panel used before). For a new domain keep the old domain's
   A record pointing to the new server until the nodes are re-enrolled, or
   reinstall the nodes from the new panel. Same-domain migrations need only
   the DNS change (tested).
34. **AWS main address**: the test node's main address is the instance's
   automatic public IPv4 (the four Elastic IPs are the dedicated ones).
   Stopping/starting the instance changes it (update DNS
   node.awstest.vaslid.com and the node address); a fifth Elastic IP avoids
   this (quota permitting).
35. **Second network interface**: the agent adds policy routing for
   dedicated addresses on another interface, but the interface and its
   addresses must be configured by the OS (cloud-init does it at boot and
   for an ENI attached later with DHCP); an address the agent has to add
   itself is put on the main interface.
36. **Node size** (v1.1.0 measurements, same-region client): t4g.small
   2.0–2.6 Gbit/s with the CPU at its limit (burstable: sustained use is
   limited by CPU credits); c7i-flex.large ~4 Gbit/s at 60–70 % CPU with
   20 users. Not a guarantee over other network paths (test-evidence
   session 10). Recommendation: burstable t-class for light use and tests,
   non-burstable 2 vCPU (c7i-flex/c7g) or larger for production traffic.
37. **Release workflow** — *fixed in v1.1.0*: tag rulesets (v* immutable,
   creation by admins only) and the `release` environment with the owner
   as required reviewer (item 49).
38. **Private repository**: the API download, token checks and failure
   messages were tested; a complete install from a private repository was
   not (no fine-grained token was available: tokens are created by the
   owner on github.com, never by the panel or by Claude).

Changed by v1.0.2: item 22 (L2TP on a dedicated IP) is **fixed**: owners
dial L2TP/IPsec on their own IP (one xl2tpd per dedicated address; tested
on Hetzner and AWS). Item 29: "Update via agent" still uses the public
release URL.

## v1.0.1 additions (measured on v1.0.1-rc.2, docs/test-evidence.md)

22. ~~**IP Pool, L2TP/IPsec**~~ (fixed in v1.0.2, see above): an owner dialed the node's **main** address for
   L2TP (xl2tpd's kernel data socket sends from the main address, so a
   session on a dedicated address never comes up). The owner's traffic still
   leaves from its own IP (verified). No per-IP L2TP hosts are created.
23. **IP Pool, Hysteria2**: per-user egress needs a core bound to the
   owner's IP (one Hysteria2 process per dedicated IP); a shared Hysteria2
   core never serves owners (it has one outbound for everybody).
24. **IP Pool, IPv6**: no dedicated IPv6. Owners' proxy outbounds are
   IPv4-only and tunnels carry no IPv6, so IPv6 never leaks the node's
   shared address, but IPv6-only destinations are unreachable for owners.
   The EC2 test instance had no IPv6, so IPv6 was verified only by config.
25. **IP Pool, DNS**: names a proxy client asks the server to resolve (Xray
   `UseIPv4`) are resolved by the node's resolver from its main address; the
   connections then leave from the owner's IP. Client-side DNS through the
   tunnel (IKEv2/WireGuard/PPP) leaves from the owner's IP.
26. **IP Pool, IPsec ingress** (v1.2.0: one strongSwan connection per IP,
   `local_addrs`, PSK per address): charon's EAP secrets are global, so an
   IKEv2 user of another IP can complete EAP on a foreign IP's connection;
   the agent terminates that IKE SA within 20–60 ms (measured) and no
   traffic is ever mapped for it. With a v1.1.0 agent: one connection per
   kind on every address (see upgrade-1.2.0.md §2).
27. **IP Pool capacity** is the provider's (Elastic IP quota, IPs per ENI);
   tested with 4 Elastic IPs on one c7i-flex.large (Free plan account: larger
   instance types refused). Load: see test-evidence.md.
28. **Server ID of IKEv2** is still per core (item 13): clients of a
   dedicated IP's host use the core's server address as Remote ID.
29. **"Update via agent"** downloads from the public release URL; nodes of a
   private repository are updated with SSH → Update or update-node.sh with
   the token file.
30. **Automatic hosts** are created when a core is activated, an inbound is
   added or a pool IP is added; cores activated before v1.0.1 do not get
   automatic hosts until they are activated again (the existing manual hosts
   keep working).

Updated for v1.0.0 (measured on rc.18, the code of v1.0.0; docs/test-evidence.md).
Supported: Ubuntu 24.04 (amd64/arm64) for panel and nodes; validated with up to
5000 extra users and 2 nodes. Out of scope of v1.0.0: Ubuntu 26.04, more than
5000 users or 2 nodes (not measured).

1. **Cross-node (aggregate) speed limit** (*shared total*). v1.6.0 (V-20),
   measured on Hetzner + AWS at 40 Mbit/s:
   - **Total:** 35–36 Mbit/s in total, 18 + 18 steady; one node alone 34.5.
   - **Start:** a node starting from idle reaches its share after 4–6 s
     alone and 8–12 s with two nodes (before: 10–20 s at the 2 Mbit/s floor).
   - **Flapping fixed:** the split now uses the last second's rate; it used a
     rate up to 10 s old, which cut a just-raised share back to 3 Mbit/s at
     every poll.
   - **Remaining:** each online node where the user is not served (e.g. a
     relay) still keeps a 5 % floor of the cap.
   Split by demand —
   the only active node gets the cap at once, several active nodes share it
   by demand (max-min fair), an idle node keeps a 5 % floor. Measured on rc.6
   over a real path with 40 Mbit/s: 38 on one node, 20 + 20 on two; a re-split
   takes ~2 poll cycles (10–20 s) and the total stays at or below the cap.
   Xray downloads are shaped on an IFB device (round 2): one TCP connection
   reaches ~95 % of the limit also on a long path (19.0 of 20, 94.8 of 100
   Mbit/s). Client uploads are still policed. Default scope is *per node*.
   v1.3.0: on one node all of a user's downloads (every protocol, device
   and interface) share one class. v1.4.0 (W-11): all of a user's uploads
   on a node (Xray, Hysteria2, tunnels, every device) share one bucket as
   well (nftables limit per user); before, a user uploading through Xray,
   Hysteria2 and a tunnel at once could reach up to 3× the rate upstream. In *total* scope a node the user starts using begins at the
   5 % floor until the re-split (measured on rc.4: first MiB in 6–10 s at
   20 Mbit/s).
1b. **Device limit** (device leases, round 2): the node itself refuses a
   device beyond the limit — at login for Hysteria2, at `ip-up` for
   L2TP, on the up event for IKEv2/XAuth (ms after the handshake),
   within ~0.2–0.7 s for Xray (no login hook in xray; measured: 0.51 s,
   131 KB through before the cut). Two new devices on two nodes within one
   poll cycle can both get in; the panel then rejects the newer one. v1.6.0
   (V-22): a node that admits a new device wakes the panel at once, which
   collects it, pushes the leases and rejects the newer device right away.
   Measured with two devices starting within the same 50 ms on Hetzner and
   AWS: the newer one was refused from the start in 4 of 6 runs, and was cut
   after 3.0 s and 4.9 s in the other two (before: 9.5 s). It cannot reach
   0: neither node can know of the other's device before it has admitted it.
   One device = one source IP (several phones behind one NAT address count
   as one device); a device that changes its address while its old session
   is still open is refused until the old one ends.
1c. **Disk full on a node** (round 2): fail-closed on every protocol — Xray
   and WireGuard remove users live, Hysteria2 and L2TP decide in the
   agent, IKEv2/XAuth secrets are removed from charon's memory (measured:
   all four refused for a disabled user while the stale files still listed
   it). Usage is kept in memory and charged once the disk has space; the
   node shows the journal error. While the agent restarts, new Hysteria2 and
   L2TP logins are refused (fail-closed). Re-verified on rc.18: 4/4
   refused on a full disk, also after an agent restart, 0 bytes in the tunnel,
   0 charged. The PPP decision is taken in `ip-pre-up`, before the interface
   comes up, and a refused interface drops all traffic (fixed in v1.0.0; on
   rc.15 ~0.16 MB passed). If an admin adds `/etc/ppp/ip-pre-up.local`,
   Ubuntu skips the `.d` scripts; the `ip-up` check still refuses then.
2. **Hysteria2 depends on the agent for logins** (auth type http on
   127.0.0.1:10086): while the agent is restarting, new Hysteria2 connections
   are refused (established ones continue). Per-user limits are per client
   flow for upload (policing) and per user for download.
3. ~~Kicks by IP affect other users behind the same IP~~ — fixed in v1.0.0:
   Xray connections are closed per client ip:port (xray's access log in
   tmpfs); measured: the other user behind the same address keeps its
   download. Remaining: a connection without a known client port (log line
   lost, or WS behind a CDN / X-Forwarded-For: xray logs port 0) is closed by
   IP — but never when another user is known on that IP.
4. **Quota overshoot** (byte leases): each node enforces its own share of
   the remaining quota locally; the overshoot is what passes between the
   counter read (100 ms near a ceiling, 25 ms in the last ~0.5 s) and the cut.
   It is **never zero**. Measured on rc.18 (2 nodes, 4 streams per node, all
   runs, plus the check on v1.0.0): +0.03–0.17 MiB at 20 Mbit/s per node,
   +2.0–9.2 MiB at 100 (max 1.8 %), +11.8–25.1 MiB at 500 (max 2.5 %),
   +3.8–14.4 MiB without a speed limit (~1.1 Gbit/s per node, max 2.9 % of
   500 MiB). With 5000 extra users: +7.8–19.6 MiB at 500,
   **+26.8–35.2 MiB without a limit (max 7 %)**. It is bounded per lease end
   (a user cannot repeat it: a held user stays out until the panel grants
   bytes that really remain). IKEv2/XAuth/L2TP are read at the 1–5 s
   collections (lower rates). An early hold would deny bytes the user paid
   for; not adopted.
11. *(v1.0.1: automatic hosts set the SNI of Let's Encrypt inbounds to the
   node's/IP's own domain; Hosts → Check connection shows a mismatch)*
   **Per-node TLS domains** come from the host SNI: a TLS (ACME) inbound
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
8. **L2TP + IPsec XAuth** on one IP must share the PSK (IKEv1 limitation, enforced; v1.2.0: per IP, before per node).
9. **PPTP removed in v1.2.0** (MS-CHAPv2/MPPE, insecure). A rollback to
   v1.1.0 restores PPTP cores only from a backup taken before the upgrade.
10. **Single admin session store in SQLite**; no SSO.
15. **Ubuntu 26.04 is not supported yet.** The installer refuses it (only
   24.04 is validated); some providers now offer 26.04 as the default image.
   Panel support is likely simple (static binary); node support needs
   strongSwan/xl2tpd/kernel-module validation.
16. **New L2TP sessions** are shaped at the next collection
   (≤ 5 s); IKEv2/XAuth are shaped at once (VICI events), Xray/WireGuard/
   Hysteria2 by configuration.
17. **Real devices**: confirmed by the owner on an iPhone in the earlier
   environment (IKEv2 accounting, Hysteria2 in V2Box); Android, Windows and
   IKEv2 PSK mode are untested; the n3/p2 results come from Linux clients.
18. ~~The three main servers still run alpha.4~~ — obsolete: the earlier
   environment's servers were replaced; the three current test servers run
   rc.15.
19. **Revocation of open sessions** (disable, delete, expiry): the node
   removes the user and closes its open connections itself — Xray at the
   apply (rc.18: 0.37–0.50 s, 1.9–2.1 s with 5000 extra users); IKEv2/XAuth,
   L2TP and Hysteria2 sessions the panel has already seen are kicked at
   once, newer ones at the node's next collection (rc.18: IKEv2 SA ended
   4.4–6.3 s after the disable). New logins are refused immediately.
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

## v1.7.0

75. **IPsec endpoints are not in the app endpoint harness** (no IKE client
    in the app engine): covered by `tests/real/client/ipsecmatrix.sh`
    instead (11/11 PASS, session 20), which is a Linux kernel client, not
    the app's strongSwan helper.
76. **IPsec on the test emulator** fails the HTTPS check after the SA is up
    with 1.3.0 and 1.4.0 alike (the test machine's network today): IPsec in
    the 1.4.0 APK and the ping protection while IPsec is up need the
    owner's phone. EXTERNAL LIMITATION (environment).
77. **Built-in IKEv2 client** (Android's own VPN, used when the helper is not
    available): the app cannot send pings past it (marked "measured inside
    the VPN") and gets no traffic counters. EXTERNAL LIMITATION.
78. **SNI filtering on the owner's network** (F-170-05): TLS endpoints with
    `*.vaslid.com` names timed out at the ClientHello during the owner's
    test, QUIC did not arrive. Fragmentation, REALITY and Salamander are the
    answers; which one works there needs the phone. OWNER REPORTED.
79. **Three ENIs on one EC2** (§21) and a separate test subscription domain
    (§19): not done in this session. NOT TESTED.
80. **IPsec clients on ip4 (the exit address shared with tunnel 4's
    wg-hysteria2 carrier)**: an intermittent download stall (0 bytes for
    30 s; SA, DNS, upload and HTTPS POST fine) in 7 of about 25 runs in
    session 20, on rc.1 and stable. During a stall the exit counts
    `IpFragFails` and sends ICMP "fragmentation needed", so a full-size
    packet towards the client takes a 1280-MTU path; the other IPsec
    addresses never stalled. One run with inner MTU 1280 on ip4 was clean
    (a single run: not yet a proven workaround). Root cause open. PARTIAL.

