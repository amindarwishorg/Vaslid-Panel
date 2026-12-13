# Changelog

All notable changes of Vaslid Panel. Versions follow [semver](https://semver.org);
`-alpha.N` and `-rc.N` releases are pre-releases (not production-ready, see
[docs/release-readiness.md](docs/release-readiness.md)). Every release on GitHub
carries the installers, bundles, `SHA256SUMS` and four checksum-pinned commands.

## [1.7.0] — 2026-12-13

Minor release; schema 18 → 19 (additive). Update the panel, then every node (exit
nodes first, then the relay). Vaslid VPN Android 1.4.0 ships with this release.
Upgrade notes: [docs/upgrade-1.7.0.md](docs/upgrade-1.7.0.md).

- **Every app endpoint tested one by one** with a new harness
  (`android/engine/cmd/epmatrix`) that signs in like the app and runs each endpoint
  with the app's engine: 53 of 53 runnable endpoints pass on the test servers
  (before: 45), from a datacentre — the owner's phone results stay separate.
- **Relay tunnel fixes** (owner report: `ip-13-56-219-193-wireguard` fails):
  - carrier sockets dropped kernel WireGuard bursts: the agent raises the UDP
    buffer defaults; WireGuard through wg-hysteria2 uploads again;
  - wg-reality carries WireGuard as a framed TCP stream (agent `tunframe`) instead
    of Xray's lossy UDP pipe: uploads 10–15 Mbit/s instead of stalling;
  - Shadowsocks TCP and UDP of one port share one relay port: UDP and DNS work
    through tunnels again.
- **Hysteria2 obfuscation** (Salamander) verified end to end in the app engine and
  through the relay; recommended where QUIC is filtered.
- **App management:** refresh policy (manual / on open / before connect / periodic),
  "refresh every user's protocols" with per-device status, Welcome / Maintenance /
  Update popups (texts, dates, counts, reset, required update only with a published
  APK), hide unsupported endpoints, hide the service address at sign-in, Legal
  section options (hide from Account, title, labels, order; licences always
  reachable), 15 more customisable app texts.
- **Names follow a changed main address** (after an AWS stop/start the cores kept
  the old IP in their names).
- **Vaslid VPN 1.4.0:** pings per tab (independent jobs, shared limit, no bleed
  between tabs), always outside the VPN (also while IPsec is connected), optional
  sort by delay; notification with live speed, session totals and elapsed time,
  private on the lock screen; panel popups; periodic refresh with JobScheduler.

## [1.6.0] — 2026-12-13

Minor release; schema 17 → 18 (additive). Update the panel, then every node (exit
nodes first, then the relay): the tunnel, IP and Xray fixes are in the agent.
Vaslid VPN Android 1.3.0 ships with this release.
Upgrade notes: [docs/upgrade-1.6.0.md](docs/upgrade-1.6.0.md).

- **Relay tunnels fixed for uploads and many flows** (owner report: IKEv2 Tunnel and
  WireGuard Tunnel fail; real tests with Linux clients):
  - a client's full-size DF packets (userspace WireGuard, kernel IPsec, QUIC) did not
    fit the tunnel and the "fragmentation needed" answer is filtered on mobile
    networks: connected, exit IP shown, every upload stalled. The relay fragments
    them inside the tunnel;
  - with 32 or more concurrent uploads through the IPsec engine every flow stalled:
    the fragments shared IP ID 0 and the exit mixed them up. Each packet gets a
    fresh ID; client IPsec SAs use a 1024-packet replay window. Verified with
    8/32/64 flows, ICMP passed or filtered, client MTU 1280/1420/1500;
  - a disabled tunnel releases UDP 500/4500, and conntrack entries of ports that
    change tunnel are flushed (IKE retries kept going to the old exit).
- **Two new tunnel engines**: wg-reality (WireGuard over VLESS+REALITY/TCP, for
  blocked UDP) and wg-hysteria2 (WireGuard over Hysteria2/QUIC, for lossy paths
  and fingerprinted WireGuard), with the engine choice explained in the UI and
  an Iran-like network *simulation* (not a test from Iran) in the evidence.
  Several tunnels on one relay; one holds UDP 500/4500.
- **Adding an IP while the node runs** (AWS EIP/ENI, Hetzner Floating IP): the
  agent configures provider-assigned addresses on the OS, discovery lists missing
  ones with "Configure on the node OS", the wizard waits for Let's Encrypt and shows
  per-inbound certificate state (no false "TLS error"), the ACME challenge works
  when port 80 is taken, readiness per IP. Guides: docs/add-ip-guide.md (fa/en).
  Automatic IKEv2 and Hysteria2 cores of an IP with a domain use Let's Encrypt
  (Android refuses self-signed IKEv2 certificates; Hysteria2 links no longer need
  `insecure=1`). Existing ones switch when the IP gets a domain, at
  re-provisioning and at panel start. A core whose SNI or certificate the admin
  set is left alone.
- **Xray version manager** (per node): official releases with stable / pre-release /
  recommended / vulnerable / incompatible marks, install, downgrade, rollback, back to
  bundled; optional automatic updates (off by default, stable only, staged one node at
  a time, the first failure stops the round). Checksum, config test and smoke test,
  switch back on failure; node and panel updates keep the choice.
- **Live changes without stalls**: enabling or disabling a pool IP is applied to
  Xray live; before, the restart stalled every REALITY client of the node 5–10 s.
- **Limits react faster**: a node that admits a new device wakes the panel, so the
  device limit holds across nodes within seconds (often at once); a shared (total) speed
  cap is re-split within seconds when a user starts on another node.
- **Restore**: a device revoked after the backup stays revoked (its link too).
- **App settings**: Legal section with operator information, optional "hide the
  verified exit IP" (display only), app texts customisable with preview and reset.
- **Vaslid VPN 1.3.0** (Android): applies the panel's Legal, exit-IP and text
  settings. Upgrades from 1.0.0/1.1.0/1.2.0 keep the login.
- Measured, unchanged: TCP half-close is lost inside Xray-core (known gap 59);
  IKEv1 PSK per address (gap 8/51). Known gaps 67–74 (docs/known-gaps.md).

## [1.5.0] — 2026-12-12

Minor release; schema 16 → 17 (additive). Update the panel, then every node (the
IKEv2 fixes are in the agent). Vaslid VPN Android 1.2.0 ships with this release.
Upgrade notes: [docs/upgrade-1.5.0.md](docs/upgrade-1.5.0.md).

- **IKEv2 fixed on every path found failing** (real tests, test-evidence session 18):
  - `.sswan` / `.mobileconfig` for ACME (Let's Encrypt) cores pinned the panel's
    placeholder certificate: every strongSwan/iOS import failed authentication. No pin
    for publicly trusted certificates; verified with the official strongSwan client.
  - Through a WireGuard relay tunnel the IKE SA came up but no data passed: decrypted
    packets inherited the tunnel's mark on the exit node. The mark is cleared.
  - ESP-in-UDP did not fit the tunnel: IPsec clients behind a relay get the tunnel MTU
    − 88 (app helper, `.sswan`), and the exit clamps their MSS.
  - The IPsec tunnel engine now carries IKEv2, XAuth and L2TP (strict mode, exit agent
    1.5.0): client children are bound to the tunnel's XFRM interface. Before they were
    not carried (XfrmInNoPols).
  - Direct on a path below 1464 bytes without ICMP (common behind filtering, PPPoE or
    another VPN) TCP stalled after the first ~1300 bytes: the node clamps IPsec clients
    to MSS 1320 (was 1360) and the app's helper uses Android's IKEv2 MTU (1360).
- **External devices**: optional per-device subscription links with their own
  credentials for V2Box and other clients (user → App). Each counts as one device for
  the device limit wherever it connects from, is revoked on its own (≈1 s on the nodes,
  the link answers 404) and gets a new link with a link reset. The user's main link is
  unchanged. An address refused as an extra device no longer cuts a device credential
  behind the same address (Xray and Hysteria2).
- **Relay tunnels**: only one tunnel per relay address can hold UDP 500/4500; the
  tunnel page names the holder. Changing, disabling or rotating one tunnel leaves the
  others untouched (verified with two tunnels on one relay, relay reboot included).
- **App settings → About**: title, brand text, website, support and source link of the
  app's About section, each optional; the legal section (licences, official source) is
  always shown.
- **Vaslid VPN 1.2.0** (Android): server and protocol tabs (Xray first; empty groups
  hidden; switching tabs never disconnects), real ping with setup time and round trip
  shown apart (the old single value was the first connection, e.g. 3238 ms, against a
  ~300 ms RTT), group test with progress and cancel, refresh with last-refresh time,
  error and retry that keeps the selection and reconnects only when the endpoint's
  connection data changed, About from the panel, IPsec traffic counters.
- Measured, unchanged: shared upload limit across Xray and Hysteria2 within +2 % over
  40 s at 20/40/100 Mbit/s (a 10 s window shows the 2 s burst); quota overshoot
  +0.2…0.6 MiB at 100 Mbit/s, ≤ 4.4 MiB at ~1 Gbit/s.
- Known: TCP half-close is lost inside Xray-core for every protocol (known gap 59).

## [1.4.2] — 2026-12-12

Patch release; no schema change (16). Update the panel (no agent change).

- **App releases: the final version replaces its pre-release.** Pre-releases share the
  version code of the version they lead to (1.1.0-rc.3 = 1.1.0); uploading the final APK was
  refused ("version code already uploaded") and the active pre-release could not be deleted.
  The final release now replaces its own pre-release in place (an active pre-release becomes
  the active final release; its old file is removed). Other duplicate codes are still refused.

## [1.4.1] — 2026-12-12

Patch release; no schema change (16). Update the panel (nodes optional: no agent change).

- **IP sync follows a changed main address.** When the provider gives the node a new
  primary public address (measured: AWS stop/start, where the auto-assigned IP is released),
  *Detect node IPs* now updates the main IP in the pool instead of only reporting a mismatch;
  its automatic location is looked up again (a manual one is kept), and a main IP with an
  owner or selected users gets a visible note. Elastic/Floating IPs in use are still never
  changed silently. docs/ip-pool.md §4 describes the AWS behaviour and the recovery.

## [1.4.0] — 2026-12-12

Upgrade from v1.0.0 … v1.3.0: update the panel first, then the nodes.
Database schema 16; new agent features `tunnel` and `device-creds`. Guide:
[docs/upgrade-1.4.0.md](docs/upgrade-1.4.0.md). Companion: **Vaslid VPN
for Android 1.1.0**.

### Relay tunnels (new, optional — docs/tunnel.md)
- **Path:** a client connects to a relay server; its traffic reaches the selected exit IP through an encrypted tunnel and leaves the internet from exactly that IP.
- **Engines:**
  - WireGuard: carries every protocol.
  - IKEv2/IPsec (AES-GCM): carries Xray, Hysteria2 and WireGuard. IKEv2/XAuth/L2TP clients of the exit IP stay direct, a Linux limitation shown in the panel.
  - GRE/IPIP are not offered.
- **Fail-closed by default:**
  - clients move to the relay only after a healthy check (handshake, probes, egress = the selected IP);
  - strict mode refuses direct connections to the exit IP;
  - a fallback mode is available.
  - Statuses: pending … recovering. Self-repair every 10 s, automatic re-apply.
- **Relay hygiene:** the relay is never an open proxy and never carries management traffic. The exit sees the real client address, so accounting, speed limits and device limits are unchanged.
- **Panel:** Tunnels page, with these actions:
  - add relay; create, edit, enable, disable, delete;
  - test, reconnect, rotate keys;
  - benchmark with an engine recommendation and admin override;
  - events, health, connections and the client → relay → exit path.
- **Other panel views:** relay badge on Nodes, tunnel badge in the IP pool. API: `/api/tunnels…`, public rate-limited `/api/echo-ip`.
- **WireGuard through a relay:** clients get an MTU that fits through the tunnel (1360 with the WireGuard engine, 1340 with IPsec). With the core's 1420, full-size packets were fragmented on the relay and lost on the client network, as measured in the app.
- **Rollback:** an agent rolled back to v1.3.0 or older removes every tunnel rule at start (rollback guard).
- **Fixed (new in 1.4.0):** after an exit node's agent was rolled back and upgraded again, its tunnel stayed "provisioning": the relay was not rendered again and never got the tunnel back. An agent version change now renders the node's tunnel peers too, and a tunnel whose side does not apply its configuration for 5 minutes fails, so the automatic recovery applies it again.

### Accounting and limits

- **Per-device VPN credentials for the app** (W-16): every app device gets its own credentials (Xray, Hysteria2, WireGuard, IKEv2/XAuth), counted as its user everywhere. Revoking or signing out one device ends that device's sessions within seconds, without resetting the user's links; the user's other devices and external clients stay connected. App devices are counted by their credential for the device limit (two phones behind one NAT address are two devices). A link reset also rotates device credentials. Agent feature `device-creds`; older agents keep the user's credentials.
- **Shared upload limit** (W-11): one upload bucket per user on a node for every protocol (before: Xray, Hysteria2 and tunnels could each use the full rate at the same time).
- Fixed: Hysteria2 traffic of two client ids of one user overwrote instead of adding up (only reachable with device credentials).
- Restore: a restored backup no longer keeps the app devices' own VPN credentials (a device revoked after the backup would otherwise have got them back); new ones are issued at the panel's start and devices fetch them after signing in again.
- Subscription: VMess links name the cipher `aes-128-gcm` instead of `auto` (Hiddify and other sing-box based clients chose no VMess encryption with `auto` over TLS, which Xray 26 refuses; VMess WS TLS failed there). Existing links keep working.
- Security: built with Go 1.27.5 and golang.org/x/net v0.64.0 (advisories GO-2026-7037, -7038, -7039, -7049, -7051, -7052 in net/http, HTTP/2, encoding/json, mime/multipart).
- Kernel quota backstop: per leased user, an nftables quota over every plane, with the threshold taken from the measured kernel/engine ratio, and a soft hold before the lease hold. The aim is minimal overshoot and no early cut.
- Byte lease v2 follow-up: sessions count as demand; no cut after a node switch near the end of a quota.
- **Fixed (v1.3.0 affected):** in the last 256 MiB of a quota, an idle node held a zero lease, so the user was taken out of it and could connect only to the node it used last (other nodes refused the login: no session, so nothing asked for a lease). Idle nodes now keep a 2 MiB connection seed; the session it lets in is demand. Found on the test panel: IKEv2 with 100 MiB left. The lease simulation now models refused connections (23 of 72 scenarios failed before the fix).
- Kernel quota: a user only on IKEv2, XAuth, L2TP or PPTP on a node (no live Xray connection, no Hysteria2 client) starts at a kernel/engine ratio of 1.0 instead of 1.05. These planes count the same inner packets on both sides, and the lease watch does not read them, so a fast first burst was stopped by the threshold alone. Real node: IKEv2, 96 MiB lease, +3.77 MiB before the fix. A user whose class changes (the SA or ppp session comes up after the lease) is re-armed.
- **Fixed (kernel quota, new in 1.4.0):** a threshold move between two collections anchored the threshold at the kernel's current count, and measured the ratio from it, while the engine total of IKEv2/XAuth/L2TP/PPTP was still the last collected one. A move in the middle of a burst handed the burst's bytes out again (real node: +38.6 and +40.1 MiB on a 100 MiB quota). Thresholds and ratios now use the kernel count that goes with the engine total. A measured kernel/engine ratio below 1 (XAuth ~0.98, WireGuard ~0.92) is now used down to 0.8 instead of being raised to 1 (XAuth: +2.72 MiB before).
- **Fixed:** with the kernel quota, a node that runs out of its lease now collects its counters before asking the panel for more. Before, the panel could read the previous counters, see an idle node and leave the rest of the quota on the node used last: a switch near the end of the quota was cut after the connection seed (real nodes, 4 of 7 runs).
- **Fixed (released versions affected):** the leases of deleted users stayed on the nodes: journal entries, kernel quota objects and top-up requests. The panel now removes them.
- Panel: `VASLID_LOG_LEVEL=debug` in `panel.env` logs lease top-up timings and what each pass sees for users that asked.
- Speed limit scope per user. New users default to `total`, a limit shared across nodes; existing users keep the scope they had.
- **Fixed (released versions affected):**
  - WireGuard bytes of peers removed between two collections were not charged (F-140-01).
  - The Xray device limit did not refuse new connections of a device over the limit on cores bound to a pool IP, because the kick rule came after the IP's egress rule (F-140-03).
- One device limit for the app and every other client.
- **Fixed (released versions affected):** Shadowsocks UDP (DNS, QUIC, games) on a dedicated or pool IP was dropped by the IP's input filter, which opened only the TCP port of Xray inbounds; Shadowsocks TCP worked. Found through the relay tests.

### Backup and restore
- **Fixed (security, restore):** restoring an older backup revived app sessions: a device revoked after the backup was valid again with the backup's tokens, and "allow insecure configurations" switched off after it was on again. A restore now ends every app session (devices stay registered; users sign in again with their login code) and resets the insecure setting to off.

### Node state delivery
- After a panel update, every node receives a state rendered by the new version. Fixes in how the panel renders node state now apply without waiting for a configuration change.
- **Sync** on the Nodes page pushes the state again; before, it only polled a node that was already at its revision.

### Panel
- Automatic location of every node IP (GeoIP with cache and fallback; a manual entry always wins); Nodes map.
- Design system: one icon set, a page title, light/dark/auto theme, a focus ring, list + detail layout, and no horizontal overflow from 320 px.
- Subscription page: server locations with flags; a pin for the dedicated IP.

### Nodes and dependencies
- Xray-core v26.11.9 on nodes. Go and web dependency updates: x/crypto, x/net, sqlite, Vite 8, Vue 3.5, Playwright.

### Vaslid VPN for Android 1.1.0
- IKEv2 PSK + EAP and IPsec XAuth through strongSwan's charon. L2TP stays a panel-only protocol.
- An "Allow insecure Xray configurations" setting, off by default.
- Wrong-clock detection before Shadowsocks 2022 / VMess.
- Servers grouped by node, with flag, place and security badges.
- Vazirmatn typeface; About and legal section with the licences.
- Mock location follows the exit IP during the session and stops at once when switched off.
- A device revoked in the panel is signed out at its next check (within about 5 minutes) with a translated message, and the message no longer stays on the connection tab after signing in again. To cut a lost phone's VPN at once, also reset the user's links (docs/known-gaps.md item 66).
- Updates between pre-releases: a device on a release candidate is offered the next candidate and the final release, which share its version code (from 1.1.0-rc.2; a device on 1.1.0-rc.1 installs the next build once by hand).

## [1.3.0] — 2026-12-05

Upgrade from v1.0.0 … v1.2.0: update the panel first, then the nodes.
Database schema 13; agent feature `lease-wait`. Guide:
[docs/upgrade-1.3.0.md](docs/upgrade-1.3.0.md). Companion: **Vaslid VPN
for Android 1.0.0** (docs/app.md).

### Vaslid VPN for Android (new)
- Kotlin/Compose app with a Go engine (Xray-core 26.11.9 through gomobile):
  VLESS/VMess/Trojan (TCP/WS/gRPC, TLS/REALITY), Shadowsocks (AEAD,
  2022), Hysteria2 and WireGuard in one TUN engine; IKEv2 through Android's
  built-in client (Android 11+). Plain VLESS/Trojan without encryption over
  the internet is listed as unsupported with the reason.
- Login with a 6-character code (panel identified by the stamped APK, a
  `vaslid://pair` link/QR or typed), device key in the Android Keystore with
  key attestation, rotating tokens; Account / Protocol / Connection tabs;
  Persian first (RTL, Jalali), English.
- Reliable reconnect after network changes, live server switch, kill switch
  through Android's Always-on + Lockdown, notification and Quick Settings
  tile, optional mock location from the panel's IP location, self update
  with sha256 + signer checks (direct flavor), Play flavor (AAB).
- Panel: App page (overview, devices, releases, settings, events), per-user
  login codes, device and session limits, APK downloads from the
  subscription page with daily limits and one-time tickets.
- Release assets: signed direct APK, Play AAB, CycloneDX SBOM, licence
  notices, signer fingerprint and checksums (docs/app.md, "Release assets").

### Byte lease v2 (known gap 56)
- A node counts as active for 30 s after traffic (was 15 min); with nobody
  active the node used last keeps the bulk; idle nodes keep a seed of at
  most 128 MiB that shrinks with the remainder (remaining / 2 per online
  node), and none in the last 256 MiB of a quota.
- A node asks for more through a panel long-poll (`GET /v1/wait`) as soon as
  half of its lease is spent, less than 3 s are left at the user's rate or
  the user is held; the panel collects that node and re-plans at once, and
  a request is always answered with a raise when more is available. An
  unanswered request is repeated when it gets more urgent. Σ leases ≤
  remaining quota is unchanged.
- Real nodes: moving between nodes no longer cuts the connection (100
  Mbit/s and unlimited: 12/12, was 2/4 and 1/4); a user at 500 Mbit/s or
  unlimited gets the whole quota (+8.8 … +30 MiB at the cut; the release
  candidates before rc.8 cut such users ~115 MiB early because the agent
  asked only once per lease).

### Hetzner Floating IPs through the API (§19)
- Optional owner-only Hetzner Cloud token (sealed, never returned). Node IP
  discovery reads only the node's own server and its Floating IPs; assigned
  FIPs not yet on the OS are offered and configured by the agent; sync notes
  pool FIPs Hetzner no longer reports on the server.

### Security
- `GET /api/settings` no longer returns sealed secrets (finding 100).
- Proxy users can no longer reach the node's own public/floating addresses
  (finding 103): Xray traffic to any local address is rejected in the
  kernel, Hysteria2's ACL rejects the node's addresses.
- Tunnel clients (WireGuard, IKEv2, XAuth, L2TP/PPP) can no longer reach
  the node itself either (finding 106): only ICMP and DNS to the node are
  admitted from the client pools; forwarding to the internet is unchanged.
- The agent port admits a learnt panel address only while it was seen in
  the last 7 days (the newest always stays) (finding 105).
- Node binaries: Xray-core v26.3.27 and Hysteria app/v2.14.0 rebuilt with
  patched dependencies (x/net, x/crypto, gRPC …); app engine on Xray 26.11.9
  (govulncheck clean, toolchain go1.27.4).

### Fixes
- Owner-only Settings controls (rotate the panel SSH key, Hetzner token)
  were hidden even from the owner (the UI checked a field the API never
  sends).
- Vaslid VPN in-app IKEv2: Android's built-in client accepts RSA server
  certificates only and expects the server to identify as the address
  dialed. Self-signed IKEv2 certificates are now RSA-2048, the agent obtains
  RSA Let's Encrypt certificates for IKEv2 `acme` cores (TLS inbounds keep
  ECDSA), and the app lists other IKEv2 endpoints as unavailable with the
  reason instead of failing at connect.
- Backups and panel migrations carry the uploaded APK files, so downloads
  and in-app updates keep working on the new server.
- Speed limit per user, not per protocol (Z-06): a user's download on a
  node — Xray, Hysteria2, IKEv2/XAuth, WireGuard, L2TP/PPP, every device
  and interface — now shares one queue of the user's rate on the node's
  IFB device, and tunnel uploads (IKEv2/XAuth, WireGuard, PPP) share one
  token bucket per user. Before, every kind had its own class: REALITY +
  Hysteria2 of one user ran at 27 + 27 Mbit/s with a 40 Mbit/s limit
  (real AWS node). A changed rate also takes effect for IKEv2 uploads (the
  old bucket kept its first rate).
- Hysteria2: a new client of a speed-limited user is shaped at once, not
  at the agent's next 5 s tick (real AWS node: up to 150–200 MB at 200+
  Mbit/s before the limit applied; 4 of 9 runs averaged 55–72 Mbit/s with
  a 40 Mbit/s limit).
- Disabled IPs (§20) verified on real nodes for every protocol with live and
  stale client configurations: no traffic leaves (test evidence session 12).

## [1.2.0] — 2026-12-04

Upgrade from v1.0.0, v1.0.1, v1.0.2 or v1.1.0: update the panel first, then
the nodes. Database schema 12; agent feature `ip-cores`. Guide:
[docs/upgrade-1.2.0.md](docs/upgrade-1.2.0.md). Model: docs/ip-pool.md §10.

### Every IP is independent, the main IP included
- Ownership modes for every IPv4 of a node, the main one included:
  available, dedicated, selected users, public, disabled (operational
  states separate). The main IP's management plane (agent API, SSH, ACME)
  is never filtered.
- **Endpoint egress**: a session leaves from the IP it connected to; a user
  may own several dedicated IPs and use shared and public IPs at the same
  time (main → A, IP2 → B, IP3 → A+C, IP4 public ⇒ A: main, IP3, IP4; B:
  IP2, IP4; C: IP3, IP4). Nodes with dedicated owners keep the v1.1.0 model
  after the upgrade (switch per node in the IP pool).
- **One core per node + IP + protocol + variant**: IKEv2, XAuth and L2TP are
  separate strongSwan connections per IP (own identity, certificate, PSK);
  L2TP has one xl2tpd per IP. Existing shared IPsec cores are split per IP
  by the upgrade (same port, PSK and identity). L2TP and XAuth on one IP
  share the PSK (IKEv1), different IPs have independent PSKs.
- IKEv2 certificate source `acme` (Let's Encrypt for the IP's domain).
- **Targeted revocation**: losing an IP ends only the sessions on that IP
  (IPsec connection, L2TP daemon, Hysteria2 core, Xray inbound); sessions on
  other IPs stay.
- Addresses the agent added (Floating IP, secondary private IP) are added
  again when they disappear (networkd restart).

### Panel
- IP pool without manual refresh (updates while an IP is releasing, on tab
  focus, every 15 s; one action per IP at a time).
- IP wizard: main-IP modes, select all valid combinations, the reason for
  every unavailable option, REALITY SNI default `www.apple.com`, group
  picker (last five, search), only the selected IP's cores and hosts;
  ends with the provider firewall ports and ready AWS/Hetzner commands.
- New core form: Node → IP → protocol/variant → group in one step (a failed
  step leaves nothing behind).
- New user: no group / group with the username / group with a custom name /
  join existing groups (search, last five, several) — atomic.
- Host check status levels: Configured, Listening, Reachable,
  Authenticated, Traffic verified (each from its own evidence).

### Removed
- **PPTP** (insecure): cores, hosts, UI, wizard, installers, release bundle.
  Usage history kept; the node updater removes a Vaslid-managed pptpd.

### Security and fixes (found in the v1.2.0 review and real-server tests)
- Placing a new core's hosts into a group needs the `hosts` permission.
- A node whose agent is rolled back to v1.1.0 keeps the main IP's mode on
  its node-wide cores and on the merged IPsec connection (only the users
  the main IP allows); before, the main IP's owner was refused on the node
  and everyone else was served on it.
- Split IPsec cores served by a v1.1.0 agent's merged connection show its
  status instead of staying "pending".
- The agent logs the scoped Xray cut (inbound, users, connections).
- An idle node no longer collects usage several times per second (idle
  users with a quota kept it "near the limit"): idle CPU 28 % → 11.5 % on a
  2 vCPU node.
- Independent IPsec PSKs per IP work on strongSwan: the key of the main IP
  was used for every IP (an IP's own new key was refused, the old one kept
  working).
- Changing the PSK of an XAuth or L2TP core also changes it on the other
  IKEv1 core of the same IP; a refused core change is no longer saved.
- A device refused by the device limit is admitted again as soon as the
  admin removes or raises the limit (it stayed blocked for 10 minutes).
- Speed limits apply on every interface of a node: an IP on a second
  network interface (AWS second ENI) was not shaped.
- An old agent's users outside the merged IPsec connection get no IPsec
  link (they could not connect with it).
- "Traffic verified" reads today's usage in the panel's timezone.

## [1.1.0] — 2026-12-03

Upgrade from v1.0.0, v1.0.1 or v1.0.2 keeps every user's links, credentials,
groups and dedicated IPs (real tests: docs/test-evidence.md session 10).
Update the panel first, then the nodes. Database schema 11; agent feature
`ip-access` for shared/public IPs. Guide: [docs/upgrade-1.1.0.md](docs/upgrade-1.1.0.md).

### IP pool: every IP is managed on its own
- **Access modes**, independent of the IP's status: *dedicated* (one user,
  as before), *selected* (a set of users share the IP), *public* (every
  allowed user except owners of a dedicated IP on the node). Whoever
  connects through a selected/public IP leaves from it, on every protocol
  (Xray all variants, Shadowsocks, Hysteria2, WireGuard, IKEv2, XAuth,
  L2TP per-address daemons, PPTP). Fail-closed: free/disabled addresses
  accept nobody; agents without `ip-access` serve nobody on shared IPs.
  Verified on AWS (selected, public, tamper, agent stopped, NAT flushed,
  reboot).
- **IP sync**: one button reads every address of the node (AWS: Elastic IP
  per private address and ENI from IMDSv2; Hetzner: metadata service), adds
  new ones as available, marks missing ones (history kept), never
  duplicates or overwrites admin fields. The node's main IP is listed and
  always public; it is never sent to agents as a pool address.
- **Automatic cores & hosts** (wizard on every IP): users and access mode,
  protocols, every supported Xray protocol/transport/security variant,
  group (or Ungrouped = usable by nobody); runs as a job with real
  progress, the node's apply result and a client-like check per host;
  idempotent. Manual core creation stays; every protocol can now be bound
  to an IP (IKEv2/XAuth/L2TP/PPTP: the node's daemon then serves that IP's
  users only).
- **Bulk operations** with one result per item: IPs (release, disable,
  enable, access), hosts (add/move/remove group, Ungroup, Public);
  filters by access, provider, kind, node; IP list across nodes.

### Users, devices, mobile
- New user: **"create a group with the same name"** (one transaction).
- Devices: admin names, OS version when the client states it, live session
  count, **disconnect a device**, automatic removal of inactive devices
  (setting).
- iOS/macOS: second IKEv2 profile with **Connect On Demand**; subscription
  page explains Android Always-on/"Block connections without VPN" and that
  reconnection or on-demand is not a kill switch (docs/mobile-profiles.md).

### Accounting
- Idle nodes keep at most 1 MiB of the rest while the user is active on
  another node (early stop near the end of the quota: 1.3–1.5 MiB → ≤ 1 MiB).
  Measured overshoot: 100 Mbit/s +2.3 MiB, 394 Mbit/s +4.9 MiB, 869 Mbit/s
  +16.1 MiB, client and panel within 0.04 MiB.

### Fixed
- A user with a speed limit lost traffic on a core bound to a shared IP
  after a live update (outbound missing; found on a real node).
- The IP wizard required only the `nodes` permission (now nodes + cores +
  hosts).

### Release security
- Tag rulesets (v* tags immutable; created by admins only); the publish
  job runs in the `release` environment (tags `v*` only).

## [1.0.2] — 2026-12-02

Upgrade from v1.0.0 or v1.0.1 keeps every user's configs, credentials and
access (real tests below). Update the panel first, then the nodes. Nodes on
v1.0.1 keep working with a v1.0.2 panel; dedicated-IP owners get L2TP on
their own IP once the node runs v1.0.2. Database schema 9 (an older panel
binary refuses it: roll back with the automatic pre-update backup).

### Dedicated IPs (IP pool)
- **L2TP/IPsec on the dedicated IP**: one `xl2tpd` per dedicated address
  (`vaslid-xl2tpd@<slot>`, its own /26 in 10.71.0.0/16), so an owner dials
  L2TP on its own IP and leaves from it; only the owner is admitted there.
  Verified on Hetzner (floating IP) and AWS (Elastic IP on a second ENI).
- **More than one network interface** (AWS: a second ENI when one ENI's
  IPv4 limit is reached, e.g. t4g.small = 4): per-interface routing table,
  source rules and a routing mark for tunnelled owners.
- **Same port on the dedicated IP and the shared address** for Xray and
  Hysteria2 (e.g. 443 on both): the shared listener moves to the node's main
  address when a core bound to a dedicated IP uses the port.
- **Safe rollback of IP-pool nodes**: a guard runs before every agent start
  (also before an older agent): for an agent without the IP pool it closes
  the dedicated addresses, sends every VPN pool out of the main address and
  removes the newer agent's chains; per-IP L2TP daemons are stopped for
  v1.0.1 agents; a v1.0.2 agent removes the guard again. Without a pool, a
  node with several addresses on its interface uses SNAT to the main address
  instead of MASQUERADE.

### Backup, restore, migration
- **Panel instance fencing**: every agent request carries the panel's
  instance generation; a restore raises it, so the panel the backup came
  from (or a second copy) is refused by every node the restored panel has
  reached. *Nodes → Take over nodes* (owner) moves this panel above every
  generation the nodes reported.
- **Usage after a restore of an older backup**: the bytes the old panel
  collected after the backup are charged exactly once (agent `acked_seq` +
  per-user counters stored with the charged batches).
- **Post-restore review**: before pushing anything, a restored panel
  compares each node's applied state (credential digests, dedicated-IP
  owners; no secrets) with its own: users whose links were reset or who were
  disabled/deleted after the backup, and IPs that changed owner, are
  disabled and listed in the activity log for the admin.
- Restore: sha256 of every archive member, master key must open the
  database, real schema check, free-space check, automatic rollback of an
  interrupted restore at the next start, clear messages for truncated files.

### Quota
- Byte leases weigh the nodes a user really used recently: near the end of a
  quota a user with several nodes was cut at 1/N of what was left on every
  reconnect (real test: five reconnects for the last 200 MiB, now at most one).

### Security (three independent reviews of backend, agent/network and
installers/supply chain; details in docs/security-review.md, items 53-78)
- Critical: an IKE identity chosen by the client was parsed as another user
  (SAs are now listed through VICI; identity from EAP/XAuth only).
- L2TP clients could choose their tunnel address (`ipcp-accept-*` removed;
  address checked against the daemon's range); PPP hooks need a root-only
  secret; strict reverse-path filter on PPP; tunnel clients cannot reach
  private ranges or each other; locally held-off owners blocked in Xray.
- Login: bounded concurrent Argon2 checks, input limits, IPv6 /64 limiter,
  per-user lockout counts failures only; subscription device records bounded;
  panel certificate on nodes owner-only; host check cannot probe private
  networks; TOTP fails closed; enabling 2FA needs the password; activity log
  filtered by permission; SSH secrets never reused for another host.
- Installers: Hysteria built only from the reviewed commit, no caches in the
  release build, token never on a command line (enrolment token in the
  environment / SSH stdin), token file checks and clear messages for
  rejected tokens, GitHub token hidden from the panel service.

## [1.0.1] — 2026-12-02

Upgrade from v1.0.0 keeps every user's access (see *Host access* below);
nodes on v1.0.0 keep working with a v1.0.1 panel (contract v1), update them
to use dedicated IPs. Production servers are updated only by their owner.

### Host access (behaviour change, migrated safely)
- Hosts are **Public** (every eligible user), **assigned to groups**
  (members only) or **Ungrouped** (nobody). New hosts start Ungrouped;
  removing a host's last group makes it Ungrouped, never public; public and
  groups are exclusive. Enforced in the node state (data plane), the API and
  the subscription — not only in the UI.
- Migration 0007 (one transaction, runs once): v1.0.0 hosts without a group
  were public and become explicitly **Public** (count in the audit log);
  hosts with groups keep them. Verified on a real v1.0.0 panel with data:
  every user's subscription identical before/after the upgrade.

### Automatic hosts
- Activating a core on a node creates its hosts (one per Xray inbound, one
  per other core, one per pool IP for IKEv2/XAuth/PPTP), Ungrouped,
  idempotent (unique key, race-safe), with the node's/IP's domain as SNI for
  Let's Encrypt inbounds. An admin's edit marks a host *customized* (never
  rewritten). Hosts show their state (ready, pending, error, disabled); an
  automatic host is not offered before its core was applied on the node.

### IP Pool — dedicated user IPs (new, docs/ip-pool.md)
- Pool per node (public ⇄ local address, AWS ids, domain), discovery via the
  instance metadata service (IMDSv2, no credentials), assign / release /
  reserve / disable with history; one owner per IP, one IP per user per node.
- The node enforces it for every protocol (Xray, Hysteria2, WireGuard, IKEv2,
  XAuth, L2TP, PPTP): the owner leaves from its IP, nobody else does,
  fail-closed on every failure (disabled IP, missing address or rule, old
  agent). Verified on EC2 with 4 Elastic IPs: TCP and UDP egress per user,
  tampering refused, reboot, panel down, rule deletion, release/reassign.
- Cores can be bound to a pool IP per node (same port on different IPs).

### TLS / "Not Secure" in Hiddify
- Reproduced with hiddify-core 5.9.15: with a DNS-only domain and a Let's
  Encrypt certificate the links are verified TLS and connect. Configs showed
  insecure or failed when the link disabled verification (self-signed modes,
  the allowInsecure switch), when the node had fallen back to a self-signed
  certificate after a failed Let's Encrypt order, when the SNI was another
  node's domain or the record was Cloudflare-proxied.
- Let's Encrypt now uses the HTTP-01 challenge only (TLS-ALPN-01 attempts on
  a REALITY port 443 failed and could loop into the rate limit), in the
  background (an apply never waits), with the CA's error shown.
- Hosts → *Check connection*: DNS, Cloudflare proxy, real TLS handshake with
  the link's SNI, certificate chain and name. TLS links carry a uTLS
  fingerprint by default. The subscription page shows what each config
  really provides (verified TLS, REALITY, pinned, no check, no TLS…).

### Fixes
- Reloading a page or opening the panel in a new tab no longer logs a valid
  admin out (router guard ran before the session check).
- Xray WebSocket trusts X-Forwarded-For only from an explicitly configured
  proxy header (Settings); forged headers are ignored by default.
- Sessions of revoked users end at the apply (IKEv2, PPP, Hysteria2).
- Certificate problems no longer fail a whole apply.

### Also
- English translation complete with a CI check; brand logo, favicon, local
  Vazirmatn/Inter fonts; redesigned subscription page (mobile first, fa/en,
  light/dark, local QR, no external resources); node page shows live load
  and capacity advice from measured values.
- Install and update from a **private** GitHub repository (fine-grained
  token, Contents: read; never on a command line).
- Playwright functional UI tests (53) run in CI.

## [1.0.0] — 2026-11-24

First stable release, built from the code of release candidate
v0.1.0-rc.18 after the real-server runs of rc.1–rc.18 (docs/test-evidence.md).
Supported: Ubuntu 24.04 for panel and nodes. Highlights over 0.1.0-rc.6:
node-side enforcement that holds while the panel is down (byte leases with a
25–100 ms watch, device leases, fail-closed on every protocol also with a
full disk), per-connection Xray cut-off, revocation in the agent, proxied
users isolated from the node itself, incremental applies for 5000+ users,
credential-free release builds with signed provenance. Details below.

## [0.1.0-rc.1 … 0.1.0-rc.6] — 2026-11-23/24 (release candidates)

Published by the release workflow as pre-releases: rc.1 (`78dcf34`), rc.2
(`9f81e7a`), rc.3 (`468e72f`), rc.4 (`b85971d`), rc.5 (`92d138d`), rc.6 (`670e56a`). Each rc
fixes what the real tests of the previous one found (listed under *Fixed*);
evidence in [docs/test-evidence.md](docs/test-evidence.md).

### Added
- **Byte leases (precise shared quota):** the panel grants every node a
  bounded budget per limited user (absolute ceiling of the node's own byte
  counter, idempotent); the node holds the user the moment the budget is
  used — locally, without a panel round trip, and also while the panel is
  unreachable — and collects every second while a user is near its ceiling.
  The leases of all nodes together never exceed the remaining quota.
- **Demand-based shared speed limit:** with *shared total* the cap is
  distributed by measured demand (a saturated node asks for the whole cap,
  idle nodes keep a small floor, max-min fair), and the confirmed shares of
  all nodes never exceed the cap. Replaces the even split.
- **Node update through the agent (no SSH):** *Update via agent* makes the
  node download the published, checksum-pinned `update-node.sh` of the
  panel's release and run it (built-in rollback); progress/log in the panel.
  Routine updates no longer need stored SSH credentials.

### Added (P1)
- **Install errors on the node page:** the node installer reports why it
  failed (`POST /api/agent/install-report`, authenticated by the node's
  one-time token, rate limited, text cleaned) and enrolment refusals (used or
  expired token) are recorded; the node page shows the last one until the
  node enrols.

### Added (device limit)
- **Device leases (local admission):** the panel sends each node, per user
  with a device limit, the limit and the devices active on the other nodes;
  the node refuses a device beyond the limit itself — at login for
  Hysteria2, at `ip-up` for L2TP/PPTP, on the up event for IKEv2/XAuth and
  within 0.5 s for Xray (online IPs read in-process). Before, extra devices
  were found only after a collection and the panel's poll (~4–5 s). One
  device identity everywhere: a client's source IP (PPP: the session).

### Changed
- **Xray download shaped instead of policed:** the download direction of
  speed-limited Xray users is redirected to an IFB device and shaped there
  (HTB + fq_codel), so TCP keeps the limit on long paths instead of backing
  off after policer drops; falls back to policing when the kernel has no ifb.
- **Byte-lease watch:** every 500 ms all counters, every 100 ms only the
  users close to their ceiling (QueryStats with one pattern per user), so the
  precision no longer costs CPU with thousands of users; held users leave
  xray through HandlerService.AlterInbound (in-process, ~1 ms) before their
  connections are closed. Earlier in this round: every 100 ms for all counters instead of 250–500 ms: xray's counters are
  read in-process from its StatsService (gRPC over unencrypted HTTP/2 on the
  loopback API port, hand-encoded protobuf, no new dependency) instead of
  spawning `xray api statsquery` (~20 ms CPU per read); the CLI stays as a
  rate-limited fallback. WireGuard is read every 500 ms (100 ms near a
  ceiling); a cached WireGuard read never outlives a collection.

### Fixed
- **Security (pre-release review):** proxied users could reach the node
  itself — xray's API on 127.0.0.1 (reset own counters, change users), the
  agent's hook endpoint, the cloud metadata service — now refused in the
  kernel for every xray user connection (socket mark) and in Hysteria2's ACL;
  backup download is owner-only (master key, CA key); internal re-applies can
  no longer roll back a newer state; user ids are never reused; 2FA cannot be
  replaced with a session alone; release build runs without credentials.
- **Integrity:** sessions closed by a failed poll are reopened (device limit);
  re-enrolment no longer double-charges; status refresh does not overwrite a
  concurrent edit; one slow node no longer delays expiry for all nodes.
- **Xray cut per user:** connections are closed by client ip:port (access log
  in tmpfs, truncated continuously), so other users behind the same IP stay
  connected. (rc.17 found that dual-stack addresses `::ffff:a.b.c.d` made the
  tracker forget long-running connections; fixed in rc.18, plus a check that
  the user is offline after the cut.)
- **L2TP/PPTP admission before the interface comes up** (`ip-pre-up`): a
  refused session never carries traffic.
- **Lease landing:** users whose lease ends within ~0.5 s are read every
  25 ms; xray connections are closed before the slower per-protocol kicks.
- **Installers:** rollback keeps the panel's port and restores node units;
  any failed step rolls back; pptpd stays off after updates; the one-time
  token no longer appears on curl's command line.
- **WireGuard applies took ~4–5 s with 5000 users** on every change, even
  one user (real load test, rc.14), which slowed holds and revocations under
  load. The agent now applies only the peer difference with one `wg set`
  while the interface itself is unchanged; the whole file (`wg-quick strip` +
  `wg syncconf`) only after a start, an interface change or a failed update.
- **Agent crash in rc.13** (real node): the lease watch read the WireGuard
  baselines while a collection started by a policy push moved them
  (`concurrent map read and map write`; systemd restarted the agent). The
  reads are now serialised with collections (race test added).
- **Revocation ends open sessions without relying on the panel's kick**:
  users leaving xray have their open connections closed at the apply, and
  every collection ends remaining sessions (IKEv2/XAuth, L2TP/PPTP,
  Hysteria2, Xray) of users the node no longer serves — also sessions newer
  than the panel's last poll.
- **Bulk deletes no longer flood the nodes with kicks**: deleting 5000 users
  made 10,000 sequential kick calls (~11 min per node, each spawning
  processes on the node). The panel now kicks only users with a known
  session, nodes in parallel.
- **A cut-off left a fresh Xray connection running** (real test dev.102:
  +760 MiB on 500 MiB): the sockets to close were taken from the last
  collection's sessions, so a connection newer than that collection was
  removed from the inbound but kept running until the panel's kick. The cut
  now reads the user's live source IPs from xray itself (before removing the
  user) and closes those sockets too; panel kicks use the same source.
- **Lease watch: hold first, collect after.** When the 100 ms watch saw a
  user past its ceiling in the uncollected counters, the agent ran a full
  collection (every data plane, journal fsync) before holding; at line rate
  that cost +17…20 MB before and +14…27 MB after the hold per node (real
  test, unlimited speed). The user is now held and cut at once; the hold
  stays until the next collection has recorded the bytes, which then
  decides.
- **Quota overshoot at high rates across nodes** (real test rc.11/rc.12:
  +110…+148 MiB on a 1000 MiB allowance at 500 Mbit/s per node): the panel
  lowered a node's lease from the counter it saw at its last poll; the node
  had already counted more (one node was 216 MB past its lowered ceiling) and
  the "freed" bytes were granted to the other node, i.e. spent twice. The
  agent now collects at once when a lease is lowered or set and answers with
  what it has counted; the panel records `max(ceiling, counted)` as that
  node's lease, so these bytes are never granted again. Old agents/panels
  ignore the new field.
- **Usage collection and lease enforcement stopped during long applies**
  (rc.10, real node with 5000 users): every apply ran `swanctl --load-all`
  (~15 s with 10,000 secrets) and the agent loop's reshape waited for it, so
  no usage was collected and leases were not enforced for minutes. User
  secrets are now synced into charon incrementally over VICI (full load only
  when connections, pools or PSKs change, after a start or a charon
  restart); the loop never waits for an apply; slow applies are logged with
  their step durations.
- **Fail-closed IKEv2/XAuth/L2TP/PPTP** (was: a held user could log in again
  while a node's disk was full, because their credentials live in files that
  cannot be rewritten): the agent removes held users' EAP and XAuth secrets
  from charon's memory (VICI `unload-shared`, after every load and after a
  charon restart; also users disabled, expired or deleted while the file
  cannot be rewritten — every `eap-u*`/`xauth-u*` secret not allowed by the
  state being applied) and terminates their SAs on the up event; the PPP `ip-up`
  hook asks the agent and ends the session unless it answers "ok" (no answer
  = refused); every collection ends any remaining session of a held user.
- **Shared speed limit stuck at the 5 % floor** (rc.5, real test with a
  realistic path): TCP behind the floor share reached only ~65 % of it, below
  the 85 % "saturated" threshold, so the shares never grew (1.3 of 40 Mbit/s).
  The only node where the user is active now gets the cap at once, and with
  several active nodes a node at ≥ 60 % of its share asks for more.
- **Quota not enforced on a node with a full disk** (rc.3/rc.4, real tests):
  a failed usage-journal write returned before the leases were evaluated, and
  the panel showed the node as healthy (fixed in rc.4); then, on rc.4, the
  held user still stayed in xray because the apply returned on the config
  write before any live change, and the drift heal restarted xray from the
  stale config on disk (51.8 MiB through a 10 MiB lease). Without a writable
  disk held users now leave xray through the API and WireGuard with `wg set`,
  xray is never restarted from a config that could not be written, and a
  repeated removal ("User … not found") no longer restarts xray.
- **A stopped WireGuard client blocked a device slot for up to 3 minutes**
  (rc.3, real test): WireGuard sessions were "online" while the last
  handshake was under 180 s old, so a user with a device limit of 1 who
  switched to IKEv2 was rejected. A peer is now online while it sent traffic
  within 40 s (client configs keep alive every 25 s); the handshake rule is
  only used before any traffic was observed.
- **Panel migration refused on the target** (rc.2, real servers): the
  target's setup required the panel domain to point to it already, but the
  documented order is migrate first, then switch DNS (the old panel keeps
  serving). The migration now runs the setup with `--skip-dns-check`; the TLS
  certificate comes from the backup.
- **Agent update log showed only systemd noise** (rc.2, real node): the log
  came from the transient unit's journal, which after the run held only
  "Failed to open /run/systemd/transient/…" lines caused by status polling.
  The updater now writes to its own file with an exit marker; the panel shows
  running / done / failed and the real output, and polling runs no commands.
- **L2TP refused every user on a node after an interrupted apply** (rc.1,
  real test): xl2tpd kept its install-time config because the file was
  written but the restart was cancelled, and later applies saw nothing to
  do. xl2tpd, pptpd and Hysteria2 are now restarted whenever a config file
  is newer than the running instance.
- **A node apply could be aborted halfway** (found on rc.1): parallel state
  pushes after activating several cores queued behind a long apply; when the
  panel stopped waiting, the queued apply ran with a cancelled context — config
  files written, services not restarted, and a misleading "kernel module
  l2tp_ppp is missing". The agent now applies detached from the request (5 min
  bound) and the panel serializes syncs per node.
- Adding or removing a user's speed limit no longer restarts xray (the
  shaped outbound is added/removed live with ado/adrules/rmo); other users'
  connections stay up.
- New L2TP/PPTP sessions are shaped from the start (the ip-up hook asks the
  agent to reshape before it returns), not at the next collection.
- Expiry is detected every poll cycle (≤ 5 s, plus the byte lease cut) instead
  of the 30 s status sweep.

### Security
- **Release binaries were built with Go 1.26.0** (High): 38 known standard
  library vulnerabilities reachable from our code (crypto/x509, net/url,
  net/http…). Builds now use the `toolchain go1.27.4` directive; govulncheck
  in CI catches the next one.
- Restore bounds the extracted size, not only the uploaded size (Medium:
  a small gzip bomb could fill the disk). CSRF token compared in constant
  time (Low).
- TOTP codes are single-use (Medium): a captured code could be replayed
  within its ~90 s window. The last accepted step is stored per admin
  (migration 0004).
- Web dependencies: vue 3.5.13 → 3.5.46 (SSR XSS advisory; SSR is not used)
  and vite 6.0.7 → 6.4.6 (dev-server advisories). CI now runs govulncheck
  and `npm audit --audit-level=high` on every commit.
- **Panel migration verified the target's host key nowhere** (High): the
  whole backup, master key included, went to whatever server answered. A
  host-key fingerprint is now required (or explicit first-use trust).
- SSH to nodes requires the host-key fingerprint by default (first-use trust
  only when the admin explicitly chooses it).
- **Panel SSH identity:** the panel has its own ED25519 key (sealed, never
  returned) for node SSH, authorized with a `from="<panel IP>"` restricted
  line; *Switch to the panel key* replaces a stored password/key, rotation
  (add → verify → remove, switch only when all nodes succeed) and per-node
  revocation. No new key per install or update.
- **Node certificates are pinned** at enrolment: the panel accepts only the
  exact certificate enrolled for a node (not any CA certificate with the
  node's name). Node ids were reused after a delete, and a re-enrolled
  node's previous certificate stayed valid for 5 years.
- **Rotation, renewal, revocation:** node certificates now last 1 year and
  are rotated automatically 60 days before expiry over mTLS (new key on the
  node, served without a restart); *Rotate certificate* and *Revoke
  certificate* in the node page (`/api/nodes/{id}/rotate-cert|revoke-cert`).
- Node ids are never reused (a new node inherited a deleted node's history).

## [0.1.0-alpha.8] — 2026-11-23

Findings of installing a node from the panel UI over SSH (real browser) on a
clean server (n3) and running it from the fresh panel (p2).

### Fixed
- **Shadowsocks-2022 access without a user:** with no users on an inbound,
  xray builds a single-user inbound whose password is the server key — which
  every user's link contains — so once all users of that inbound on a node
  were cut off, a former user could connect with the server key alone (no
  quota). Live user additions then also failed ("proxy is not a
  UserManager") and restarted xray. The agent keeps a node-local reserved
  user (random key, never in any link) so the inbound always stays
  multi-user.
- **SSH job output stopped at the download step** in the panel: an
  unfinished line (curl's progress meter) was streamed early and never
  completed, and raw carriage returns cut Server-Sent Events short. Job output
  now follows terminal semantics, only complete lines are streamed, and the
  installers print a progress meter only on a terminal.

### Added
- `vaslid-panel admin delete USER` removes an admin (also an extra owner)
  from the server's command line; the last owner can never be removed.

## [0.1.0-alpha.7] — 2026-11-23

Findings of the first install of a node from the published command on a
brand-new Ubuntu 24.04 server (n3), connected to the fresh test panel (p2).

### Fixed
- **Quota bypass over VLESS Vision (REALITY/TLS):** with kernel splice, xray
  adds a connection's bytes to the user's counters only when the connection
  closes, so a long download was neither charged nor cut off until it ended
  (80 MB through a 30 MiB limit on a real node). The node's xray unit sets
  `XRAY_BUF_SPLICE=disable`; usage is now charged while it flows (measured:
  no throughput loss that matters, 2.9 Gbit/s single stream inside Hetzner).
- **New IKEv2/XAuth sessions were not shaped for their first seconds**
  (40 MB in 0.5 s at a 5 Mbit/s limit): strongSwan "SA up" events now trigger
  an immediate reshape.

## [0.1.0-alpha.6] — 2026-11-23

### Fixed
- Restores kept the previous files next to the originals
  (`pki/ca.key.pre-restore-…`); every later backup and restore carried and
  multiplied them (old CA keys inside backups, nested names). The previous
  state now goes to `/var/lib/vaslid/pre-restore-<time>/` (3 newest kept),
  backups skip such copies, leftovers are moved out of `pki/`, and archives
  that contain them still restore.

## [0.1.0-alpha.5] — 2026-11-23

Findings of the first install of a published release on a brand-new
Ubuntu 24.04 server (p2.vaslid.com).

### Fixed
- Backups now include the Let's Encrypt cache: a restore or migration reuses
  the panel certificate instead of issuing a new one (Let's Encrypt allows 5
  duplicate certificates a week; the real restore had re-issued it).
- Installers and the node updater suspend Ubuntu's `needrestart`, which
  flooded the terminal with progress bars on a fresh server and can prompt.
- API reference: `/api/health` returns `{"status":"ok"}`.

### Added
- Release notes carry a ready, checksum-pinned **restore on a new server**
  command (`install.sh --restore /root/vaslid-backup.tar.gz`).
- CI runs installer regression checks (`tests/installers/check.sh`).

## [0.1.0-alpha.4] — 2026-11-23

Fixes found by the owner with real clients (iPhone, V2Box, Hiddify) and by a
third round of real multi-node tests (2 nodes, Ubuntu 24.04).

### Fixed
- **IKEv2 usage was not charged** for phones. Clients configured by the panel
  profiles (iOS, strongSwan app, Windows) use the username as IKE identity, so
  `swanctl` printed no `EAP:` field and the agent ignored the session: no usage,
  no device-limit session, kicks missed it. The IKE identity is now used when it
  equals the EAP/XAuth identity.
- **IKEv2 bytes lost at disconnect / rekey**: the agent subscribes to charon's
  SA events over VICI (`/var/run/charon.vici`) and charges the final counters of
  SAs deleted between two polls. Child SAs are keyed by their unique id, so an
  IKE rekey no longer counts a child twice; counters are charged in every SA
  state (REKEYING/DELETING).
- **Hysteria2 did not connect in V2Box**: V2Box (Xray-core 26) removed "allow
  insecure" and ignores `pinSHA256`. New core option *TLS certificate =
  Let's Encrypt per node domain* (`tls_mode: acme`): each node obtains a valid
  certificate for the domain of its own Hysteria2 host and links verify it
  normally (no `insecure`, no pin).
- **Hysteria2 refused every client after an SNI change**: the self-signed
  certificate kept the old name and hysteria's `sniGuard` rejected the
  handshake. Changing the SNI regenerates the certificate; pinned certificates
  render `sniGuard: disable`.
- Hysteria2 links carry the user secret alone as auth (clients disagree on how
  to read `user:pass`); the agent accepts both forms.
- Hysteria2 restarts when its certificate is renewed (ACME).
- **Node update rollback** accepted an agent that crash-looped and never
  checked Xray; it now requires 8 s of stable uptime, the agent port listening
  and a running Xray, otherwise restores the previous binaries.
- Host SNI is kept for Hysteria2 hosts (it was cleared for non-Xray hosts).
- UI: selected node in the node list was unreadable; version shown as `vv…`.
- Admin CLI usage text named a non-existent `create` command.

### Added
- **Shared speed limit across nodes** (Settings → *User speed limit across
  nodes*: independent per node, or shared total split across the nodes the
  user is connected to). Re-splitting changes only shaper rates; no restart.
- **Agent port guard**: the agent API port is admitted only from the panel's
  addresses (resolved panel domain + addresses the panel connected from), IPv4
  and IPv6; unknown panel address leaves it open instead of orphaning the node.
- Usage collection every 5 s (quota overrun ≈ speed × ≤ 10 s).

## [0.1.0-alpha.3] — 2026-11-22
### Fixed
- Multi-node: ACME certificate domain per node from that node's host SNI.
- Multi-node: the new state reaches every node before a cut-off user is kicked.
- Admin disable / delete / link reset / bulk revocation now reaches every node
  (it used the request context and was cancelled).
- Cutting off a speed-limited user no longer restarts Xray.
### Added
- Delete stored SSH credentials of a node (API + button).

## [0.1.0-alpha.2] — 2026-11-22
### Added
- Hysteria2 authenticates through the agent: per-user speed limit, real client
  IPs (device limit), user changes without restarting hysteria.
- SSH install: optional SHA256 host-key fingerprint checked before the first
  connection; ED25519 preferred and negotiation restricted to the pinned type.

## [0.1.0-alpha.1] — 2026-11-22
First pre-release: panel (Go + Vue 3, Persian/RTL, Jalali), node agent with
mTLS, Xray (VLESS/VMess/Trojan/Shadowsocks, REALITY), WireGuard, Hysteria2,
IKEv2, IPsec XAuth, L2TP/IPsec, PPTP; shared quota across nodes and protocols,
device limits, per-user speed limits, subscription page and profiles,
checksum-pinned installers and updaters, backup/restore and migration.
Fixed during the first real-server validation: os-release parsing in the
installer, Xray release build, pptpd on Ubuntu 24.04 (bundled Debian 12 debs),
L2TP kernel module, Xray live user updates without restart, IPv6 socket kills,
PPTP accounting, nft hashlimit burst, late-session shaping, IPsec MSS clamping,
REALITY default SNI, data race in the agent.

[0.1.0-alpha.8]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.8
[0.1.0-alpha.7]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.7
[0.1.0-alpha.6]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.6
[0.1.0-alpha.5]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/amindarwishorg/Vaslid-Panel/releases/tag/v0.1.0-alpha.1
