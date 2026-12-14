# Progress log

## Session 20 (2026-12-13): v1.7.0 + Vaslid VPN 1.4.0 (dev/v1.7.0)

Plan X-01…X-27 and the owner phone list in docs/v1.7.0-plan.md; evidence in
docs/test-evidence.md (session 20).
- Endpoint harness `android/engine/cmd/epmatrix` (app engine, App API sign-in).
- Tunnels: UDP buffer defaults (agent), framed wg-reality carrier (`tunframe`),
  TCP+UDP port pairs on the relay; 53/53 runnable endpoints PASS.
- Hysteria2 Salamander verified; names follow a changed main address.
- Panel/app: refresh policy, refresh every app with per-device status (schema 19),
  popups, hide unsupported, Legal options, 15 more text keys, hide address at sign-in.
- App 1.4.0: per-tab pings with a shared cap, protected also during IPsec,
  notification with speed/totals; JobScheduler (rc.1 WorkManager crash found on the
  emulator with the release APK).
- Subscription domain: admin API closed there (security finding 170), 30-day grace for
  a replaced name and apps follow the panel's official addresses (171), address and
  recovery on the sign-in screen (172).
- Release: v1.7.0-rc.1 → v1.7.0 (2d26690), official updaters on the test servers,
  matrix on the official build, 30-min stability 180/180, official APK on the emulator.

## Session 19 (2026-12-13): v1.6.0 + Vaslid VPN 1.3.0 (dev/v1.6.0 → main, PR #17/#18/#19)

Plan V-01…V-39 (docs/v1.6.0-plan.md), evidence in docs/test-evidence.md.
- Tunnels: relay clears DF and gives fragments a fresh IP ID (kernel IPsec / unconnected
  UDP send ID 0: ESP integrity errors on the exit); client CHILD_SA replay window 1024;
  conntrack flush when a port changes tunnel; disabled tunnels release 500/4500.
- New engines wg-reality and wg-hysteria2 (WireGuard over REALITY/TCP or Hysteria2/QUIC),
  Iran-like conditions simulated with netem; five tunnels on one relay.
- Hot-add: AWS EIP on an existing and a new ENI, Hetzner FIP; OS configuration from the panel,
  ACME with port 80 taken, per-inbound certificate state, readiness per IP; IKEv2 and Hysteria2
  cores follow the IP's domain (Let's Encrypt).
- Xray version manager (schema 18), app legal/texts/exit-IP toggle, device window, restore
  keeps revocations, live enable/disable of pool IPs.
- Releases: v1.6.0-rc.1, rc.2 (matrix finding), v1.6.0; provenance verified; in-app update
  from the official APK on the emulator.

## Session 18 (2026-12-12): v1.5.0 + Vaslid VPN 1.2.0 (branch dev/v1.5.0)

Owner's phone results recorded (OWNER REPORTED: IKEv2 failed, everything else worked). Plan and
traceability: docs/v1.5.0-plan.md (U-01…U-27); evidence: test-evidence session 18.
- **IKEv2 root causes, each reproduced on the real path and fixed:** ACME profiles pinned the
  placeholder certificate; decrypted IPsec inherited the tunnel mark behind a WireGuard relay;
  ESP-in-UDP larger than the tunnel MTU; the IPsec tunnel engine never carried client IPsec
  (`if_id_in`); MSS 1360 too large for paths < 1464 bytes without ICMP (now 1320, helper TUN
  1360). Verified: built-in and helper, direct and via both tunnel engines, Hetzner and AWS,
  `.sswan` in the official strongSwan client, XAuth via the IPsec engine.
- **App 1.2.0:** server/protocol tabs, real ping (setup vs RTT; IKE RTT), group test, refresh
  with reconcile, About from the panel, IPsec counters; official 1.0.0 → 1.2.0 upgrade kept login.
- **External devices** (schema 17) with a real 3-device test; found and fixed: an address kick cut
  the external device too (F-150-01).
- Measured: shared upload limit ≤ +2 % over 40 s at 20/40/100; quota overshoot; relay reboot;
  panel upgrade chain 1.3.0 → 1.4.0 → 1.4.2 → 1.5.0 identical (local, built from the tags).
- Not done: battery, Iranian upload, external penetration test, many-flow test.

## Session 17 (2026-12-12): rebuilt test environment, v1.4.0 + Vaslid VPN 1.1.0 released

AWS us-east-1 (Virginia, incl. the former test node) became the owner's production and was not
contacted; the test environment was rebuilt: Hetzner Panel/Node/Tunnel test servers + Floating
IP, AWS us-west-1 (one EC2: main IP + 2 EIPs), new DNS names; guards updated (awsca, vt, cf.sh).
- **Upgrade from v1.3.0** on a production-like environment built with the published v1.3.0
  installers: identical users, usage, IPs, cores, hosts and links after the official updaters.
- **W-16** per-device VPN credentials (revoke cuts one device in ~2 s), **W-11** shared upload
  bucket per user; findings fixed: restore kept device credentials, post-restore review held app
  users (device credentials in the digest), VMess "auto" cipher broke Hiddify, Go advisories,
  nft kbytes units; AWS stop/start drops the auto main IP while EIPs sit on eth0 (documented).
- Real tests: device limit across nodes, protocol matrix 52/52 (Hiddify), IPsec family, disabled
  IPs, IPv6, ownership, idle CPU, arm64 fresh installs, relay to California (benchmark,
  fail-closed, cycles), app 1.0.0 → 1.1.0-rc.3 in-app update with Play Protect, app matrix.
- Released v1.4.0-rc.2 … rc.5 and **v1.4.0** (PR #11), app 1.1.0 assets; official smoke on v1.4.0.

## Session 16 (2026-12-06): v1.4.0 relay tunnels (branch dev/v1.4.0)

New AWS account (profile ebrahim-test, us-east-1); the Stockholm account is
retired (historical evidence only). Relay tunnels (docs/tunnel.md, RTM
T-01…T-19 in docs/v1.4.0-plan.md):
- **Panel:** tunnels, ports, status machine, subscription rewrite, `/api/echo-ip`, benchmark job and recommendation, Tunnels page, IP pool / Nodes badges.
- **Agent:** WireGuard and IKEv2/IPsec engines (own charon via VICI), fail-closed policy routing, self-repair, rollback guard.

Tested on the real Hetzner relay (tun.vaslid.com) → AWS us-east-1 exit IP
3.225.79.57:
- every protocol;
- both engines and both failure modes;
- outages, rotation and limits;
- a tc netem simulation (labelled).

Findings:
- F-140-03: device-limit kicks after the pool egress rule; released versions are affected; fixed.
- F-140-04 and F-140-05: development builds only; fixed.
- The IPsec engine cannot carry the node's own IPsec clients (kernel limitation). Those stay direct and WireGuard is recommended.

Later in session 16:
- **Found through the app-through-relay test (T-14) and fixed:**
  - WireGuard behind a relay gets a tunnel-sized MTU (bd8745e).
  - Shadowsocks UDP on pool IPs was dropped by `VASLID-IPIN`; released versions are affected (9e60619).
  - A panel update now re-renders every node's state, and Sync pushes it (8103812).
  - The app's strongSwan helper has an IKEv2 certificate + EAP mode for identity ≠ address (0717a3e).
- **T-17:** a real backup and restore with a tunnel passes (`tests/real/backupcheck`).
- **IPsec data in the app through the relay:** NOT TESTED. The test Mac's VPN drops zero-checksum ESP-in-UDP.
- **W-09 real:** switch in the last 256 MiB verified on dev.268 (5/5). Two defects fixed on the way: zero end-game seed (v1.3.0 affected); ask before collect.
- **W-05 real:** IKEv2, XAuth and L2TP within the 2 % + 256 KiB bound. Five kernel quota defects fixed on the way: initial ratio, re-arm, anchor, stale-ratio, ratio floor.
- **Deleted users' leases** are now removed from the nodes.
- **Panel debug:** `VASLID_LOG_LEVEL=debug`.
- **CI:** guarded Gradle retry.

CI fixes: dashboard select width, an ACME test race. Evidence:
~/.vaslid-test/evidence/tunnel-session.md (to be merged into
docs/test-evidence.md).

## Session 13 (2026-12-05): v1.4.0 (branch dev/v1.4.0)

Done: per-user speed scope with migration 0014 (existing users keep their
scope, new users default to total; verified on the test panel), kernel
quota (nftables quota objects per user over every plane, thresholds from
the measured kernel/engine ratio, soft hold before the lease hold), fix of
WireGuard bytes lost when a peer was removed between collections (billing;
released versions affected). Real tests: test-evidence session 13.

## Session 12 (2026-12-04): v1.3.0 + Vaslid VPN 1.0.0 (branch dev/v1.3.0)

Done: byte lease v2 (a4db5d4), App backend (login codes, enrolment with
key attestation, rotating PoP tokens, App API, APK releases, stamped
downloads), Vaslid VPN Android app (Kotlin/Compose, Go engine with Xray),
app section on the subscription page, App management UI, IP location
editor, Hetzner Floating IP discovery through the API (§19), settings never
return secrets (finding 100). Security updates: app engine on Xray
v26.11.9; node Xray v26.3.27 and Hysteria v2.14.0 built with patched
dependencies (govulncheck). CI: Android job.

Real tests (test-evidence session 12): the app on the Android emulator
(not a real phone: reconnect, kill switch, server switch, revocation,
disabled account, mock location, in-app update; 5 app bugs found and
fixed), IKEv2 PSK + EAP on the Hetzner Floating IP (§17), Hetzner FIP API
discovery with attach/detach/move and a temporary FIP (§19, one bug found
and fixed), disabled IP on Hetzner FIP, AWS ip3 and AWS main IP with stale
clients on every protocol (§20, no leak; finding 101).

Own lapses: test credentials printed to the terminal three times (a
subscription URL, a login code, a VMess UUID of a fresh test user); each
was rotated at once. The commit d4b3873 went in with a failing docs test
(fixed in 835cd8f).

Continued (same day, v1.3.0-dev.5 → rc.1, tag v1.3.0-rc.1 = 7a73d1d):
- Real findings fixed: WireGuard endpoints never connected in the app on
  Xray 26.11.9 (finding 104, 7022267); lease v2 cut the first connection on
  a node the user moved to at ≥ 100 Mbit/s (agent asks when < 3 s are left,
  seed 32 → 128 MiB after rc.2); proxy users reached the node's own public/floating
  addresses (finding 103); learnt panel addresses never expired on the
  agent port (finding 105); owner-only Settings controls never shown (UI
  checked `admin.owner`); APK files missing from backups/migrations; no
  open-source licence notices in the app.
- Tooling: lease_switch.sh (sequential hiddify, node-enforced rate, public
  target), engine test binary on the emulator for engine logs, temporary
  enrolled debug device (revoked afterwards).
- Temporary resources: Hetzner `Vaslid-Mig-Test` 91.107.159.63
  (mig1.hztest.vaslid.com) for the v1.2.0 → v1.3.0 upgrade path.

Continued (2026-12-04/05, rc.2 → rc.4, tag v1.3.0-rc.4 = 3b08107):
- Real findings fixed: tunnel clients reached the node itself (finding 106,
  cb9c5f8, verified on rc.3); Hysteria2 clients of a limited user ran
  unshaped up to the agent's next 5 s tick (e58f801); in-app IKEv2 never
  connected (identity misuse, then ECDSA certificates Android refuses:
  RSA certificates for IKEv2, 3b08107, verified on rc.4 on the emulator);
  app showed sizes in MiB where the page showed MB (Z-03); the app showed
  0 B for IKEv2.
- Verified on real nodes: finding 103 (24 proxy links + Hysteria2),
  upgrade v1.2.0 → rc.2 with backup/restore of the APK (Z-41), aggregate
  speed (REALITY/WireGuard), lease matrix rc.2 (32 MiB seed → 128 MiB).
- Not done: kernel quota backstop (plan D3, known-gaps 63); panel
  redesign (Z-16); L2TP not tunnel-tested for finding 106 (known-gaps 65).
- Own lapses (reported): part of a test user's subscription token printed
  in a form-action dump on the temporary migration panel (rotated, server
  deleted); commit e58f801's message names docs it does not contain (docs
  in 8b75226).

Continued (2026-12-05, rc.5 → rc.8, tag v1.3.0-rc.8 = c49fcab):
- Z-06 fixed: one speed class per user on a node for every protocol
  (IFB class + shared upload bucket, f350ffd; rc.5 37 Mbit/s of 40 for
  Hy2 + REALITY, WG + REALITY, IKEv2 + REALITY on one node).
- Real finding fixed (rc.8): users at 500 Mbit/s or unlimited were cut
  ~115 MiB before the quota; the agent asked once per lease and the panel's
  hysteresis declined. rc.6 (no seeds at the end) and rc.7 (raise by time
  left) did not fix it — the panel rows sampled at 0.25 s showed the real
  cause; rc.8 answers every request and re-asks when more urgent.
- Verified on rc.8: overshoot 20/100/500/unlimited within the bound, lease
  switches 12/12, regression smoke 167/167 links + tamper + tunnels, idle
  CPU 4.0 % (v1.2.0 10–11.5 %), App API/download load. App release assets
  with SBOM and licence notices.
- Own lapse: f350ffd failed CI (TestReal assertion outdated), fixed in
  f6faa17 before any tag; not bypassed.

Released (2026-12-05): PR #9 → tag v1.3.0 (a799adc), checksums and
provenance verified; Vaslid VPN 1.0.0 built from the tag and attached (APK,
AAB, SBOM, notices, signer, checksums); test environment on v1.3.0 with
the final app; final emulator pass; cleanup and HANDOVER.md. Open: AWS
observer security-group rules (expired AWS session).

## Session 11 (2026-12-03/04): v1.2.0 (branch dev/v1.2.0)

Done: every IPv4 an independent entity incl. the main IP (migration 0012,
schema 12), endpoint egress, one core per Node+IP+Protocol+Variant
(per-IP strongSwan connections, xl2tpd per IP), independent PSKs, PPTP
removed, targeted revocation (0.3 s), IP pool without manual refresh,
wizard and core-placement forms, user-creation group options, Hetzner
Floating IP persistence, legacy-agent fail-closed rules (finding 96).
Real tests on Hetzner and AWS (test-evidence session 11): §13 scenario on
every protocol, tamper, fail-closed, upgrades from v1.0.0/1/2 and v1.1.0,
panel and agent rollback, accounting/overshoot at 20–620 Mbit/s, shared
speed across nodes, device limit, full subscriptions in the Hiddify engine,
load. Real findings fixed with tests: 96 (old agent saw node-wide union),
97 (second ENI unshaped), 98 (per-IP PSKs ineffective on charon), 99
(refused core change saved), device block outlived a limit change, idle
node collecting every 100 ms. Pre-releases rc.2–rc.5 (rc.1 failed in CI).

The AWS session expired (2026-12-03 ~22:50 UTC): security-group cleanup
and bigger load instances need `aws login --profile vaslid-test`.

## Session 10 (2026-12-03): v1.1.0 (branch dev/v1.1.0)

Done: IP access modes (dedicated/selected/public, schema 0010, agent
feature ip-access), IP sync (AWS IMDSv2, Hetzner metadata), main IP entity,
automatic core & host wizard (job, per-item results), bulk IP/host
operations, create-group option, device management (names, OS version,
disconnect, expiry; schema 0011), iOS Connect On Demand profile, Android
always-on guidance, idle-node lease cap, release rulesets + release
environment. Real tests on Hetzner and AWS (test-evidence session 10); two
bugs found by real tests and fixed (shaped user on shared IP; RBAC of the
wizard). rc.1 published; rc.2 built (workflow artifact) and installed with
--bundle (publication waits for the owner's approval).

Blocked on the owner: AWS session expired (`aws login --profile
vaslid-test`) — needed for security-group ports, staged load tests on a
bigger instance and the clean-install test; release approvals in GitHub.

## Session 1 (2026-11-22)

Done and pushed (branch `claude/affectionate-hamilton-u6wtld`):

1. Core: SQLite schema + migrations, sealed secrets (AES-256-GCM master key),
   Argon2id passwords, RFC 6238 TOTP, RBAC, Jalali calendar, repositories.
2. Shared accounting: per (node, seq, epoch) exactly-once usage batches, usage
   ratio per node, on-hold activation at first use, statuses, device registry.
3. Protocol plugins: Xray inbounds (VLESS/VMess/Trojan/Shadowsocks over
   TCP/WS/gRPC with TLS/REALITY), WireGuard, Hysteria2, IKEv2 (cert/PSK +
   EAP), IPsec XAuth, L2TP/IPsec, PPTP; desired-state renderer; links,
   WireGuard conf, mobileconfig, sswan, Xray JSON with TLS fragment, sub page.
4. Agent: mTLS API, runtimes for all daemons, NAT + tc shaper, durable journal.
5. Panel: REST API, node manager (5 s polling, cut-off, device limit), SSH
   jobs with live output, backup/restore/migration, Let's Encrypt, setup.
6. Web UI (Vue 3): every page in the spec, fa/en, RTL/LTR, Jalali, mobile.
7. Installers/updaters (pinned), node systemd units, Makefile, CI + release workflows.
8. Docs: traceability (≈130 atomic requirements), architecture, decisions,
   evidence, gaps, readiness, admin guide (fa), plugin guide.

Tests: 48 Go tests (race) + real Xray e2e + 4 web tests + Playwright smoke
(desktop + iPhone) — all passing. See docs/test-evidence.md.

CI on GitHub Actions: green (https://github.com/amindarwishorg/Vaslid-Panel/actions/runs/45046297861).
PR: https://github.com/amindarwishorg/Vaslid-Panel/pull/1 (draft).
Blocked: real Ubuntu 24.04 panel +
≥ 2 nodes validation not possible in this container (no systemd/kernel).

## Session 2 (2026-11-22, real servers)

- Hetzner test servers: panel `p.vaslid.com`, node `n.vaslid.com` (Ubuntu
  24.04.4). Host keys verified against the Hetzner console; pre-change state
  backups in `/root/vaslid-prebackup/` on both servers (no Hetzner snapshot API
  access was available, so no full-disk snapshot).
- Release assembly moved to `scripts/release/build.sh` (CI and local test
  releases build identical artifacts); installers accept `--bundle FILE`.
- Installed and updated panel + node 10 times with the real scripts; all 7
  protocol families carried real traffic; quota, device limit and speed limit
  measured on real traffic. 16 bugs found and fixed (docs/test-evidence.md).
- Xray user changes and kicks no longer restart xray (live API + drift heal).
- CI: race tests + real `iptables-restore --test` validation as root.
- GitHub pushes now use the owner account (`amindarwishorg`) via a
  repository-local credential setting.

## Session 3 (2026-11-22): second node, multi-node validation
Second node `n2.vaslid.com`, multi-node quota/device/speed/disable tests,
bugs 20–23 fixed, v0.1.0-alpha.3 published and installed everywhere.

## Session 4 (2026-11-23): owner's real-client findings, release preparation
- IKEv2 accounting fixed (identity, VICI final counters, rekey) and measured
  on both nodes; quota and device limit across nodes for IKEv2.
- Hysteria2: per-node Let's Encrypt mode (V2Box), SNI/certificate fix,
  secret-only auth; tested with Xray-core 26 and the official client.
- Shared speed limit across nodes; agent port guard; node update rollback
  hardened and forced on a real node.
- Docs: README, CHANGELOG, API reference (+ coverage test), developer guide,
  Persian admin guide, SECURITY/CONTRIBUTING, issue/PR templates; release
  notes include the changelog and a quick start.
- Test admin `claudetest` created with the owner's approval (password only in
  a root-only file on the panel server) — remove after the tests.

## Session 5 (2026-11-23): fresh install on a new server
New test server `p2.vaslid.com` (h-n4). The published one-command install,
LE, login, backup/restore, disaster restore, update, forced rollbacks and
re-run passed; 4 bugs fixed (33–36); v0.1.0-alpha.5 and alpha.6 published
(p2 runs alpha.6; the three main servers were not touched and run alpha.4).

## Session 6 (2026-11-23): nodes on clean servers, base-version wrap-up
n3 (clean Ubuntu 24.04) installed with the published one-command install and,
after a rebuild, from the p2 panel UI over SSH (Playwright). Bugs 37–41 fixed
(VLESS-Vision quota bypass, IKEv2 initial shaping, SS-2022 server-key access,
SSH job output, owner removal CLI); v0.1.0-alpha.7 and alpha.8 published;
docs, readiness and known gaps updated; PR prepared for merge (owner approval
required).

## Session 7 (started 2026-11-23): close P0/P1 before merge — working plan
Servers (owner decision): h-n1 65.109.212.75 panel (+build server), h-n3
91.107.240.43 node 1, h-n4 91.107.174.89 node 2 (was test panel p2). The
servers 91.107.245.100 and 91.107.254.118 were deleted. No new servers.

Order (check items off here as they land, so work can resume after an
interruption):
- [x] Preserve real-server test harness scripts in `tests/real/` (no secrets).
- [x] P0 mTLS: pin node certificate at enrolment (reject reused node IDs and
      deleted/re-enrolled certs), rotation, revocation, expiry renewal.
- [x] P0 quota: byte leases — real 2-node test done (dev.7 +674 MB → lease
      watch + kick-first in dev.9: +0.24 MiB at 5 Mbit/s … +4.7 MiB at 100).
- [x] P0 aggregate speed limit: demand-based — real test done (dev.10 fixed
      the reshape bug; 20 + 20 of 40 Mbit/s, 37–40 alone).
- [x] P0 security review (docs/security-review.md: 3 High + 6 Medium + 2 Low fixed with tests) + govulncheck / npm audit in CI.
- [x] P1 add/change speed limit without restarting xray (real: PID unchanged, 14.6/38.9 Mbit/s).
- [x] P1 PPP (L2TP/PPTP) shaping from the first packet (ip-up → agent reshape).
- [x] P1 expiry every cycle (ExpireDue); disable/delete via Revoke; leases cut at once.
- [x] P1 panel SSH identity (stable key, from= restriction, adopt, rotation, revocation) + agent update over mTLS + fingerprint required (also for migration). Real: adopt/rotate/revoke on n2.
- [x] P1 install-error display (installer report + enrolment refusals on the node page).
- [x] Dev builds on h-n1 + h-n3 + h-n4 (h-n4 rebuilt via hcloud 17:09 UTC),
      real 2-node tests of leases, shared speed, live speed, expiry, mTLS
      rotation/revocation, panel SSH identity. Build: `/root/.vaslid-build/build-dev.sh VERSION` on h-n1.
- [x] RC phase: rc.1 … rc.6 from the official workflow; all three servers
      rebuilt via hcloud (backups first, host keys verified from three paths);
      panel by the published command, node 1 by command, node 2 from the panel
      UI over SSH (panel key); protocol matrix, leases (also with the panel
      stopped and with a full disk), shared speed, device limit, expiry,
      reboot, agent crash, backup/restore, migration over SSH, updates by
      command and through the agent, installer re-run, external security
      checks, load (1000 users). Bugs found on each rc fixed in the next one.
- [x] Round 2 (owner's review of rc.6), rc.7 … rc.15 from the official
      workflow (build provenance attestations from rc.7): fail-closed on a
      full disk for IKEv2/XAuth/L2TP/PPTP (VICI unload of secrets, PPP
      admission hook, sweeps); byte-lease precision (in-process xray gRPC
      reads, 100 ms watch on users near a ceiling, cut before collect, live
      IPs from xray, no double spend of lowered leases); device leases with
      local admission on every node; IFB shaping; incremental strongSwan
      (VICI) and WireGuard (`wg set`) applies for 5000+ users; agent loop
      never waits for an apply; revocation closes open sessions in the agent;
      bulk deletes without kick storms; enrolment token via environment;
      actions pinned to SHAs; PPTP warning. Real-server finds per RC and their
      fixes: docs/test-evidence.md (rc.7–rc.15); final run on rc.15 incl.
      fail-closed and forced rollbacks.
- [x] Final phase (v1.0.0): four read-only reviews (backend, agent,
      installers/CI/frontend, requirements) → round-3 security fixes
      (proxy isolation from the node, owner-only backup, stale re-apply,
      user ids, sessions, release job without credentials, installers);
      per-connection Xray cut-off; PPP admission in ip-pre-up with a dropping
      interface; lease landing (25 ms); rc.16–rc.18 on the three servers
      (rc.17 found the dual-stack address bug of the new tracker, fixed in
      rc.18); traceability reconciled; developer guide for v1.x.
- [x] Owner approval given for the final phase → PR #1 fast-forwarded into
      `main`; v1.0.0 released from `main` (same code as rc.18).

Current state of the test servers (2026-11-24, end of round 2): panel 177074415
(p.vaslid.com) and nodes 177246014 (n2-nbg, n2.vaslid.com) and 177263580
(n4-fsn, p2.vaslid.com) all on **v1.0.0**; test users tuser1–3
(no load users left; speed scope "node", tuser1 restored to its baseline). The
admin password is only in root-only files on the panel host
(`/root/.vt/`); recovery: `vaslid-panel admin reset-password admin`.
Test harness: `tests/real/panel-host/` (client = panel host).
