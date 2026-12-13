# Release readiness

**Status: v1.7.0 + Vaslid VPN for Android 1.4.0** (evidence: docs/test-evidence.md
session 20; plan, statuses and the owner's phone list: docs/v1.7.0-plan.md; upgrade:
[upgrade-1.7.0.md](upgrade-1.7.0.md); limits: docs/known-gaps.md 75–79).
PREVIOUS: v1.6.0 + 1.3.0, v1.4.0 + 1.1.0, v1.3.0 / v1.2.0 (sections below).

## v1.7.0 gates (brief §38)

| Gate | Result |
|---|---|
| Every test endpoint identified | ✅ 66 for app1 (+ own1, ded1, pub1, shared1), listed by the harness |
| Reported failures reproduced or explained with evidence | ✅ F-170-01…06; owner's network (SNI/QUIC filtering) remains OWNER REPORTED (known gap 78) |
| Fixable bugs fixed | ✅ tunnel UDP drops, wg-reality upload, SS port pairs, stale names, subscription-domain findings 170–172 |
| Every usable endpoint moved real data | ✅ from a datacentre: app engine 53/53 + IPsec 11/11 (+L2TP) for app1, every runnable endpoint of 4 more users; the phone list is the owner's |
| New UI features implemented | ✅ refresh policy, refresh-all, popups, unsupported toggle, Legal options, texts, address on sign-in, per-tab pings, notification; speed test NOT APPLICABLE (X-31) |
| CI | ✅ on the release commit (Android job: one transient plugin-repository outage, re-run) |
| Security review | ✅ own review, findings 170–178 (not an external test) |
| Upgrade and backup/restore | ✅ 1.6.0 → 1.7.0 on a copy of the real DB (data and every subscription identical); 1.3.0–1.5.0 via the v1.6.0 chain + migration tests (PARTIAL); backup/restore: integration tests |
| Release-signed APK tested | ✅ emulator: rc.2–rc.4 (rc.1 crash found and fixed this way); official asset: see session 20 release section |

## v1.4.0 gates

| Gate | Result |
|---|---|
| CI (Go race, real-Xray e2e incl. device credentials, real iptables/tc/nft as root incl. the shared upload limit, Playwright, Android unit + debug build, govulncheck panel + app engine) | ✅ on every RC |
| Upgrade from the published v1.3.0 on a production-like environment (2 nodes, 5 IPs, users with usage, app 1.0.0) | ✅ real: users, usage, expiry, IPs, cores, hosts, links identical; app stayed connected |
| Per-device VPN credentials, device revoke without a link reset | ✅ real: cut 1.3–2.2 s, other devices/links kept |
| Device limit across nodes, app + external clients | ✅ real (engines of V2Box/Hiddify; V2Box app itself not tested) |
| Shared upload limit across protocols | ✅ real (40 Mbit/s: 45.7 together over 31 s incl. burst) |
| Kernel quota, byte lease, failure matrix | ✅ real (session 16, unchanged paths) |
| Protocol matrix with real traffic (Hiddify core) | ✅ 52/52 + IKEv2/XAuth/L2TP/WireGuard per dedicated IP |
| Disabled IP / IPv6 / ownership changes | ✅ real (AWS EIP + Hetzner FIP) |
| Relay tunnel to California: install from release, benchmark, strict mode, fail-closed, recovery, 5 enable/disable cycles, app through the relay | ✅ real |
| Backup/restore of the new data (stale backup never revives devices or their credentials) | ✅ real restore + tests (two findings fixed) |
| Fresh installs amd64 + arm64, four installers/updaters, relay updater | ✅ real |
| App: in-app update with Play Protect on, protocol matrix (emulator) | ✅ emulator; ⏳ real phone (owner) |
| Google Play submission, developer verification | ⛔ external (owner's Play account) |
| Independent human penetration test | ⛔ not done (internal review + black-box only) |

**v1.2.0** (session 11, known gaps 50–57, security review 92–99; [upgrade-1.2.0.md](upgrade-1.2.0.md)).

## v1.2.0 gates

| Gate | Result |
|---|---|
| CI (Go race, real Xray e2e, real iptables/tc as root incl. a second interface, web unit, 62 Playwright runs) | ✅ |
| Every IPv4 independent incl. the main IP; §13 combined scenario on every protocol (VLESS, Trojan, VMess, SS, Hysteria2, WireGuard, IKEv2, XAuth, L2TP) with egress by endpoint | ✅ AWS (4 EIPs + second ENI) and Hetzner (Floating IP) |
| One core per Node+IP+Protocol+Variant (release blocker) | ✅ (real: per-IP strongSwan connections, xl2tpd per IP) |
| Independent PSKs per IP | ✅ after findings 98/99 (real charon: own key only, 10/10) |
| Tampering refused, fail-closed (agent stopped, NAT flushed, address missing, reboot, old agent) | ✅ |
| Targeted revocation | ✅ 0.30–0.31 s, other IPs kept |
| PPTP removed | ✅ panel, agent, installers, bundle |
| Accounting / overshoot / shared speed / device limit measured | ✅ (1000 Mbit/s: path limit, known-gaps 55) |
| Upgrade from v1.0.0/1.0.1/1.0.2/1.1.0; panel and agent rollback | ✅ real |
| Load on the v1.2.0 model | ✅ see test-evidence (§37) |
| Security review round v1.2.0 (92–99) fixed with tests | ✅ internal review and tests — no external penetration test |
| Release: immutable tags, admin-only tag creation, SHA256SUMS, provenance, no approval gate (owner's decision) | ✅ rc.2–rc.5 |
| Physical phones (On Demand, Always-on, kill switch) | ⏳ owner's manual test; the owner's phone test after v1.1.0 is recorded (docs/mobile-profiles.md) |

PREVIOUS: **v1.1.0 — stable release** (gates below; evidence in
docs/test-evidence.md session 10).

## v1.1.0 gates

| Gate | Result |
|---|---|
| CI (Go race, real Xray e2e, real iptables/tc as root, web unit, 56 Playwright) | ✅ |
| IP access modes isolated on every protocol, tamper refused, fail-closed (agent stopped, NAT flushed, reboot, old agent) | ✅ AWS + Hetzner |
| IP sync on AWS (EIP/ENI, second ENI) and Hetzner (Floating IP); idempotent | ✅ |
| Wizard: cores + hosts per IP, group/Ungrouped, idempotent, honest results | ✅ real ip3 and main IPs |
| Upgrade v1.0.0/1/2 → v1.1.0 keeps links and access; panel rollback with backup | ✅ |
| Post-restore review covers IP access | ✅ |
| Clean install of panel and node from the public release; installer failure paths | ✅ |
| Accounting / overshoot / load measured and documented | ✅ (known-gaps 36, 39, 40) |
| Security review round v1.1.0 (79–89) fixed with tests | ✅ (internal, not an external pentest) |
| Release: immutable tags, admin-only tag creation, SHA256SUMS, provenance | ✅ |
| Physical phones (On Demand, Always-on, kill switch) | ⏳ owner's manual test (known-gaps 46–47) |



PREVIOUS: **v1.0.2 — stable release** (gates below; evidence in
[test-evidence.md](test-evidence.md) session 9, limits in
[known-gaps.md](known-gaps.md), security in [security-review.md](security-review.md)).
How to upgrade, roll back or migrate a production panel: [upgrade-1.0.2.md](upgrade-1.0.2.md).

## v1.0.2 gates

| Gate | Status |
|---|---|
| CI green (Go race tests, real-Xray e2e, real iptables/tc as root incl. the rollback guard in a namespace, web tests, 53 Playwright UI tests, shellcheck, govulncheck, npm audit) | ✅ |
| Seven protocol families, shared IP (Hetzner) with real clients, TCP+UDP egress on an independent observer | ✅ 29/29 Xray/SS/Hy2 + WG/IKEv2/XAuth/L2TP/PPTP |
| Dedicated IP on AWS (4 Elastic IPs, incl. a second ENI) and Hetzner (floating IP): ingress and egress per protocol, L2TP included | ✅ |
| Mixed shared + dedicated users without interference; tampering refused; fail-closed | ✅ |
| Rollback of an IP-pool node to v1.0.1 / v1.0.0 (+ reboot) and back, with traffic | ✅ guard |
| Panel upgrade v1.0.0 → v1.0.2 and v1.0.1 → v1.0.2 (links unchanged), panel rollback to v1.0.0 (byte-identical) | ✅ |
| Backup integrity (tampered, truncated, wrong key, newer schema), migration to another server with fencing, take-back, usage reconciliation, post-restore review | ✅ real |
| Accounting error measured per protocol and condition; no repeatable overshoot | ✅ (tunnels count IP-level bytes, +4–7 %) |
| Three independent security reviews; critical/high findings fixed with regression tests | ✅ items 53–78 |
| Hiddify: official engine (all configs) and official Android app in an emulator | ✅ (no physical phone) |
| Private repository: complete install | ⚠️ not tested (no fine-grained token); API path, token checks and failure messages tested |

## v1.0.1 gates

| Gate | Status |
|---|---|
| CI green: Go race tests, real-Xray e2e, rendered firewall rules (incl. IP pool chains) accepted by real iptables/tc as root, web tests incl. translation check, shellcheck, installer checks, govulncheck, npm audit, **53 Playwright functional UI tests** | ✅ |
| Release from the official workflow with sha256-pinned commands and build provenance | ✅ rc.1–rc.3, v1.0.1 |
| Upgrade v1.0.0 → v1.0.1 with real data: no data lost, passwords/settings kept, subscriptions identical, no new access | ✅ |
| Rollback panel (v1.0.0 restore of the automatic backup) and roll forward | ✅ (v1.0.0 stops the panel before refusing a newer backup: fixed for v1.0.1) |
| v1.0.0 node with the v1.0.1 panel; node update; node rollback | ✅ (pool nodes must not be rolled back below v1.0.1: documented) |
| Host access: Public / Groups / Ungrouped in node state, API, subscription | ✅ unit + UI + real data plane |
| Automatic hosts, idempotent, Ungrouped | ✅ unit (concurrent) + UI + real |
| IP Pool: per-user egress TCP+UDP on every protocol, tampering refused, fail-closed (disable, missing rule, old agent), reboot, panel down, release/reassign, load | ✅ EC2, 4 Elastic IPs (L2TP: main address only, documented) |
| TLS: verified certificates, honest labels, Hiddify engine connects; cause of "Not Secure" fixed/detected | ✅ |
| X-Forwarded-For forgery | ✅ real node A/B/C |
| Session kept on reload/new tab; logout/expiry still work | ✅ UI tests |
| Translation fa/en complete with CI check; RTL/LTR; fonts local | ✅ |
| Private repository install/update (token never on a command line) | ✅ download path tested against the GitHub API |
| Secrets: repository history scanned (AWS/GitHub/Slack token formats, private keys): none | ✅ |
| Production panel 91.107.182.86 | not accessed, not changed (out of scope) |

## Not covered by v1.0.1 (documented, not blocking)
| Item | Status |
|---|---|
| Physical client devices (Hiddify app on a phone, Android, Windows) | ⏳ Hiddify **core** 5.9.15 (the app's engine) and Linux clients were used |
| Dedicated IPv6 | not supported (IPv4 only, no IPv6 leak) |
| Multi-IP pool on Hetzner (additional IPs cost money) | model supported (manual registration); not tested with real extra Hetzner IPs |
| More than 2 nodes + EC2, more than 4 dedicated IPs | not measured |

## v1.0.0 gates (session 7)

**Status: v1.0.0 — stable release** (built from the code of release
candidate v0.1.0-rc.18, which passed every gate below on three real Ubuntu
24.04 servers). Supported: Ubuntu 24.04 (amd64/arm64), up to 5000 users and 2
nodes as measured. Evidence: [test-evidence.md](test-evidence.md);
limits: [known-gaps.md](known-gaps.md); security: [security-review.md](security-review.md)
(the project's own review, not an external audit).

## Gates (session 7, three rebuilt test servers)

| Gate | Status | Evidence |
|---|---|---|
| CI on every commit: unit/integration with race detector, real-Xray e2e, rendered iptables/ip6tables/tc accepted by the real kernel tools (root), web tests, shellcheck, installer checks, govulncheck, `npm audit --audit-level=high` | ✅ green | GitHub Actions `CI` |
| Release only from the official workflow (bundles, sha256-pinned installers, `SHA256SUMS`, notes with the four commands, signed build provenance from rc.7) | ✅ rc.1 … rc.18 and v1.0.0; provenance verified rc.13 onwards; from rc.16 the build job runs without write rights or credentials | GitHub Releases, `gh attestation verify` |
| Fresh panel install with the published command on a rebuilt server (own DB, CA, admin, secret path, Let's Encrypt) | ✅ rc.1 | 177074415 |
| Node by the one-command install (generated by the panel, one-time token, sha256 pin) | ✅ rc.1, 164 s | 177246014 |
| Node from the panel UI over SSH with the panel's own key (wrong fingerprint refused, live output, update, terminal) | ✅ rc.1 and rc.3 (Playwright) | 177263580 |
| All 7 protocol families on both nodes with correct accounting | ✅ rc.18: 11/11 paths on both nodes, also with 5000 extra users; egress proven by traffic (IPsec SA / ppp0 counters) | matrix |
| Shared quota with byte leases on 2 nodes; overshoot measured per speed | ✅ rc.18 and v1.0.0 (all runs): ≤ +0.17 MiB at 20, ≤ +9.2 at 100, ≤ +25.1 at 500 Mbit/s per node, ≤ +14.4 MiB unlimited; under 5000-user load ≤ +19.6 at 500, ≤ +35.2 unlimited | lease tests |
| Demand-based shared speed limit; shaping | ✅ rc.17: 19.1 + 19.1 of 40 on two nodes, 36.3 alone; one TCP connection 95 % of the limit (IFB shaping) | speed tests |
| Speed change without an xray restart; shaping from the first packet (IKEv2/L2TP/PPTP) | ✅ | live speed, PPP shaping |
| Device limit across nodes | ✅ local admission (rc.18): Xray device refused 0.41 s after connecting with the panel stopped, device A never cut; Hysteria2 refused at login (rc.17) | device tests |
| Revocation of open sessions (disable/delete/expiry) | ✅ rc.18: Xray closed 0.37–0.50 s, IKEv2 SA 4.4–6.3 s (next collection); per-connection cut: another user behind the same IP keeps its download; proxied users cannot reach the node itself or the metadata service | revoke, shared-IP, loopback tests |
| mTLS pinning, rotation, renewal, revocation, re-enrolment | ✅ real agent | mTLS tests |
| Panel SSH identity: adopt, rotate, revoke; host-key fingerprint required (also for migration) | ✅ real node | SSH identity tests |
| Updates: panel by command (automatic backup), node by command, **node through its agent over mTLS** (log in the panel) | ✅ rc.1 → rc.6 | update tests |
| Forced rollbacks (panel and node) | ✅ **rc.18** (broken build from the official build script): panel binary + DB restored in 32.5 s (port kept), node in 9.7 s (units restored), traffic charged right after | rollback tests |
| Backup/restore in place; migration over SSH to another server | ✅ rc.2 / rc.3 (migration fixed in rc.3: DNS check) | backup, migration |
| Reboot of panel and node; agent crash during traffic; panel outage | ✅ no loss, holds kept | failure tests |
| Disk full on a node | ✅ fail-closed on all protocols, re-verified on **rc.18**: IKEv2, XAuth, L2TP, PPTP refused for a disabled user (also after an agent restart), 0 bytes in the tunnel, 0 charged, 4/4 after recovery; PPP decided before the interface comes up | disk-full tests |
| Security review with regression tests (the project's own, not an external audit) | ✅ round 1: 3 High, 6 Medium, 2 Low; round 2: 1 High, 2 Medium, 3 Low; round 3 (pre-release): 3 High, 5 Medium, Low items — all fixed | security-review.md |
| Load: 5000 extra users | ✅ rc.18: API median 37–49 ms (max 68), panel 4.6 % CPU, nodes in sync 21.6 s, bulk delete 29 s; agent 0 panics, 18–19 MB RSS | load test |

## Not covered by v1.0.0 (documented, not blocking)

| Item | Status |
|---|---|
| Physical client devices (Android, Windows, macOS; IKEv2 PSK mode) | ⏳ only the owner's iPhone (IKEv2, Hysteria2 in V2Box); everything else with Linux clients |
| Ubuntu 26.04; more than 5000 users or 2 nodes | out of scope of v1.0.0 (installer refuses 26.04; not measured) |
| Quota overshoot | never zero, bounded per lease end (known gaps 4) |
| Open IKEv2/PPP sessions of a revoked user unknown to the panel | end at the node's next collection (≤ ~6 s measured) |
| External penetration test | not done |
