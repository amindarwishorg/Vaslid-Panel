# Requirements traceability

Updated for v1.0.1 (section V below; statuses reconciled with docs/test-evidence.md, sessions 7 and 8).

Source: the owner's specification (Persian, kept outside the repository). Every
clause is split into atomic requirements. The example node command in the
source contained a token-like string; it is referenced here as
`REDACTED_EXAMPLE_TOKEN`.

Status legend:
`VERIFIED` = covered by an automated test that passes (unit, integration, real
Xray e2e, or the Playwright UI smoke test `tests/ui/smoke.js` run against the real
binary) · `IMPLEMENTED_UNVERIFIED` = code exists, no automated proof yet ·
`VERIFIED_REAL` = exercised on real Ubuntu 24.04 servers (panel + node on
Hetzner) by the scripted tests recorded in docs/test-evidence.md, session 2 ·
`UI_SMOKE` = (v1.0.0) the page/control renders and is clicked in the
Playwright smoke run; **in v1.0.1 every former UI_SMOKE row is covered by a
functional Playwright test in CI that checks the result through the API
(`uif` = tests/ui/specs/*.spec.js), so those rows read VERIFIED (uif)** · `BLOCKED_EXTERNAL` = needs real infrastructure (Ubuntu 24.04 servers with
systemd/kernel modules, public DNS, Let's Encrypt, a second node) ·
`NOT_STARTED`.

Test abbreviations: `store` = internal/store/store_test.go, `proto` =
internal/protocols/protocols_test.go, `sub` = internal/subscription/sub_test.go,
`agent` = internal/agent/agent_test.go, `api` = internal/api/api_test.go,
`e2e` = internal/e2e/xray_test.go (real Xray 26.3.27), `bk` = backup_test.go,
`jal` = jalali tests (Go + web), `ui` = tests/ui/smoke.js.

## A. Protocols (source: list of protocols)

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| PROTO-01 | VLESS inbound (TCP/WS/gRPC × TLS/REALITY) | protocols/xray.go, agent/xray.go | proto, e2e (reality tcp/grpc, ws) | VERIFIED |
| PROTO-02 | VMess inbound | same | proto, e2e (ws) | VERIFIED |
| PROTO-03 | Trojan inbound | same | proto, e2e (grpc+tls) | VERIFIED |
| PROTO-04 | Shadowsocks inbound, 4 ciphers in a dropdown | same, `SSMethods` | proto, e2e (2022 + classic) | VERIFIED |
| PROTO-05 | IKEv2 (cert + user/pass, PSK) | protocols/cores.go, agent/strongswan.go | proto (validation), agent (render) | VERIFIED_REAL (cert + EAP-MSCHAPv2 incl. IKE identity = username like iOS; accounting with disconnect/rekey/restarts, session 4; PSK mode not yet tested) |
| PROTO-06 | L2TP/IPsec (PSK) | agent/strongswan.go, agent/ppp.go | agent (render, accounting) | VERIFIED_REAL |
| PROTO-07 | PPTP (off by default, explicit warning) | agent/ppp.go, CoreForm warning | agent (render) | VERIFIED_REAL (test environment only; pptpd from Debian 12 bundle) |
| PROTO-08 | WireGuard | agent/wireguard.go | agent (render, counters) , api (sync) | VERIFIED_REAL |
| PROTO-09 | Hysteria2 | agent/hysteria.go | agent (render) , sub (link) | VERIFIED_REAL (connect, accounting, speed limit; Let's Encrypt per-node mode verified with Xray-core 26 strict TLS and the official client; V2Box re-test by the owner pending) |
| PROTO-10 | IPsec (IKEv1 XAuth PSK) | agent/strongswan.go | agent (render, SA parsing) | VERIFIED_REAL |
| PROTO-11 | Invalid combinations documented and rejected (WS+REALITY, VMess+REALITY) | `TransportMatrix`, docs/engineering-decisions.md | proto | VERIFIED |

## B. Architecture / delivery

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| ARCH-01 | Modular panel and node, protocol plugins | internal/protocols registry, contract | proto, agent | VERIFIED |
| ARCH-02 | Versioned panel⇄node contract, compatibility check | contract, version.ContractVersion, nodes manager | api (sync) | IMPLEMENTED_UNVERIFIED (mismatch path) |
| ARCH-03 | Versioned DB migrations | db/migrations, db.Migrate | store (TestMigrationsOnFileDB) | VERIFIED |
| ARCH-04 | Language/framework choice justified | docs/engineering-decisions.md | — | VERIFIED (document) |
| INST-01 | One command on Ubuntu 24.04 asking only the domain | scripts/install.sh, `vaslid-panel setup` | syntax + one-liner simulation | VERIFIED_REAL (published alpha.1 one-liner, only the domain asked) |
| INST-02 | Installer checks DNS, ports, SSL, DB, services; clear errors; re-runnable | install.sh, setup.go | — | VERIFIED_REAL (DNS/port checks with clear errors and safe re-run: session 5 items 2 and 8, rc.3; missing A record shows the hint without aborting since rc.16) |
| INST-03 | Automatic SSL during install | tlsx (autocert), setup | — | VERIFIED_REAL (Let's Encrypt for p.vaslid.com and n.vaslid.com) |
| INST-04 | Node one-command install with one-time token, checksum pinned | install-node.sh, nodes.InstallCommand, enroll | api (token one-time), store | VERIFIED (enrolment) / VERIFIED_REAL (script on real host) |
| INST-05 | Node install over SSH from the panel with live output | api/settings.go sshInstall, sshx, jobs (SSE) | — | VERIFIED_REAL (alpha.1, live job log, node online) |
| INST-06 | Panel update command (backup, migrate, health, rollback) | scripts/update-panel.sh | — | VERIFIED_REAL (backup + migrate + health on every update rc.1–rc.17; forced rollback with a broken build: rc.9, rc.15 — panel 32.5 s with database restore, node 11.7 s) |
| INST-07 | Node update command + "Update" tab in panel | scripts/update-node.sh, sshUpdate | — | VERIFIED_REAL (update-node.sh; panel SSH Update tab (session 6); update through the agent over mTLS from the panel, rc.2–rc.17) |
| INST-08 | Release with assets + checksums from GitHub | .github/workflows/release.yml | — | VERIFIED_REAL (official workflow published alpha.1 and rc.1–rc.17; signed build provenance verified rc.13–rc.17; build and publish jobs separated from rc.16) |
| INST-09 | Example command in source is not used verbatim; real command is generated and verified | nodes.pinnedScript | one-liner simulation | VERIFIED |

## C. Dashboard

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| DASH-01 | Total users | api dashboard, Dashboard.vue | api, ui | VERIFIED |
| DASH-02 | Active users | same | api, ui | VERIFIED |
| DASH-03 | Today's usage | store.NodeTrafficTotal | api (node today bytes) | VERIFIED |
| DASH-04 | Connected nodes | dashboard nodes_online | api | VERIFIED |
| DASH-05 | CPU % + core count | telemetry | ui | VERIFIED (uif; was UI_SMOKE) |
| DASH-06 | Memory % + RAM size | telemetry | ui | VERIFIED (uif; was UI_SMOKE) |
| DASH-07 | Disk % + size | telemetry | ui | VERIFIED (uif; was UI_SMOKE) |
| DASH-08 | Live download/upload rate | telemetry net rates | ui | VERIFIED (uif; was UI_SMOKE) |
| DASH-09 | Uptime in days/hours, refreshed every 5 s | Dashboard.vue interval 5000 | ui | VERIFIED (uif; was UI_SMOKE) |
| DASH-10 | Traffic table by date, per node or all, 1/7/14/30 days | store.TrafficSeries, BarChart | store (series), ui | VERIFIED |
| DASH-11 | Node list with online/offline, IP, IP country, IP provider | dashboard rows, nodes.geo (ipwho.is) | ui | VERIFIED_REAL (country/provider shown on real installs: sessions 2 and 6) |
| DASH-12 | User status % and counts (active/limited/expired/on hold/disabled) | store.CountUsers | store, ui | VERIFIED |
| DASH-13 | Connections per protocol in last 24 h | store.ConnectionsByProtocol | — | IMPLEMENTED_UNVERIFIED |
| UI-01 | Header: logged-in username, clock, activity notifications, logout | App.vue, audit_log | api (audit), ui | VERIFIED (uif; was UI_SMOKE) (header, clock, logout) / VERIFIED (notifications from the audit log: TestAuditAndPasswordChange) |

## D. Users

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| USR-01 | Box: all users with online/offline counts | users/summary | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| USR-02 | Boxes: count + % per status | same | store, ui | VERIFIED |
| USR-03 | Status tabs with counts; click filters | Users.vue tabs, ListUsers(status) | api (status filter), ui | VERIFIED |
| USR-04 | Bulk create popup: prefix, count, start-from, GB (empty = unlimited), Jalali expiry (empty = none), groups, AJAX result + error reason, close X | BulkForm.vue, store.BulkCreateUsers (atomic) | store, api, ui | VERIFIED |
| USR-05 | Single create popup: username [A-Za-z0-9_], GB, Jalali picker or manual date, device limit across all protocols, speed limit Mbps, note, "start on first connection" switch, groups, create/cancel/X, AJAX errors | UserForm.vue, store.CreateUser | store, api, ui | VERIFIED |
| USR-06 | Device limit is total across all protocols (3rd device rejected) | nodes.DevicePlan + enforceDevices; subscription device registry | store (registry), api (sub 403) | VERIFIED_REAL (device kicks on real nodes: sessions 2–3, rc.8, rc.15; local admission on every node) / VERIFIED (store registry, api sub 403) |
| USR-07 | Search with group or all groups | ListUsers(search, group) | store (search, escaping), ui | VERIFIED |
| USR-08 | Select all / several → bulk status change or delete | users/actions | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| USR-09 | List: name + last online/online now, status, used/remaining, days left | Users.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| USR-10 | Top 100 users by lifetime usage | store.TopUsers | ui | IMPLEMENTED_UNVERIFIED |
| USR-11 | Expiring soon (≤ 7 days) | store.ExpiringSoon | — | IMPLEMENTED_UNVERIFIED |
| USR-12 | User popup: status, used/remaining, days left, device cap, speed, created at, groups, sub link + copy | UserDetail.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| USR-13 | "Links" popup: all assigned protocols with copy, downloadable profiles, configs, app connection report | userSubscription, sub_access_log | sub, ui | VERIFIED |
| USR-14 | "Devices" popup: devices that opened the sub link, reject beyond cap, delete one / delete all, X | sub_devices, RegisterDevice | store, api | VERIFIED |
| USR-15 | Edit popup with the creation fields | UserForm (edit) | api (update via UI smoke) | VERIFIED (api: PUT /api/users/{id}) / VERIFIED (uif; was UI_SMOKE) (edit form) |
| USR-16 | Reset links with confirmation → new random sub + protocol credentials | ResetUserCredentials | store | VERIFIED |
| USR-17 | Disable and delete buttons with confirmation | UserDetail | — | VERIFIED_REAL (disable/delete through the API on real nodes: revoke tests rc.14–rc.17, bulk delete of 5000) / VERIFIED (uif; was UI_SMOKE) (confirmation dialogs) |
| USR-18 | Pagination, per-page configurable, default 20, prev/next | ListUsers, Users.vue | api, ui | VERIFIED |

## E. Hosts

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| HST-01 | All hosts by default; protocol tabs with counts | Hosts.vue, HostCounts | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| HST-02 | Host cards: node address, port, host name, ping | Hosts.vue, PingLoop | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| HST-03 | Add host popup: display name with dynamic variables (username, protocol, Jalali expiry, days left, used, remaining, total, server name, node name, status) | RenderRemark | sub (TestRemarkVariables) | VERIFIED |
| HST-04 | Address domain or IP; protocol list of 10 | validateHost | store | VERIFIED |
| HST-05 | Xray protocols → choose inbound from cores | Hosts.vue, validateHost | sub, ui | VERIFIED |
| HST-06 | Overrides with inbound fallback: port, SNI, ALPN, fingerprint, path, host header, security (tls/none/reality) | resolve() | sub (vmess overrides) | VERIFIED |
| HST-07 | allowInsecure switch | links (allowInsecure + pcs pin) | e2e (self-signed TLS pinned) | VERIFIED |
| HST-08 | TLS fragment: length 40-60 bytes, interval 10-20 ms, packets tlshello | links fragment param, XrayJSON fragment outbound | sub | VERIFIED |
| HST-09 | Non-xray protocols: only core + address + display name | validateHost | store | VERIFIED |
| HST-10 | Card actions: copy address, edit popup with all values, delete | Hosts.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |

## F. Groups

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| GRP-01 | Group cards: name, user count, core count, edit/delete | ListGroups, Groups.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| GRP-02 | "No group" box (public items) | /groups ungrouped | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| GRP-03 | Add group popup: name, note, hosts by Xray host name (all/some/one) and per other protocol sections | Groups.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| GRP-04 | "Users of this group": search, 100 newest, checkboxes, count | groups-candidates | ui | IMPLEMENTED_UNVERIFIED |
| GRP-05 | Access rule: item in no group = public; once assigned, only members | AccessibleHosts, render authorized() | store, proto | VERIFIED |
| GRP-06 | Flow: node → protocol on node → host → group assignment | UI + renderer | proto (BuildNodeState) | VERIFIED |

## G. Nodes

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| NODE-01 | List with address, country, name, green/red light | Nodes.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| NODE-02 | Add node popup: name, address, agent port, usage ratio, save/cancel | NodeInput | api, ui | VERIFIED |
| NODE-03 | Node details: name, address, port, status, error reason | getNode | api, ui | VERIFIED |
| NODE-04 | Buttons: sync, install command, SSH, edit, delete | Nodes.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| NODE-05 | Boxes: today GB, 14 days, 30 days, last sync, Xray version, daily table, services from cores, health & errors | getNode | api | VERIFIED |
| NODE-06 | Sync checks connection and shows success/failure; auto every 5 s | nodes.Manager (5 s), SyncNow | api | VERIFIED |
| NODE-07 | Install command: full command, connects with that command only | InstallCommand + install-node.sh | api (enrol) | VERIFIED_REAL (clean server n3 with the panel-generated published command, session 6) |
| NODE-08 | After connect, choose node in cores → protocol works, no manual steps | setCoreNodes → SyncNow → agent Apply | api (state push) | VERIFIED (control plane) / VERIFIED_REAL (all 7 protocol families) |
| NODE-09 | SSH popup tabs: auto install, update, terminal | Nodes.vue | — | VERIFIED_REAL (panel UI in a real browser: install, update, terminal over SSH on clean n3, session 6) |
| NODE-10 | SSH fields: user, IP from node, port, password or private key; saved for later (encrypted) | SaveSSH (sealed), host key TOFU | store (sealed secrets) | VERIFIED (storage) |
| NODE-11 | Start install → live SSH output, node online automatically, green "done" | jobs + SSE + waitOnline | — | VERIFIED_REAL (live output complete after the alpha.8 fix; online automatically) |
| NODE-12 | Edit node with initial fields; re-check after save | updateNode → SyncNow | — | IMPLEMENTED_UNVERIFIED |
| NODE-13 | Full node bundle published on GitHub | release.yml | — | VERIFIED_REAL (v0.1.0-alpha.1 release assets) |

## H. Cores

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| CORE-01 | One box per protocol (xray, ikev2, l2tp, pptp, hysteria2, wireguard, ipsec) | Cores.vue | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| CORE-02 | Click protocol → list; unlimited cores | ListCores | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| CORE-03 | Xray add popup: name + note; inbound builder protocol → transport → security | InboundForm | ui, proto | VERIFIED |
| CORE-04 | VLESS TCP TLS: internal name, port, SNI cert domain, fingerprint, ALPN | NormalizeInbound | proto | VERIFIED |
| CORE-05 | VLESS TCP REALITY: name, port, cover SNI, fingerprint, "generate key" → key, cover site, short id | GenerateReality, InboundForm | proto, e2e, ui | VERIFIED |
| CORE-06 | VLESS WS TLS: name, port, SNI, fingerprint, ALPN, path /ws, Host header | NormalizeInbound | proto | VERIFIED |
| CORE-07 | VLESS gRPC TLS: + service name | same | proto | VERIFIED |
| CORE-08 | VLESS gRPC REALITY | same | proto, e2e | VERIFIED |
| CORE-09 | VMess/Trojan same flows; Shadowsocks: name, port, 4 ciphers | same | proto, e2e | VERIFIED |
| CORE-10 | Xray outbounds: vless/vmess/trojan/ss links or [Interface] | ParseOutboundLink | proto | VERIFIED |
| CORE-11 | WARP auto create (tag, wireguard, endpoint, address, MTU, private/public key) + delete | RegisterWarp | — | BLOCKED_EXTERNAL (Cloudflare API) |
| CORE-12 | Xray routing tab + import config from JSON text | saveRouting, ImportXrayJSON | proto | VERIFIED (import) |
| CORE-13 | IKEv2 list, add popup: name, note, auth mode cert+user/pass or PSK | CoreForm, ikev2Core | proto | VERIFIED |
| CORE-14 | IKEv2 cert mode: server domain/IP, IPsec PSK field, "use panel cert", "self-signed", cert/key paths on node | ikev2Core.Normalize | proto | VERIFIED |
| CORE-15 | IKEv2 PSK mode: server + PSK | same | proto | VERIFIED |
| CORE-16 | L2TP and IPsec: PSK only | pskOnlyCore | proto | VERIFIED |
| CORE-17 | PPTP: name + note only | pptpCore | proto | VERIFIED |
| CORE-18 | Hysteria2: name, note, UDP port, obfs password, rate cap (empty = none) | hysteriaCore | proto, agent | VERIFIED |
| CORE-19 | WireGuard: name, note, UDP port, MTU | wireguardCore | proto | VERIFIED |
| CORE-20 | Core list shows "not active on any node", name, ping, TCP/UDP ports | Cores.vue, Ports() | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| CORE-21 | Edit inline on the same page (not popup) with previous values; delete icon | Cores.vue editing | ui | VERIFIED (uif; was UI_SMOKE) (the same data/actions are covered through the API by the api tests and the real-server runs) |
| CORE-22 | All nodes under each core; selecting a node activates instantly and shows status | setCoreNodes + SyncNow, core_nodes status | api, ui | VERIFIED |
| CORE-23 | Each core can be active on several nodes; port conflicts rejected | PortConflicts, checkCoreNodes | proto, api | VERIFIED |

## I. Settings

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| SET-01 | Login & security: change password | changePassword | — | IMPLEMENTED_UNVERIFIED |
| SET-02 | 2FA with Google Authenticator key + code | totpSetup/Enable | auth (RFC 6238), api (2FA flow) | VERIFIED |
| SET-03 | Admin management with permissions (users, hosts, nodes, cores, groups, settings) | admins API, RBAC | api (RBAC) | VERIFIED |
| SET-04 | Editable panel admin address | panel_path setting, front() | api (validation) | VERIFIED |
| SET-05 | Editable subscription address, other domain allowed only if it points to this server | putSettings resolvesTo | api (validation) | IMPLEMENTED_UNVERIFIED (DNS check) |
| SET-06 | SSL menu: domain + free certificate + obtain/renew; automatic in install | tlsx, obtainSSL | — | BLOCKED_EXTERNAL |
| SET-07 | API key with full owner access | api_keys | api | VERIFIED |
| SET-08 | Backup download of full DB | backup.Create | bk, api | VERIFIED |
| SET-09 | Migrate to another server via SSH in the panel | migrate | — | VERIFIED_REAL (in-panel migration over SSH: rc.3, 4 s; TestMigrationSkipsTheDNSCheck) |
| SET-10 | Danger zone: restart panel | restartPanel | — | IMPLEMENTED_UNVERIFIED |
| SET-11 | Restore from uploaded backup | restoreBackup, backup.Stage/Install | bk (round trip, malicious archives) | VERIFIED |

## J. Subscription page

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| SUB-01 | Username, used, remaining, time remaining | page.html | sub, api | VERIFIED |
| SUB-02 | Xray links as text + QR | page.go QRSVG | sub | VERIFIED |
| SUB-03 | WireGuard text for v2box/Hiddify + downloadable .conf | links wireguard, /file/wg | sub | VERIFIED |
| SUB-04 | IKEv2 downloadable profile + text | MobileConfig, SSwan | sub | VERIFIED |
| SUB-05 | L2TP and PPTP text | links | sub | VERIFIED |
| SUB-06 | Full subscription link copy | page | sub | VERIFIED |
| SUB-07 | "Reset access key" button regenerates all links | /sub/{t}/reset | api | VERIFIED |
| SUB-08 | Fully responsive, especially phones | page.html CSS | — | IMPLEMENTED_UNVERIFIED |

## K. Accounting & enforcement

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| ACC-01 | Usage of every protocol is deducted from one quota (1+3+3 = 7 GB) | IngestUsage | store (TestSharedQuota…) | VERIFIED + VERIFIED_REAL (2 nodes, 3 protocols: 20 MB n1 + 20 MB n2 + 10 MB WireGuard n2 summed into one quota) |
| ACC-02 | Limit reached → account limited and cut off on every node | recompute + cutOff + re-render | store, e2e | VERIFIED + VERIFIED_REAL (2 nodes: 20 MB on node 1 then node 2 cut at the limit; new connections refused on both; no xray restart) |
| ACC-03 | No double counting on retries / concurrency | usage_batches ledger, epoch acks | store (idempotent, concurrent), agent (journal), api | VERIFIED + VERIFIED_REAL (IKEv2: IKE/child rekey, agent and strongSwan restarts without double counting or loss, session 4) |
| ACC-04 | Usage ratio per node | IngestUsage ratio | store | VERIFIED + VERIFIED_REAL (ratio 2 on node 2: 20 MB counted as 40,000,412 B) |
| ACC-05 | Expiry starts at first connection when enabled | recomputeTx activate | store | VERIFIED |
| ACC-06 | Speed limit in the data plane | agent netfilter (tc/iptables), xray marks, hysteria per-client cap | agent (rendering) | VERIFIED_REAL for Xray, WireGuard, IKEv2, PPTP, Hysteria2 (4.5-5.9 Mbit/s at 5); scope per node (default) or shared total split across the user's active nodes (8 Mbit/s: 7.0 alone, 3.5 + 4 on two nodes; TestSharedSpeedLimitSplit) |
| ACC-07 | Concurrent device limit in the data plane (identity limits documented) | DevicePlan, agent Kick | nodes, agent | VERIFIED (TestDevicePlanAcrossProtocolsAndNodes, TestDeviceAdmission, TestDeviceLeasesPerNode, TestHysteriaLoginDeviceLimit) / VERIFIED_REAL (rc.8, rc.15: Xray device refused 0.69 s after connecting with the panel stopped) |

## L. Security

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| SEC-01 | Secrets encrypted at rest | secretbox | store | VERIFIED |
| SEC-02 | mTLS panel⇄agent, one-time expiring enrolment tokens | certs, enroll | api, store | VERIFIED |
| SEC-03 | CSRF, Origin check, SameSite=Strict cookies, CSP, security headers | api middleware | api | VERIFIED |
| SEC-04 | Brute-force limiting | rateLimiter | api | VERIFIED |
| SEC-05 | No shell for system commands; validated config values | agent.Runner, validators | agent, proto | VERIFIED |
| SEC-06 | Checksum-pinned installers | release.yml, pinnedScript | simulation | VERIFIED_REAL (published one-liners verify installer sha256; installers verify bundle sha256; forced mismatch refused) |
| SEC-07 | Audit logging | audit_log | api | VERIFIED (TestAuditAndPasswordChange: actions recorded with actor, shown in notifications) |
| SEC-08 | Backup archive safety (no traversal/links) | backup.Stage | bk | VERIFIED |
| SEC-09 | No secrets committed to the public repository | .gitignore, review | manual check | IMPLEMENTED (.gitignore, review of every commit; no automated secret scan) |
| SEC-10 | SSH host key pinning, private keys never sent to the browser | sshx TOFU, resources.go | — | VERIFIED + VERIFIED_REAL (wrong fingerprint refused in the panel UI before any command, session 6) |
| UI-02 | Bilingual (Persian default), RTL/LTR | i18n.js | ui | VERIFIED (uif; was UI_SMOKE) |
| UI-03 | Jalali calendar everywhere | jalali.js/go | jal | VERIFIED |
| UI-04 | Mobile responsive admin UI | style.css | ui (iPhone 13, no overflow) | VERIFIED (uif; was UI_SMOKE) |
| SEC-11 | Agent API reachable only from the panel | agent guard (VASLID-IN / VASLID-IN6) | agent (TestAgentPortGuard), real netfilter CI | VERIFIED_REAL (port dropped from the internet, panel keeps nodes online) |
| OPS-01 | Node update rolls back a broken agent or xray | update-node.sh healthy/rollback | — | VERIFIED_REAL (crash-looping agent, broken xray bundle) |
| DOC-01 | API reference lists every route | docs/api.md | api (TestAPIDocsListEveryRoute) | VERIFIED |
| SEC-12 | SS-2022 inbound never accepts the server key alone | agent withSSPlaceholder | agent (TestSS2022KeepsReservedUser) | VERIFIED_REAL (n3: only user disabled → link and server key refused, session 6) |
| ACC-08 | Long VLESS-Vision connections charged while they flow (quota enforced) | vaslid-xray.service XRAY_BUF_SPLICE=disable | installer check | VERIFIED_REAL (n3: cut at 50.4 MB with a 30 MiB limit) |
| INST-10 | Fresh install and backup/restore are separate paths | install.sh / setup --restore | — | VERIFIED_REAL (session 5: fresh p2 with own CA/admin; restore only with --restore) |


## V. v1.0.1 requirements (owner's v1.0.1 prompt)

| ID | Requirement | Implementation | Tests | Status |
|---|---|---|---|---|
| V-ACC-01 | Ungrouped hosts: usable by nobody (subscription, data plane) | store.Host.UsableBy, protocols render, subscription | store `TestGroupAccessRule`, uif ACC-02 | VERIFIED |
| V-ACC-02 | Public hosts: every eligible user; limits still apply | same | store, uif ACC-02, real (u_vip/u_basic data plane) | VERIFIED_REAL |
| V-ACC-03 | Groups: members only; removing membership/last group revokes; last group → Ungrouped (not public) | store, render | store, uif ACC-02, real (`u_basic` refused on vip inbound) | VERIFIED_REAL |
| V-ACC-04 | Migration keeps v1.0.0 access (group-less → Public), transactional, idempotent, audited | migration 0007 | db `TestMigrationV100HostsKeepAccess`, real upgrade (subscriptions identical) | VERIFIED_REAL |
| V-AUTO-01 | Hosts created automatically on core activation, all protocols, multi-inbound Xray, IP hosts | protocols/autohost.go | proto `TestAutoHostsIdempotent`, uif ACC-01, real EC2 (34 hosts) | VERIFIED_REAL |
| V-AUTO-02 | Idempotent, race-free, admin edits preserved, deactivation handled, state pending/ready/error/disabled, not usable before ready, no automatic access | same + api hostStatuses | proto (concurrent), api `TestAutoHostAccessEditNotCustomized`, uif ACC-01/03 | VERIFIED |
| V-IPP-01 | Pool per node: register, detect (AWS IMDS), edit, assign, reserve, release, disable, delete, history, search/filter, capacity | store/ippool.go, api/ippool.go, IPPool.vue, agent DiscoverIPs | proto/store tests, agent `TestDiscoverIPsIMDS`, uif IPP-01..03, real EC2 discovery | VERIFIED_REAL |
| V-IPP-02 | One owner per IP; one IP per user per node; no concurrent double assignment | unique indexes + conditional update | `TestIPPoolConcurrentAssign`, migration test, real (conflicting assignment refused) | VERIFIED_REAL |
| V-IPP-03 | Owner egress from its IP on every protocol, nobody else's (TCP+UDP) | agent ippool.go, netfilter, xray, hysteria | agent render tests, real EC2 matrix (Xray, Hysteria2, WireGuard, IKEv2, XAuth, PPTP; L2TP via main address) | VERIFIED_REAL |
| V-IPP-04 | Tampering refused (other address, other UUID, IPsec/PPTP on another owner's address) | ingress filter, MayUse, poolIngressOK | `TestPPTPDialedAddr`, real tamper runs | VERIFIED_REAL |
| V-IPP-05 | Fail-closed: disabled/error IP, missing rule, old agent, reboot, panel down | MayUse, VASLID-POOL/NAT RETURN, drift | `TestIPPoolFailClosed`, real EC2 | VERIFIED_REAL |
| V-IPP-06 | Release only after the node confirmed; user delete releases (not the cloud address); reassign | releaseTx, CompleteIPReleases | `TestIPPoolReleaseAndReassign`, real EC2 | VERIFIED_REAL |
| V-IPP-07 | Same port on different IPs; core binding per node in the UI | PortConflictsBound, Cores.vue | `TestPortConflictsBound`, real (443 on 4 IPs) | VERIFIED_REAL |
| V-IPP-08 | No IMDS/node/private access from VPN users | netfilter, xray/hysteria ACL | real EC2 (WireGuard, Xray) | VERIFIED_REAL |
| V-IPP-09 | Provider-agnostic model; Hetzner manual IPs | ippool (manual provider, local=public) | unit | IMPLEMENTED_UNVERIFIED on real extra Hetzner IPs (not purchased) |
| V-IPP-10 | Dedicated IPv6 | — | — | NOT_SUPPORTED (IPv4 only, no leak; known gaps 24) |
| V-TLS-01 | Valid certificates (HTTP-01 only), background issuance, honest states | agent certs.go | real EC2 (4 domains), Hetzner | VERIFIED_REAL |
| V-TLS-02 | Host connection check (DNS, Cloudflare, handshake, chain, SNI) | api/hostcheck.go | api `TestHostCheckTLS` | VERIFIED |
| V-TLS-03 | Honest security labels; links verified in Hiddify's engine | subscription | sub tests, real hiddify-core 5.9.15 | VERIFIED_REAL |
| V-XFF-01 | X-Forwarded-For only from a trusted proxy (setting in UI) | agent xray, Settings.vue | e2e, real cases A/B/C | VERIFIED_REAL |
| V-SES-01 | Session survives reload/new tab; logout/expiry unchanged | router.js, api.js | uif (reload, new tab, logout) | VERIFIED |
| V-I18N-01 | Complete English, RTL/LTR, fonts, digits, persistence; CI check | i18n.js, i18n.test.js | web tests, uif language | VERIFIED |
| V-BRAND-01 | Logo/favicon/fonts in login, sidebar, subscription | brand files | uif (login logo, subscription) | VERIFIED |
| V-SUB-01 | Subscription page mobile/desktop, fa/en, light/dark, no external resources, security headers, dedicated IP display | subscription page | sub tests, uif SUB (8 screenshots) | VERIFIED |
| V-MON-01 | Node capacity from measured values (sessions, load, disk, rates, pool) | api nodeCapacity, Nodes.vue | api tests | VERIFIED |
| V-PRIV-01 | Install/update from a private repository; token never on argv | installers fetch_asset, release notes | local API download test | VERIFIED (download path); full private install not run (repository is public) |
| V-UP-01 | Upgrade, rollback, roll forward with real data | updaters, setup | real (session 8) | VERIFIED_REAL |

## W. v1.0.2 requirements (owner's v1.0.2 prompt)

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| W-01 | L2TP/IPsec ingress and egress on the owner's dedicated IP; others refused | VERIFIED_REAL | `TestL2TPDedicatedInstances`; session 9 (Hetzner fip1, AWS ip1/ip4) |
| W-02 | Dedicated IPs on a second network interface | VERIFIED_REAL | `TestMultiNICRouting`; AWS ip4 on ens6, all protocols |
| W-03 | IP capacity 1 → 2 → 4 without reinstalling the node, no artificial limit | VERIFIED_REAL | AWS 1 then 4 IPs; slots up to 1008 for L2TP, no fixed count elsewhere |
| W-04 | Same port on dedicated and shared addresses where supported (Xray, Hysteria2) | VERIFIED_REAL | `TestSharedListenerMovesToMainAddress`, `TestPortConflictsBound`; Hetzner 443/8444 |
| W-05 | Safe node rollback with an IP pool (no leak, owners held, ownership kept, restored on upgrade) | VERIFIED_REAL | `TestRealRollbackGuard`; Hetzner rc→v1.0.1→v1.0.0(+reboot)→rc |
| W-06 | Two panels never drive the same nodes (fencing) and take-over | VERIFIED_REAL | `TestPanelInstanceFencing`, `TestRaisePanelInstanceAbove`; migration test |
| W-07 | Usage after an old-backup restore charged once | VERIFIED_REAL | `TestReconcileUsageGap`, `TestJournalRestoreGap`; migration + take-back |
| W-08 | Revoked/reset users and changed IP owners not brought back by a restore | VERIFIED_REAL | `TestPostRestoreReview`; rc.6 test panel |
| W-09 | Backup integrity and interrupted restore | VERIFIED_REAL | `TestRestoreSafeguards`; tampered/truncated archives on a real panel |
| W-10 | Accounting accuracy per protocol and condition, no repeatable overshoot | VERIFIED_REAL | session 9 accounting table; `TestRecentNodeKeepsMostOfTheRest`, `TestHeldIdleNodeNotBoosted` |
| W-11 | Hiddify: official engine and app | VERIFIED_REAL (emulator) | session 9; physical phone not tested |
| W-12 | Private repository install/update without making the repository public | PARTIAL | API path and failure handling real; full install needs the owner's fine-grained token |
| W-13 | Security review findings fixed with regression tests | VERIFIED | security-review.md items 53–78 |

## X. v1.1.0 requirements (owner's v1.1.0 prompt)

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| X-01 | Every IP an entity: type, operational status and access mode stored separately; main IP managed and listed | VERIFIED_REAL | migration 0010; `TestSyncNodeIPs`; session 10 sync (Hetzner, AWS) |
| X-02 | IP sync: main/secondary/Elastic (ENI)/Floating; manual rows kept; missing marked, history kept; no duplicates; last sync and errors shown | VERIFIED_REAL | `TestSyncNodeIPs`; real sync on both nodes, second run unchanged |
| X-03 | Access modes public / selected users / dedicated, user-id sets, transactional, audited | VERIFIED_REAL | `TestIPAccessTransitions`, `TestIPAccessSelectedAndPublic`; AWS matrix |
| X-04 | Isolation in every layer and protocol (Xray, SS, Hysteria2, WG, IKEv2, XAuth, L2TP); tamper refused; fail-closed (agent down, NAT flushed, reboot) | VERIFIED_REAL | `TestComputePoolSharedAccess`, `TestXrayInboundEgress`; session 10 matrix, tamper, fail-closed (PPTP: same mapping, not re-run on AWS) |
| X-05 | Released IP not reassigned before the node confirms | VERIFIED | `TestIPAccessTransitions` (releasing → assign refused → complete) |
| X-06 | Old agents never serve shared IPs (fail-closed) | VERIFIED | `TestIPAccessFailClosedOnOldAgent` |
| X-07 | Automatic core & host wizard: users/access, protocols, Xray variants from the code, group or Ungrouped, real progress, per-item result, idempotent | VERIFIED_REAL | session 10 wizard run on ip3; UI test V11-03 |
| X-08 | Manual core creation kept; IP selectable for every protocol | VERIFIED | Cores page, `bindable`; UI tests 53+3 |
| X-09 | Ungrouped hosts usable by nobody; groups never bypass IP ownership | VERIFIED_REAL | session 10 (wizard hosts hidden, then visible only to the IP's users) |
| X-10 | Create user with a group of the same name | VERIFIED | `TestCreateUserWithGroup`, UI V11-01 |
| X-11 | Bulk IP and host operations with per-item results | VERIFIED | `TestBulkHostAccess`, UI V11-02; bulk IP API |
| X-12 | Device management (names, OS version when stated, disconnect, expiry, record cap) | VERIFIED | `TestDeviceRenameAndExpiry`, `TestOSVersionFromUserAgent` |
| X-13 | iOS Connect On Demand profile; Android Always-on guidance; kill switch not claimed | VERIFIED (generation) | `TestSubscription…` on-demand plist; **manual device test pending** |
| X-14 | Overshoot measured at 20/100/500/unlimited, one and two nodes, multi-stream | VERIFIED_REAL | session 10 table; known-gaps 39–40 |
| X-15 | Upgrade from v1.0.0/v1.0.1/v1.0.2 without changing access (incl. v1.0.0 group-based dedicated nodes) | VERIFIED (local tag builds) + real test panel v1.0.2→rc | session 10 upgrade table |
| X-16 | Post-restore review covers IP access changes | VERIFIED_REAL | session 10 restore on the test panel |
| X-17 | Release security: immutable tags, admin-only tag creation, publish only from v* tags | VERIFIED_REAL | rulesets active (push showed the bypass for an admin); reviewer gate tested on rc.2, removed by the owner |
| X-18 | Security review of the new code, findings fixed with tests | VERIFIED | security-review.md items 79–87 (internal, not independent) |
| X-19 | Hiddify: all configs of a test user import and connect | VERIFIED_REAL (emulator) | 44/44 working, own1; physical phone not used |

## Y. v1.2.0 requirements (owner's v1.2.0 prompt)

Columns: previous status (v1.1.0) · root cause · change · files · test ·
result · evidence · final status. `VERIFIED` = automated test in CI;
`VERIFIED_REAL` = also executed on the real test servers (docs/test-evidence.md
session 11). Statuses are updated only from executed checks.

| ID | Requirement | Previous | Root cause | Change | Files | Test | Result | Evidence | Final |
|---|---|---|---|---|---|---|---|---|---|
| Y-01 | Every IPv4 an independent entity, main IP included (own mode, users, cores, hosts, audit) | PARTIAL (main IP always public) | main IP excluded from the agent pool; one owner per node (unique index) | main IP in the pool spec (`main`), ownership modes for the main IP, index not unique | migration 0012, protocols/ippool.go, store/ippool.go, agent/ippool.go | `TestEndpointScenarioNodeState`, `TestMainIPNeverFiltered`, `TestV120MainIPAndIPCoresWithRealAgent` | pass; real: main IP dedicated on AWS, agent reachable, SSH kept | CI + test-evidence S11 | VERIFIED_REAL |
| Y-02 | Combined access scenario (main→A, IP2→B, IP3→A+C, IP4 public, IP5 available), egress by endpoint, all protocols | NOT SUPPORTED | owner egress: a dedicated owner always left from its own IP | endpoint egress (`EndpointEgress`), `MayUse` per IP | protocols/ippool.go, agent/ippool.go | `TestEndpointPoolAcceptanceMatrix`, `TestEndpointScenarioNodeState` | pass; real: Xray/Hy2/IKEv2/XAuth/L2TP/WireGuard per user and IP, tamper refused | test-evidence S11 (§13) | VERIFIED_REAL |
| Y-03 | One independent core per Node+IP+Protocol+Variant; IPsec wizard creates only that IP's cores/hosts (release blocker) | FAIL (shared IPsec core per node, hosts on every IP) | one strongSwan connection per kind per node | per-core strongSwan connections (`local_addrs`), xl2tpd per IP, wizard key `ip<id>:<proto>`, migration split | agent/strongswan.go, protocols/render.go, api/ipwizard.go, migration 0012 | `TestSwanctlIndependentCores`, `TestL2TPPerCoreDaemons`, `TestMigrationV110SplitsIPsecCores`, `TestPortConflictsPerIP` | pass; real: per-IP strongSwan connections and xl2tpd on AWS | test-evidence S11 | VERIFIED_REAL |
| Y-04 | Independent PSK per core/IP (IKEv1 same-IP limit enforced) | PARTIAL (one PSK per node) | IKEv1 PSK chosen by address; real charon ranks the client-side match first, so a `%any` key beat the per-address key (finding 98); a refused core change was saved (99) | per-address keys owned by (address, `%any`), main address keyed; PSK change applied to the IP's XAuth/L2TP pair; node check before save | protocols/render.go, agent/strongswan.go, api/resources.go, store/cores.go | `TestSwanctlIndependentCores`, `TestV120MainIPAndIPCoresWithRealAgent` (refusal, pair rotation), `TestRefusedCoreChangeNotSaved` | pass; real: own key up on ip3/ip4/main, other IP's key refused 5/5 (before the fix: ip3's own key refused, ip4's accepted) | test-evidence S11 (§17); security-review 98, 99 | VERIFIED_REAL |
| Y-05 | PPTP removed (history kept, rollback effect documented) | supported (insecure) | — | removed from panel, agent, UI, installers, bundle; migration deletes cores/hosts | many; migration 0012; scripts | `TestPPTPRemovedOnUpdate`, `TestMigrationV110SplitsIPsecCores`, UI V12-01 | pass | CI | VERIFIED |
| Y-06 | IP sync incl. Hetzner Floating IP persistence after reboot / networkd restart | PARTIAL | addresses re-added only on apply | heal loop re-applies on missing added address | agent/ippool.go, agent/agent.go | `TestPoolAddrDrift` | pass; real: FIP back after reboot and networkd restart (5 s) | test-evidence S11 (Hetzner) | VERIFIED_REAL |
| Y-07 | IP pool without manual refresh (release/reassign, race, double click, tabs) | FAIL (manual refresh) | page loaded once | polling while releasing, visibility reload, per-IP busy guard | web IPPool.vue | UI V12-04; API `TestV120…` (release confirmed by the node) | pass | CI | VERIFIED |
| Y-08 | Wizard: Select All valid only, reasons, REALITY SNI www.apple.com, group picker last 5 + search, idempotent | PARTIAL | — | `selectAllValid`, reasons, group picker | web IPWizard.vue | UI V12-05, V12-06 | pass | CI | VERIFIED |
| Y-09 | Firewall: OS firewall automatic; cloud firewall ports and commands; status levels Configured/Listening/Reachable/Authenticated/Traffic Verified | PARTIAL | one "reachable" flag | `HostLevels`; wizard firewall hints | api/hostcheck.go, api/ipwizard.go, Hosts.vue | `TestEnrollAndSyncWithRealAgent` (levels), `TestCorePortsForProviderFirewall` | pass | CI | VERIFIED (cloud firewall: EXTERNAL LIMITATION, no cloud credentials by design) |
| Y-10 | Manual core form Node → IP → Protocol → Variant → Group | PARTIAL | — | `placement` in POST /api/cores with rollback | api/resources.go, PlacementPicker.vue | UI V12-03 | pass | CI | VERIFIED |
| Y-11 | User creation group options (none/same/custom/join existing, atomic) | PARTIAL (same-name only) | — | `create_group` + `group_name`, search, last five | store/users.go, UserForm.vue | UI V12-02, V11-01 | pass | CI | VERIFIED |
| Y-12 | Targeted session revocation (only the lost IP's sessions) | FAIL (whole-node kick per user) | revoke per user on every node | agent `endScoped`, Xray per-inbound cut, panel `RevokeOnNode` | agent/revoke.go, agent/xrayconn.go, nodes/manager.go | `TestScopedRevocationPerCore`, `TestXrayScopedCutByInbound`, `TestV120…` | pass; real: removed IP cut 0.30–0.31 s, other IP continued; IKEv2 cut | test-evidence S11 (§26) | VERIFIED_REAL |
| Y-13 | Backup/restore with the new model | — | — | test | backup | `TestBackupRestoreV120IPModel` | pass | CI | VERIFIED |
| Y-14 | Upgrade from v1.0.0/1.0.1/1.0.2/1.1.0; old agents fail closed; rollback documented | — | — | legacy strongSwan union for old agents; owner_egress kept | protocols/render.go, docs/upgrade-1.2.0.md | `TestLegacyAgentStrongSwanUnion`, `TestOwnerEgressNodeKeepsV110Rules`, migration tests | pass; real: v1.1.0→rc.2 upgrade; panel rollback rc.2→v1.1.0→rc.2; agent rollback to v1.1.0 (finding 96 fixed); from v1.0.0, v1.0.1, v1.0.2 direct and chained to rc.3 on a real server | test-evidence S11; security-review 96 | VERIFIED_REAL |
| Y-15 | Accounting and quota overshoot at 20/100/500/1000 Mbit/s (§24–25) | VERIFIED_REAL (v1.1.0 rates) | — | — (measurement on the v1.2.0 model) | — | `TestByteLease*`, policy tests | real: client−panel ≤ 0.02 MiB in every run; overshoot −0.35/+0.42/+10.8/+25.4 MiB; 1000 Mbit/s not reachable on the path (~620) | test-evidence S11 (§24–25) | VERIFIED_REAL (1000 Mbit/s: EXTERNAL LIMITATION) |
| Y-16 | IKEv2 accounting incl. strongSwan restart (§25) | VERIFIED_REAL | — | — | — | strongSwan collector tests | real: 104.11 % clean, 104.13 % with a restart (inner IP bytes), nothing lost | test-evidence S11 (§28/§25) | VERIFIED_REAL |
| Y-17 | Cross-node aggregate speed limit; per-user limits on every interface (§27) | PARTIAL | shaper only on the main interface (finding 97) | shaper on every egress interface, one IFB | agent/netfilter.go | `TestRenderTCShapesEveryEgressInterface`, `TestRealTCAcceptsRenderedShaper` (CI, root) | real: total 40 → 33.3 Mbit/s over two nodes; per node 37.1 + 37.4 (before: 533 on the second ENI) | test-evidence S11 (§27); security-review 97 | VERIFIED_REAL |
| Y-18 | Device management / limit across IPs and nodes (§28) | VERIFIED_REAL (v1.1.0) | block (10 min) outlived a limit change | blocks lifted when the panel's leases drop or raise the limit | agent/devicelease.go, agent/policy.go | `TestDeviceAdmission`, `TestDeviceKicksLiftedWhenLimitLoosened` | real: second device on another IP's core cut after 0.7 s; admitted at once after removing the limit (before: blocked) | test-evidence S11 (§28) | VERIFIED_REAL |
| Y-19 | Mobile profiles, honest kill-switch claims (§29) | VERIFIED (profiles) | — | v1.2.0 notes; owner's phone test recorded | docs/mobile-profiles.md | profile tests | generated profiles validated; no physical device test by the agent | docs/mobile-profiles.md | VERIFIED (device: REQUIRES MANUAL DEVICE TEST) |
| Y-20 | Full subscription in the Hiddify engine (§30) | VERIFIED_REAL (v1.1.0) | — | — | — | — | real: own1 40/40 links (38 through hiddify-core, 2 WireGuard) with the right egress | test-evidence S11 (rc.3) | VERIFIED_REAL (app on a phone: not run) |
| Y-21 | Known gaps fixed or documented (§31) | — | — | items 50–56 | docs/known-gaps.md | — | — | docs/known-gaps.md | DOCUMENTED |
| Y-22 | Threat model, review, internal pentest; no external pentest (§32) | — | — | security review items 92–99 | docs/security-review.md | tamper scripts (`v120_tamper.sh`) | real: cross-IP attempts refused | security-review; test-evidence S11 | VERIFIED_REAL (external pentest: NOT DONE) |
| Y-23 | Backup/restore (§33) | see Y-13 | — | — | — | `TestBackupRestoreV120IPModel` | pass | CI | VERIFIED |
| Y-24 | Protocol matrix with an independent observer, every protocol, per IP (§35) | VERIFIED_REAL (v1.1.0) | — | — | — | e2e (real Xray), `TestReal*` | real: §13 scenario on AWS and Hetzner (VLESS/Trojan/VMess/SS/Hy2/WG/IKEv2/XAuth/L2TP), TCP+UDP egress per IP, rc.2/rc.3; rc.4 regression | test-evidence S11 (§13, Hetzner, rc.3) | VERIFIED_REAL |
| Y-25 | Fail-closed (agent stopped, NAT flushed, address missing, reboot, old agent) (§36) | VERIFIED_REAL (v1.1.0) | old agent saw node-wide union (finding 96) | legacy fail-closed rules | protocols/render.go, agent | `TestLegacyAgentKeepsMainIPMode`, rollback guard tests | real: Hetzner FIP cases, AWS v1.1.0 agent with rc.3 panel (tamper refused) | test-evidence S11 | VERIFIED_REAL |
| Y-26 | Load test on the v1.2.0 model (§37) | VERIFIED_REAL (v1.1.0 rc.3) | idle node collected every 100 ms (idle users near their idle lease) | only transferring users are "near" | agent/policy.go | `TestNearLimitSpeedsUpCollection` | real rc.5: 1/10/20 users × 300 MB on both nodes complete, up to 3.48 Gbit/s, counted = payload + ~460 B/user; idle CPU 28 % → 10 % | test-evidence S11 (§37) | VERIFIED_REAL |
| Y-27 | Consistent UI, Persian first, RTL (§38) | VERIFIED | — | PPTP removed from UI; new forms (placement, group options, PSK hint) | web/src | i18n check (CI), Playwright | pass | CI | VERIFIED |
| Y-28 | Playwright extended (§39) | 56 tests | — | V12-01…06 added | tests/ui/specs/v120.spec.js | 62 Playwright runs in CI (54 test definitions, some per project) | pass | CI | VERIFIED |
| Y-29 | Four installers with checksums; failed pre-release gets a new tag (§40) | VERIFIED_REAL | — | PPTP removed from installers and bundle | scripts/, release workflow | release workflow (build, tests, SHA256SUMS, provenance) | rc.1 failed in CI → rc.2; rc.2, rc.3, rc.4 published; test servers updated with the published, checksum-verified scripts | GitHub releases | VERIFIED_REAL |
