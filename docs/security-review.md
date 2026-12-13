# Security review

## v1.7.0 round (2026-12-13)

Review of the v1.7.0 changes by the agent that implemented them (the
project's own review, **not independent, not an external penetration
test**): the framed tunnel carrier, UDP buffer tuning, the subscription
domain, the app's address handling, popups, refresh-all, protected probes,
the notification. CI runs govulncheck on the panel and the app engine.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 170 | Medium | (real finding, test panel) **On a separate subscription domain the admin API answered**: the admin UI was 404 there, but `/api/auth/login`, every admin route, agent enrolment and the echo check worked, so the address handed to every user was a second admin address | the subscription domain (current or replaced) serves only subscription pages, the App API and `/api/health` | `TestSubDomainServesUsersOnly`, `TestSubDomainChangeGrace`; real: sub.hztest/sub2 → 404, paneltest unchanged |
| 171 | Medium | (real finding) A changed subscription domain stranded signed-in apps on the old name (no certificate any more) — an availability problem that pushes operators to keep old names forever | old name served 30 days for users only; the app moves to an official address after verifying it with its own token (whoami device id or signed refresh); a listed address is never replaced; no redirect is followed | `TestAppAccountBases`, `TestSubDomainChangeGrace`; emulator (session 20) |
| 172 | Low | A stamped APK showed only the service name at sign-in: the user could not see where the login code goes | address shown unless the operator hides it; the address can be changed (recovery) | emulator |
| 173 | Low | Framer sockets: the exit side accepts the newest TCP stream on its port | both ends listen on 127.0.0.1 only; the stream carries WireGuard packets (authenticated end to end by WireGuard), so a local process can disturb but not read or inject usable traffic. Accepted | `TestFrameRelayExit` |
| 174 | Info | UDP buffer tuning changes kernel settings on nodes | raise only, never lower; fixed bounded values; through the agent's sysctl path (no shell) | `TestEnsureUDPBuffers` |
| 175 | Info | Pings from the app go outside the VPN (protected sockets) | by design: the probed addresses are the VPN servers themselves; the app states it in the protocol tab | emulator: probes from the device's own address |
| 176 | Info | Popups and texts are operator content shown in the app | plain text only (markup and bidi controls refused at save and at parse), length limits; a required update only with a published APK with SHA-256 and a high enough version code | `TestAppRefreshAllAndPopups`, `V170SettingsTest` |
| 177 | Info | Refresh-all could make every app fetch at once | 60 s minimum between requests per panel, random spread (default 120 s) in the app | `TestAppRefreshAllAndPopups` |
| 178 | Process | During the session a pairing link (with a login code) and a subscription token were printed in the local terminal by a test script (percent-encoded copies escaped the masking) | the login code was replaced and the user's links were reset at once; test output goes through the private masking filter, which now also masks app links (vaslid://, v2rayng://, hiddify://) and percent-encoded URLs | — |

Lock-screen notification: `VISIBILITY_PRIVATE` with a public version that
shows only "connected" (emulator, session 20).

## v1.3.0 round (2026-12-04/05)

Review of the v1.3.0 changes (byte lease v2, App API and Android app,
login codes, APK stamping and downloads, Hetzner Cloud token, IP location
editor) by the agent that implemented them. This is the project's own
review, **not independent and not an external penetration test**.
Real-server checks: docs/test-evidence.md session 12.

Threat model additions: (1) the App API as a new unauthenticated surface
(login-code guessing, enrolment replay, token theft and reuse); (2) the APK
supply path (stamping outside the signed data, update tickets, signer
pinning); (3) a cloud API token stored in the panel; (4) a stale client
configuration used against an IP that was disabled or reassigned.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 100 | Medium | `GET /api/settings` returned every row of the settings table to admins with the `settings` permission, including sealed secrets (panel SSH private key, the login-code HMAC key). Sealed values need the master key to open, but they left the server and appeared in the browser. | Secret keys and every sealed value (`vsb1:`) are filtered from the response (`store.IsSecretSetting`); dedicated endpoints return only public parts. | `TestSettingsNeverReturnSecrets` |
| 101 | Low | (real finding, §20 test) charon loads `xauth` and `eap` secrets as one credential type. A user who may still use an XAuth core (here on the public main IP) completed IKEv2 EAP authentication on the IKEv2 core of their **disabled** dedicated IP with a configuration fetched before the disable. | No credential change possible without new client usernames (profiles must stay valid). The two outer layers hold and were verified: the agent ends the session as soon as charon reports it ("not authorized on this core", same second), and the disabled IP's data-plane rules pass no traffic (0/2 probes, observer saw nothing). Documented as a property of per-user EAP/XAuth secrets. | real: test-evidence session 12 (disabled IP); `swanCoreAllows` tests |
| 102 | Info | (design) Hetzner Cloud token. | Owner-only, checked with a call that reads no project resource, sealed, never returned; only GET requests, only the node's own server and its Floating IPs (no project-wide lists that would expose other servers); errors never contain the token or URL; a missing or revoked token never affects users. | `TestHetznerTokenAndDiscovery`, `TestServerFloatingIPsReadsOnlyThatServer`, `TestErrorsNeverContainToken` |
| 103 | Medium | (real finding, lease test) Proxy users could reach the node's **own public and floating addresses**: the proxy mark refused only loopback, link-local and private ranges, although the code comment promised "the node itself". Traffic stayed on the node (loopback, past the shaper); any service on a public address (sshd, an operator's service) was reachable from inside the host, past a cloud firewall that restricts it by source. The agent API was not exposed (its guard admits only the panel). | Xray: `VASLID-OUT`/`VASLID-OUT6` reject marked traffic with `-m addrtype --dst-type LOCAL` (every address on the node, follows address changes). Hysteria2 (no socket mark in its server outbound): ACL rejects the node's own global addresses. | `TestProxyCannotReachTheNodeItself`, `TestRealNetfilterAcceptsRenderedRules` (CI, root); real: test-evidence session 12 |
| 104 | Info | (real finding, app) Xray 26.x resolves WireGuard peer endpoints through its DNS module; on Android its `localhost` server reads the missing `/etc/resolv.conf` and the fallback servers are routed into the tunnel being built, so WireGuard endpoints with a domain never connected. Availability only (no traffic left outside the tunnel). | The engine resolves peer domains with the bootstrap resolver over protected sockets before Xray starts (`pinWireGuardPeers`). | `TestPinWireGuardPeers`; real: emulator against both test nodes |
| 105 | Low | (real finding, test node) The agent port's firewall admitted every panel address the agent had learnt until eight newer ones came: the address of a deleted migration test server (session 11) was still admitted on the test node. mTLS still protected the API (defence in depth only), but a reassigned address keeps the port reachable. | Learnt addresses not seen for 7 days are dropped; the most recently seen one always stays (a panel whose egress is not in DNS is never locked out after an outage). | `TestAgentPortGuard` |
| 106 | Medium | (real finding, test node, rc.2) Tunnel clients reach the node itself: WireGuard, IKEv2, XAuth and L2TP/PPP packets to the node's own addresses go through INPUT, which finding 103's rule (proxy mark, OUTPUT) does not cover. Through WireGuard and IKEv2 a test user reached sshd and a test service on the node's main IP (verified: SSH banner, echo answered with the client's tunnel address). Exposure: services that a cloud firewall or source filter keeps from the internet (on AWS a security group limiting SSH to the admin) were reachable from inside. The agent port stayed closed (VASLID-IN admits only the panel). | From the client pools the node admits only ICMP and DNS (53); everything else is rejected in VASLID-IN. Pool values are validated before any rule. Real before/after check through WireGuard and IKEv2 (test-evidence). The real-server harness no longer defaults its observer to the node under test. | `TestProxyCannotReachTheNodeItself`, `TestRealNetfilterAcceptsRenderedRules` |
| 107 | Info | (design, rc.5–rc.8) What a node can claim. (a) Per-user speed: the shared upload bucket is an iptables hashlimit named by user ID and rate (`vu<uid>r<mbps>`), values from the panel's plan only, rendered as numbers; a client cannot pick or inflate a bucket. (b) Lease top-ups: the panel now raises every user a node names in its want list (`GET /v1/wait`). A compromised node could pull a user's remaining quota onto itself; it cannot raise the quota: the grant is capped by `remaining − what the other nodes hold`, Σ leases ≤ remaining is unchanged, and the node's rate report already allowed the same before. | No change: bounded by the quota; a compromised node can end its users' traffic anyway. | `TestAskedUserIsRaised`, `TestLeasesNeverExceedRemaining`, `TestOneSpeedClassPerUserOnTheNode` |

## v1.2.0 round (2026-12-03)

Review of the v1.2.0 changes (main IP as a pool entity, endpoint egress,
per-IP IPsec cores, targeted revocation, core placement, user group
options, host status levels, wizard firewall hints, PPTP removal) by the
agent that implemented them. This is the project's own review, **not
independent and not an external penetration test** (none was run for
v1.2.0); real-server checks: docs/test-evidence.md session 11.

Threat model additions: (1) a user of one IP reaching another IP's egress
or core (cross-IP isolation, also on the main IP now that it can be
dedicated); (2) an admin with partial permissions widening access through
the new combined endpoints; (3) the agent's new session-ending paths fed
with untrusted log data; (4) the management plane on the main IP locked out
by ownership changes.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 90 | Medium | `POST /api/cores` with `placement.group_id` added the new core's hosts to a group (deciding which users may use them) with only the `cores` permission; host access normally needs `hosts` (cf. item 79). | Placement with a group requires `hosts`; the UI hides the group picker without it; a refused request creates nothing. | `TestWizardAndBulkRBAC` |
| 91 | Medium | (design) With the main IP dedicated, a filter on the main address could cut the agent API, SSH or ACME and lock the panel out of its node. | The agent never filters the main address's management plane: only VPN sessions on it are checked against the IP's users (`Main` entry, `PoolDrift` heals). | `TestMainIPNeverFiltered`; session 11 (agent reachable while the main IP was dedicated) |
| 92 | Medium | (design) With one strongSwan connection per IP, an IKEv1 client could pick another IP's PSK by address. | PSK per local address (`ike-v1addr-N`), connections bound with `local_addrs`; XAuth and L2TP on one IP must use the same PSK (IKEv1 main mode limit), enforced by the panel. | `TestSwanctlIndependentCores`, `TestPortConflictsPerIP`, `TestV120MainIPAndIPCoresWithRealAgent` |
| 93 | Low | Targeted Xray cut builds `ss -K` filters from access-log data. | Only addresses matching the access-log regex (`[0-9A-Fa-f:.]` / digits) are used; argv without a shell; port from the panel's state. | `TestXrayScopedCutByInbound` |
| 94 | Low | Wizard firewall hints print provider commands with stored values (region). | Region validated on input (`^[a-z0-9-]{0,32}$`); placeholders for the security group / firewall; no credentials involved. | `TestCorePortsForProviderFirewall` |
| 95 | Info | PPTP (MS-CHAPv2/MPPE, broken) removed from the data plane; the updater removes only a Vaslid-managed pptpd. | — | `TestPPTPRemovedOnUpdate` |
| 96 | Medium | (real finding, agent rollback test) A node whose agent went back to v1.1.0 after its main IP was dedicated: the main IP's ownership was taken as an inactive pool IP (the owner refused on the whole node) while every other user was served on the node-wide cores and the merged IPsec connection, which leave from the owner's main address. | Outside the endpoint model the main IP's mode limits the node-wide cores (owner / members; nobody while free or disabled) and the legacy IPsec union keeps only users leaving from their own active IP or allowed by the main IP. | `TestLegacyAgentKeepsMainIPMode`; real check on the AWS node (session 11) |
| 97 | Medium | (real finding, §27 test) Per-user speed limits were shaped only on the node's main interface; an IP on a second interface (AWS second ENI) carried users at line rate (533 Mbit/s with a 40 Mbit/s limit). Present since dedicated IPs on a second ENI (v1.0.2); in v1.2.0 shared/public IPs there serve many users. | The shaper covers every egress interface (main + pool NICs); download of all interfaces goes to the one IFB (one limit per user and node); a removed interface loses its shaper. | `TestRenderTCShapesEveryEgressInterface`, `TestRealTCAcceptsRenderedShaper` (second interface, real tc in CI); real: 37.4 Mbit/s on ens6 |
| 98 | Medium | (real finding, §17 test on charon) Independent IKEv1 PSKs per IP did not take effect: charon's main-mode responder ranks keys by the client-side match first, so the key owned by the local address alone (client match NONE) lost to the main IP's `%any` key. After an IP's PSK was changed, clients with the new key were refused and the old (main IP's) key kept working — a rotated, possibly leaked PSK stayed valid. Invisible while all keys were equal (every migrated core kept the node's PSK). | Per-address keys are owned by (address, `%any`): equal client match, the local address decides; node-wide cores on a node with bound cores get the main address's key (no `%any` key left there); IKEv2 PSKs also list `%any` so their own lookup still prefers them. | `TestSwanctlIndependentCores`; real: own key on ip3, ip4, main up; the other IP's key refused on all five (XAuth, L2TP) |
| 99 | Medium | (real finding) An edit of an existing core was saved before the node check ran: a refused change (e.g. an XAuth PSK differing from the same IP's L2TP) stayed stored, and the node's state could no longer be rendered. XAuth/L2TP PSKs of one IP could also not be changed at all (each single change was refused). | The node check runs before the save; a changed IKEv1 PSK is set on the same IP's partner core in one transaction (audited). | `TestRefusedCoreChangeNotSaved` (fails without the fix), PSK rotation in `TestV120MainIPAndIPCoresWithRealAgent` |

Reviewed without change: `create_group` on user creation requires the
`groups` permission (item 79 pattern); egress-mode switch requires `nodes`
and refuses states the target model cannot enforce; the IKEv2 `acme`
source accepts only a domain; the migration copies sealed secrets between
rows of the same panel (secretbox without associated data: same master key,
no cross-panel exposure); old agents get the v1.1.0-compatible state
(per-IP IPsec cores merged into one connection per kind; item 96 limits
who is in it).

## v1.1.0 round (2026-12-03)

Review of the v1.1.0 changes (IP access modes, IP sync, wizard, bulk
operations, devices, mobile profiles, release workflow) by the agent that
implemented them, plus real-server tests (test-evidence.md, session 10).
This is the project's own review, **not independent and not an external
penetration test**; the v1.0.2 round's three independent passes are below.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 79 | High | The IP wizard (`POST /api/nodes/{id}/ips/{ipid}/provision`) required only the `nodes` permission but creates cores and hosts: an admin without `cores`/`hosts` could create them (RBAC bypass). | Route requires `nodes` + `cores` + `hosts`. | `TestWizardAndBulkRBAC` |
| 80 | Medium | A shaped user on a core bound to a shared address lost all traffic after a live update (rule pointed to a per-user outbound xray never received) — availability, found on a real node. | Per-user outbound set includes `ipout-*-u*`. | `TestXrayInboundEgress`; rc.2 on the AWS node |
| 81 | Medium | A free pool address (no owner, not shared) accepted IKEv2/XAuth/PPTP sessions and sent them out of the shared address; a blocked owner could still open a session on the main address. | `sessionEgress`: free/disabled/error addresses accept nobody; a held owner is refused everywhere. | `TestComputePool`, `TestComputePoolSharedAccess` |
| 82 | Medium | Had the main address ever been marked dedicated, every other user's session on it would have been refused (owner map included it). The main IP is now never a pool address towards agents. | Main address never in `ownerOf`; `kind primary` never sent; panel refuses dedicated/selected on it. | `TestComputePoolSharedAccess`, `TestIPAccessTransitions` |
| 83 | Low | IP sync stored the interface name reported by the agent unvalidated. | Interface names validated (`^[A-Za-z0-9_.:@-]{1,15}$`), other fields already validated; Hetzner metadata values length/charset checked. | `TestSyncNodeIPs` |
| 84 | Low | Unbounded member list of a selected IP (node state size). | ≤ 1000 users per IP (more: public + host groups). | code review |
| 85 | Low | Device names (admin input) shown in the UI. | ≤ 64 characters, no `<`/`>`; Vue escapes output. | `TestDeviceRenameAndExpiry` |
| 86 | Info | Device identity (User-Agent, HWID) is chosen by the client and can be forged; the subscription device limit is a sharing deterrent, not a security boundary (the simultaneous-connection limit is enforced on the nodes). | Documented in the UI and docs. | — |
| 88 | Medium | Behind a TLS-terminating proxy (`VASLID_TLS=off`) the session cookie had no `Secure` flag and no HSTS was sent; forwarded headers were never usable, so the audit log and rate limits saw only the proxy's address. | `VASLID_TRUSTED_PROXIES` (IPs/CIDRs): only from those peers `X-Forwarded-Proto: https` makes the request secure (Secure cookie, HSTS) and the client is the right-most untrusted `X-Forwarded-For` entry; `VASLID_COOKIE_SECURE=1` forces Secure. Default: nothing trusted (unchanged). | `TestTrustedProxyHeaders` |
| 89 | Low | The subscription page's form token (key reset) was an HMAC keyed with the node CA certificate, which is not secret (the subscription token itself remained the real protection). | Dedicated random 256-bit key per panel (settings, never returned by the API). | `TestSubCSRFKeySecret` |
| 87 | Info | Release supply chain: no tag protection, publish job ran on any `v*` tag push. | Rulesets: `v*` tags cannot be deleted, moved or updated by anyone; only admins create them (a push showed "Bypassed rule violations … creations being restricted"). Publish job in the `release` environment (tags `v*` only); a required reviewer was tested (rc.2 waited) and then removed by the owner's decision, so publishing is automatic after CI for admin-created tags. A deletion attempt as a functional test was not executed (blocked by this session's safety policy); the rulesets are active per the API. | rc.2 run waited for approval |

Reviewed without change: wizard host checks dial only the host's public
address (existing `publicDialControl`); REALITY SNI input goes through the
inbound validator; bulk endpoints check every item's node; access changes
are transactional with the node's confirmation before an address can change
owner; selected/public IPs are inactive on agents without `ip-access`
(fail-closed, `TestIPAccessFailClosedOnOldAgent`).

## v1.5.0 findings (2026-12-12, internal; not an external penetration test)

Review of the v1.5.0 changes (external device links, App About settings,
IPsec clients through the IPsec tunnel engine, mark clearing and MSS rules,
app ping/refresh) by the agent that implemented them; black-box checks only on
the test panel and nodes (test-evidence session 18).

| ID | Finding | Severity | Fix | Verified |
|---|---|---|---|---|
| F-150-01 | Device limit: refusing an extra device by its address also blocked and cut a device credential of the same user behind that address (the routing block named every email of the user, device emails included; Hysteria2 refused device credentials there too). Availability, not access: the wrong device lost service | Medium | an `ip:` kick names and cuts only the user's own credential; Hysteria2 applies the address refusal to it only | `TestIPKickSparesDeviceCredentialsBehindTheAddress`; real 3-device test |
| F-150-02 | External device links: the token is the only credential of the link (32 random alphanumerics, unique index, never logged); it must not reach the app API or the link reset of the user | — (design check) | an external link answers 404 on `/app` and `/reset`, does no fetch-based device registration and gets no app section; revocation → 404 and the node drops its credential (≈1 s); a user link reset rotates every external token | `TestExternalDeviceLinks`; real revoke test |
| F-150-03 | About texts from the panel are shown in the app: links could carry arbitrary schemes, texts markup | Low | panel: titles ≤ 60 runes, single line, no `<>`; website/source https only, support https/tg/mailto; app: links filtered by scheme again; the legal section (licences, official source) cannot be hidden | `TestAppAboutSettings`, app parser |
| F-150-04 | IPsec clients of a strict IPsec tunnel: binding their children to the tunnel's XFRM interface must not let them leave by the relay or the main address | — (design check) | `if_id_in` only for exits whose tunnel is strict and whose agent reports `tun_ipsec_clients`; otherwise the protocols stay "not carried" (fail-closed) | `TestSwanctlTunnelIfID`; real: exit IP verified at an independent sink (no separate leak test) |

## v1.4.0 findings (2026-12-06, internal; not an external penetration test)

| ID | Finding | Affected | Fix | Verification |
|---|---|---|---|---|
| F-140-02 | (number not assigned) | — | — | — |
| F-140-03 | Xray device limit did not refuse new connections of a kicked device on a core bound to a pool IP: Xray routing is first match, and the pool address's egress rule came before the kick rule (user + source IP → block), which was moved first only when owner egress rules existed. Only the sockets seen at the kick were closed; a second device over the limit kept 21 of 23 one-second requests (relay) and 22 of 23 (direct). | per-IP cores (IP model since v1.2.0), every path | kick rules precede every route (8ec1b1b); admin rules and pool blocks keep their place | `TestXrayKickBeforePoolEgress` (fails without the fix); real exit dev.237: device A 31/31, device B blocked from +13 s (relay) and 0/26 (direct) |
| F-140-04 | The IPsec tunnel daemon loaded every plugin of the build; `farp` answered ARP for the tunnel's remote selector 0.0.0.0/0, including the VPC gateway, and the exit lost all its addresses until rebooted. | v1.4.0 development builds only (never released) | explicit plugin list (5840e5f) | `TestTunSwanConfPlugins`; real: gateway MAC stable, tunnel active |
| F-140-05 | Relay tunnel traffic decrypted by the IPsec engine matched the exit's "IPsec client" exception (`--pol ipsec`), was not connection-marked, and its replies left the exit directly instead of through the relay. | v1.4.0 development builds only | `xt_policy --strict --reqid` per tunnel (9e9e8c5) | `TestRenderTunnelIPTables`, `TestRealTunnelRulesAccepted`; real: return-path leak counters 0/0 |

## v1.0.2 round (2026-12-02)

Three independent review passes, each by a reviewer agent that did not write
the code under review (backend/API; agent, contract and network; installers,
web UI and supply chain), plus real-server tests (test-evidence.md, session
9). These are the project's own reviews, **not an external penetration
test**; nothing here claims the product cannot be broken.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 53 | Critical | IKEv2/XAuth SAs were read from `swanctl --list-sas` text; a client-chosen IKE ID (quotes, newlines) could make the line read as another user's EAP identity: usage, device leases and kicks of the wrong user, a disabled user's SA kept, egress through another owner's dedicated IP. | SAs listed through VICI (structured fields); identity only from the EAP/XAuth identity (the IKE ID only on the EAP/XAuth connections, where charon omits an equal EAP ID); text fallback validates `^u\d+$` and the full line. | `TestSwanListSAsVICIIdentity`; real IKEv2/XAuth on both nodes |
| 54 | High | L2TP `ipcp-accept-remote/local`: a client could take another user's tunnel address (WireGuard peer, PPP, IPsec VIP), intercept its return traffic or take its dedicated egress mapping. | Options removed; the address is checked against the daemon's (or slot's) range at admission; an address claimed by two sessions is dropped. | `TestPPPHookHardening`; real L2TP shared and dedicated |
| 55 | High | Login: Argon2id (64 MiB) per attempt without a concurrency bound, IPv6 limiter per address, unbounded username written to the audit log (memory/disk exhaustion before authentication). | 4 concurrent checks (429 beyond), 4 KiB body, length limits, IPv6 /64 key, audit actor/target bounded. | API tests |
| 56 | Medium | PPP sessions could spoof source addresses of other mapped tunnel addresses (loose reverse-path filter). | Strict `rp_filter` on every PPP interface in ip-pre-up. | hook test; real PPP |
| 57 | Medium | Xray served an owner held off locally (address missing, the main address) through the shared address until the panel reacted. | Such owners are routed to `block` in Xray at once. | `go test ./internal/agent` |
| 58 | Medium | Tunnel clients (WireGuard, IPsec, PPP) could reach the provider's private networks and each other. | FORWARD drops pools → private/CGNAT/loopback/link-local before the pool accepts. | real iptables test (CI root) |
| 59 | Medium | Subscription device records (User-Agent, X-Hwid) unbounded: a leaked link could fill the disk. | Fields truncated; at most 100 records per user (most recent kept). | store tests |
| 60 | Medium | Failed logins of anybody locked the owner out (per-user bucket counted every attempt). | Per-user bucket counts failures; a correct password (and 2FA) still logs in; per-source limit kept. | API tests |
| 61 | Medium | Non-owner admins could make cores copy the panel's own TLS key to nodes (`tls_mode=panel`, IKEv2 `cert_source=panel`). | Owner only. | API |
| 62 | Medium | Hysteria2 was built from a movable git tag. | Build refuses any commit but the reviewed one. | release workflow |
| 63 | Medium | A panel restored from a backup and the panel it came from could drive the same nodes (stale state pushed, usage split). | Panel instance fencing (generation per restore, 409 for older/other instances, take-over above the reported generation). | `TestPanelInstanceFencing`; real migration with DNS switch and take-back |
| 64 | Medium | An older agent on an IP-pool node (rollback) would MASQUERADE shared users through a dedicated IP, accept anybody on dedicated IPs and keep stale chains; v1.0.1 agents would admit per-IP L2TP sessions unchecked. | Rollback guard before every agent start. | `TestRealRollbackGuard` (CI root, netns); real rollback rc → v1.0.1 → v1.0.0 (+reboot) → rc with traffic |
| 65 | Low | Host check / host ping could probe the panel's network (non-owner admins). | Non-owners: public destinations only (checked on the resolved address at connect); ping: public only. | API |
| 66 | Low | TOTP with an empty (undecryptable) secret verified any code computed with an empty key. | Fails closed; restore checks that the master key opens the database. | auth + backup tests |
| 67 | Low | Activity log readable by every admin (terminal commands, failed logins). | Admins without *settings* see their own entries only. | API |
| 68 | Low | Stored SSH secrets reused after the node address or host key changed. | Cleared on address change; a new host key needs the secret again. | store |
| 69 | Low | Enabling 2FA with a stolen session (no password), code not burned; password checks of signed-in admins not rate limited. | Password required, code burned, 10 checks / 10 min per admin through the login slots. | `TestTwoFactorLogin` |
| 70 | Low | PPP hook endpoint on 127.0.0.1 unauthenticated (any local process could map addresses). | Root-only header file read by the hooks (`curl -H @file`). | `TestPPPHookHardening` |
| 71 | Low | Stale PPP session files (pppd killed without ip-down) kept their mapping. | Only sessions whose interface exists are live. | agent tests |
| 72 | Low | ip-up fallback (ip-pre-up.d skipped by an admin's `.local`) skipped the pool admission. | Same admission at ip-up. | `TestL2TPDedicatedInstances` |
| 73 | Low | GitHub token header file outside the trap-cleaned directory (left in /tmp when interrupted). | Inside it; token file must be root 600; 401 → clear message. | real node (invalid token, mode 644) |
| 74 | Low | Enrolment token on the installer's command line (`ps`, SSH `bash -c`). | Environment (`VASLID_ENROLL_TOKEN`) and SSH stdin. | real panel SSH install (AWS) |
| 75 | Low | GitHub token readable by the internet-facing panel service. | `InaccessiblePaths` in the panel unit. | unit file |
| 76 | Low | Release build restored workflow caches. | No caches in `release.yml`. | workflow |
| 77 | Low | Old pre-restore copies (master key, CA key) never pruned; restore checked the schema from the manifest only. | 3 newest kept; real schema of the staged database checked. | backup tests |
| 78 | Medium | Usage reconciliation after a restore first used the 30 s counter report as reference and charged 300 MiB twice in a real test. | Reference = counter through the charged batches, stored with them. | `TestReconcileUsageGap`; real migration and take-back |

Open (documented in known-gaps.md): the release workflow should run in a
GitHub environment with required reviewers and tag protection (repository
settings, owner decision); the subscription page's CSRF key is the CA
certificate (no impact: the token is required); the session cookie is marked
Secure only when the panel itself terminates TLS.

## v1.0.1 round (2026-12-02)

The project's own review (not an external audit) of the v1.0.1 changes,
done with real-server tests (test-evidence.md, session 8). Nothing here
claims the product cannot be broken.

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 41 | High | Xray WebSocket took the client address from any `X-Forwarded-For`: a user could hide its address (cut-off and device identity evaded). | Trusted only with an explicitly configured secret proxy header; default trusts nobody. | e2e real Xray; real node cases A/B/C |
| 42 | High | **IP Pool:** shared users were MASQUERADEd through a dedicated secondary IP (cloud-init lists it first) — another user's identity. | Pool nodes SNAT shared pools to the main source; shared Xray/Hysteria2 outbounds bound to it. | `TestPoolSharedSourceNeverDedicated`; EC2 |
| 43 | High | v1.0.0 host rule "no group = public" made every new host public by default. | Explicit Public / Groups / Ungrouped, new hosts Ungrouped, migration keeps v1.0.0 access; enforced in node state, API and subscription. | `TestGroupAccessRule`, migration test, UI ACC-01/02, real data plane |
| 44 | Medium | A dedicated tunnel address whose SNAT rule was missing fell back to the shared NAT. | RETURN in the shared NAT + minute drift check (re-apply). | render test; EC2 (rule deleted: no traffic, restored in 52 s) |
| 45 | Medium | Sessions on another owner's dedicated address (IPsec/PPTP) were accepted (egress stayed correct). | Refused: IKE SA unmapped and terminated; PPTP refused in ip-pre-up. | `TestPPTPDialedAddr`; EC2 tamper |
| 46 | Medium | An agent without the pool feature (older version) would ignore dedicated IPs. | Owners held off nodes without the `ippool` feature; state re-rendered when the agent version changes. | `TestIPPoolFailClosed`; EC2 downgrade |
| 47 | Medium | Concurrent assignment of one IP to two users. | Conditional UPDATE in a transaction + unique indexes. | `TestIPPoolConcurrentAssign` (8 goroutines) |
| 48 | Medium | Let's Encrypt failures silently replaced by self-signed certificates (configs insecure or failing); TLS-ALPN probes against REALITY looped into the rate limit. | HTTP-01 only, background issuance, honest state on the core/host, Hosts → Check connection. | `TestHostCheckTLS`; EC2 |
| 49 | Medium | Reload of a protected page sent a valid admin to the login page (availability; operators re-logged in often). | Guard waits for the session check; only 401 means logged out. | UI test (reload, new tab) |
| 50 | Medium | v1.0.0's restore stopped the panel before refusing a newer backup. | Backup checked before anything changes. | rollback test |
| 51 | Low | Subscription page CSP allowed network access from script. | `connect-src 'none'`, `img-src 'self' data:`, brand assets immutable, SVG served with a restrictive CSP. | `TestServeBrandAsset`, UI SUB tests |
| 52 | Low | Private-repository installs could expose a token in URLs or process lists. | Token read by a shell builtin into a 600 header file (`curl -H @file`), never on a command line, not sent to the storage redirect. | local API download test |

Checked and not changed: proxied/tunnelled users cannot reach the instance
metadata service, the node's loopback services or private ranges (verified
on EC2 through WireGuard and Xray); EC2 test instance uses IMDSv2 with hop
limit 1; no cloud credentials in the panel or the nodes (discovery reads
IMDS); dependency scans (govulncheck, npm audit) run on every commit;
secrets scan of the repository before release (see release-readiness).

## Base version (session 7)

This is the project's own review (not an independent external audit).

Scope: the panel (auth, RBAC, sessions, CSRF, XSS, SSRF, injection, path
traversal, backup/restore, secrets, SSH, migration), the panel⇄agent link
(mTLS, replay, races), the agent and the installers/updaters. Method:
reading the code paths below and adding a regression test for every fix.
Dependencies are scanned on every commit by govulncheck and `npm audit`.

Severity: **Critical** (remote compromise without credentials), **High**
(compromise of the panel/nodes/secrets with a realistic precondition),
**Medium** (needs an admin session, a captured secret or local access),
**Low** (hardening).

## Fixed

| # | Severity | Finding | Fix | Regression test |
|---|---|---|---|---|
| 0 | High | **Binaries built with Go 1.26.0:** 38 standard-library vulnerabilities reachable from our code (x509 verification, URL parsing, HTTP server). Found by the new govulncheck CI step. | `toolchain go1.27.4` in go.mod (CI and release use it). | govulncheck step in CI |
| 1 | High | **Node identity not pinned:** any certificate signed by the panel CA was accepted as any node, so a leaked node key could impersonate every node; deleted node IDs could be reused by a new node. | Exact certificate pinning per node (current + next during rotation), rotation, automatic renewal, revocation, monotonic node IDs. | `TestNodeCertificatePinning`, API enrolment test (rotation, revocation) |
| 2 | High | **Migration sent the full backup (master key included) to whatever host answered** — no host-key check. | Host-key fingerprint required (or explicit first-use trust). | `TestSSHCredentialsFingerprintAndDelete` (migration refused) |
| 3 | Medium | Node SSH trusted the first host key by default when no fingerprint was given. | Fingerprint required; first-use trust only when chosen explicitly. Old records without a pin are refused. | same test |
| 4 | Medium | SSH to nodes needed a stored root password or the admin's private key per node. | Panel-owned ED25519 identity (sealed, never returned), `from="<panel IP>"` restricted, adopt/rotate/revoke; routine updates go through the agent over mTLS (no SSH). | `TestPanelSSHIdentity`, API test |
| 5 | Medium | TOTP code replayable within its ~90 s window. | Last accepted step stored per admin (single use). | `TestTwoFactorLogin` |
| 6 | Medium | Restore limited only the uploaded (compressed) size: a gzip bomb could fill the disk. | Extracted size bounded too. | `TestStageRejectsMaliciousArchives` |
| 7 | Medium | Shared quota could be exceeded by speed × (poll interval + cut-off) on every node at once. | Byte leases enforced locally by each agent. | `internal/nodes/policy_test.go`, `internal/agent/policy_test.go` |
| 7b | Medium | **Quota bypass on a node with a full disk** (found on real nodes): the collection returned on the journal write error before evaluating leases; the panel showed the node healthy. | Holds from in-memory counters; error reported in the node status. | `TestLeaseEnforcedWhenTheJournalCannotBeWritten` |
| 8 | Low | CSRF token compared with `!=`. | Constant-time compare. | existing CSRF tests |
| 9 | Low | Web dependencies with advisories (vue SSR XSS — SSR unused; vite dev server). | vue 3.5.46, vite 6.4.6; CI fails on high advisories. | CI scan steps |

## Reviewed, no change needed

- **Passwords/sessions:** argon2id; session tokens stored hashed; HttpOnly,
  Secure, SameSite=Strict; 12 h lifetime; all sessions dropped on password
  change; login rate limit per IP and per user.
- **CSRF:** token + Origin check on every unsafe method with cookie auth; API
  keys (hashed in the DB) are not cookie-based.
- **RBAC:** every mutating route is wrapped in `need(perm)` or `ownerOnly`;
  unwrapped routes are authenticated reads used by every page; job output is
  visible only to its starter or an owner.
- **XSS:** the SPA has no `v-html`; the subscription page uses `html/template`
  (only the generated QR SVG is marked safe) and a nonce CSP.
- **SSRF:** the panel fetches only fixed URLs (GeoIP, WARP, GitHub release
  assets); share-link import does not fetch.
- **Injection:** node install/update commands quote every value; daemon
  configs are rendered from validated values and run through `agent.Runner`
  (no shell). The SSH terminal runs admin commands by design (nodes
  permission) and is audited verbatim.
- **Path traversal / links in backups:** only known regular-file names are
  extracted; absolute paths, `..`, links and nested names are refused.
- **Secrets:** PSKs, private keys, SSH credentials, TOTP seeds, the panel SSH
  key sealed with AES-256-GCM; REALITY/TLS/node private keys never returned.
- **Agent self-update:** only `https://github.com/<owner>/<repo>/releases/download/v…/update-node.sh`
  with the release's sha256, run as a transient systemd unit. The panel can
  already reconfigure the node over mTLS, so this adds no privilege.
- **Agent loopback endpoints** (`127.0.0.1:10086`, Hysteria auth and PPP
  hook) are reachable only on the node itself and change nothing beyond an
  immediate reshape / an auth answer.
- **Races:** the whole test suite runs with `-race` in CI.

## Second round (after rc.6)

| # | Severity | Finding | Fix | Regression test |
|---|---|---|---|---|
| 10 | High | **Fail-open on a full disk for IKEv2/XAuth/L2TP/PPTP**: a held user could log in again because the credentials live in files that cannot be rewritten (charon/pppd keep the old ones). | Held users' EAP and XAuth secrets removed from charon's memory over VICI (`unload-shared`, after every load and every charon reconnect; both types — they are the same in charon); SAs of held users terminated on the up event; PPP `ip-up` admission ends the session unless the agent answers "ok" (no answer = refused); a sweep in every collection ends remaining sessions of held users. Verified on a real node: with the user's secrets unloaded IKEv2 and XAuth logins fail. | `TestSwanFailClosedUnloadsHeldSecrets`, `TestPPPAdmissionFailClosed` |
| 11 | Low | The one-time enrolment token was passed to `vaslid-agent enroll` on the command line (readable by every local user via `/proc/<pid>/cmdline` during enrolment). | Passed in the environment (`VASLID_ENROLL_TOKEN`, readable by root only). The install command the admin runs still contains the token (one-time, 1 h, consumed at enrolment). | installer checks |
| 12 | Low (hardening) | Release artifacts had sha256 pins but no verifiable provenance; GitHub Actions referenced by mutable tags. | Signed build provenance for every release file (`gh attestation verify FILE --repo …`); actions pinned to commit SHAs. | release workflow |
| 14 | Medium | **Quota bypass: open Xray connections survived a cut-off** when they were newer than the last collection (found by the lease tests, dev.102: +760 MiB on 500 MiB until the panel's kick). Latent since the kick existed; a client that reconnected right before its quota ran out kept a few seconds of line rate. | The cut reads the live source IPs from xray itself before removing the user and closes those sockets; panel kicks too. | `TestHoldClosesConnectionsNewerThanTheLastCollection` |
| 15 | Medium | **Quota bypass across nodes: bytes spent twice** when the panel lowered a node's lease below what that node had already counted (stale counter) and granted the difference to another node (+110…+148 MiB on 1000 MiB at 500 Mbit/s per node). | The agent reports its counter when a lowered/new ceiling is below it; the panel records `max(ceiling, counted)`. | `TestLoweredLeaseKeepsBytesAlreadySpent`, `TestLoweredLeaseReportsCounted` |
| 13 | Low | PPTP shown only as "legacy / insecure" in the core list. | Clear warning on the PPTP core (broken MS-CHAPv2/MPPE, use only for old devices, safer alternatives named); the subscription page already warned. | UI |

Reviewed in this round, no change needed: request paths and tokens are not
logged; installers and updaters use HTTPS only (`--proto '=https'
--tlsv1.2`), check the bundle's sha256 before extracting, clean temporary
directories with a trap, and report failures without secrets; the public-IP
probe uses HTTPS; agent loopback endpoints decide from memory only; the
xray stats client talks to 127.0.0.1 only.

## Third round (pre-release review for v1.0.0)

Four read-only reviews (backend, agent, installers/CI/frontend, requirements)
by separate review agents of the project — still the project's own review,
not an independent external audit. Fixed with regression tests:

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 16 | High | **Proxied users could reach the node itself**: xray's API on 127.0.0.1:10085 (reset own counters = quota bypass, add/remove users), the agent's hook endpoint, the cloud metadata service | every xray user outbound carries a socket mark; the kernel rejects loopback, link-local and private destinations for it (also for domains resolving there); hysteria2 ACL; VPN clients cannot reach link-local | `TestProxyCannotReachTheNodeItself`; real: `loopback_test.sh` PASS on both nodes |
| 17 | High | Backup download (master key, CA key) allowed with the settings permission | owner only | `TestAuthCSRFAndRBAC` |
| 18 | High | Internal re-applies copied the state before taking the apply lock and could roll back a newer state (a disabled user back) | `reapply` reads the state under the lock | full suite (`-race`) |
| 19 | Medium | User ids reused: batches of a deleted user charged to the next new user | monotonic ids (migration 0006) | `TestUserIDsNeverReused` |
| 20 | Medium | Sessions closed by a failed poll stayed invisible to the device limit; failed kicks marked rejected | reopen; mark only after a delivered kick | `TestSessionReopenedAfterAFailedPoll` |
| 21 | Medium | Agent device memory unbounded and fillable through the local PPP hook | pruned; PPP hook accepts only `ppp[0-9]+` | agent tests |
| 22 | Medium | Release job ran npm/go dependencies with write and OIDC (provenance) rights | build job read-only without credentials; publish job runs no third-party code | real: rc.16–rc.18 releases |
| 23 | Medium | Panel rollback moved a non-443 panel to 443; node rollback kept new units; no rollback on a failed install step | port kept, units restored, ERR trap | real: forced rollbacks rc.18 |
| 24 | Low | 2FA could be replaced with a session alone; rate-limiter map unbounded; re-enrolment double charge; status refresh overwrote edits; jobs race and stalled stream; API key → API key 500; one slow node delayed expiry; kill of a reused PPP pid; pptpd enabled after updates; install token on curl's command line; geo data unpinned | each fixed | tests per item |

## Accepted / open (documented in known gaps)

- PPTP is insecure by design (test only, warned in the UI).
- The SSH terminal is root on the node for anyone with the nodes permission.
- Xray WS behind a CDN / with X-Forwarded-For: the per-connection cut has no
  client port (xray logs port 0); such connections are cut by IP when no other
  user is known on it.
- An API key is an owner-level credential (no per-key scopes yet).
- No external penetration test yet (this review is the project's own).
