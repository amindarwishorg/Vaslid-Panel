# Security review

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
