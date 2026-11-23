# Test evidence

## Session 1 — 2026-11-22 (container: Ubuntu 24.04.5, Go 1.26, Node 22, no systemd)

| Suite | Command | Result |
|---|---|---|
| Go unit + integration, race detector | `CGO_ENABLED=1 go test -race -count=1 ./...` | 10 packages ok, 48 tests passed, 0 failed |
| Real Xray end-to-end | `XRAY_BIN=… go test -v ./internal/e2e/` (Xray 26.3.27 built from `github.com/xtls/xray-core@v1.260327.0`) | PASS — VLESS REALITY/TCP, VLESS WS, VMess WS, Trojan gRPC TLS (pinned self-signed), VLESS REALITY/gRPC, SS 2022, SS classic each carried 256 KiB through a real tunnel built from the panel-generated link; stats counted ≥ transferred bytes; reset-on-read verified; ingest exactly once; shared quota cut-off removed the user from every inbound |
| Web unit tests | `cd web && npm test` | 4 passed (Jalali conversions, 60-year round trip, parsing, formatting) |
| Web build | `npm run build` | ~280 KB JS/CSS, lazy-loaded pages |
| UI smoke (Playwright, real panel binary, embedded UI) | `node tests/ui/smoke.js` | Full flow passed: login, node, WireGuard core + node activation, Xray core + REALITY inbound with key generation, host, group, user, bulk users, user popup, links popup, settings, fa→en switch (LTR). Only console error: the expected 401 of `/auth/me` before login |
| UI mobile (iPhone 13 emulation) | `node tests/ui/mobile.js` | 0 px horizontal overflow on dashboard, users, nodes, cores, hosts, settings; no page errors |
| GitHub Actions CI (ubuntu-24.04) | `.github/workflows/ci.yml` | run #1 success: https://github.com/amindarwishorg/Vaslid-Panel/actions/runs/45046297861 (web build+tests, gofmt/vet, race tests, real Xray e2e, shellcheck, build) |
| Installer one-liner | release notes generator simulated locally | generated command passes `bash -n`, verifies sha256 and runs the script |

### Key integration tests (internal/api/api_test.go)
- `TestEnrollAndSyncWithRealAgent`: real agent process logic over mutual TLS;
  one-time token reuse rejected; state push applied; WireGuard counters
  ingested exactly once across retries; a client without the panel
  certificate is refused by the agent.
- `TestAuthCSRFAndRBAC`, `TestTwoFactorLogin`, `TestLoginRateLimit`,
  `TestSubscriptionAndDeviceLimit`, `TestPortConflictOnActivation`, `TestSettingsValidation`.

### Bugs found by tests and fixed in this session
1. Xray 26 rejects `allowInsecure` → self-signed TLS now uses certificate pinning (`pcs`).
2. Xray editor crashed for a core with zero inbounds (`omitempty`) — found by the Playwright smoke test.

## Session 2 — 2026-11-22 (real servers, Hetzner Cloud, Ubuntu 24.04.4, x86_64)

Infrastructure: panel `p.vaslid.com` (65.109.212.75, 2 vCPU / 4 GB),
node `n.vaslid.com` (91.107.245.100, 2 vCPU / 4 GB). SSH host keys were
checked against the Hetzner console before use. Builds: local test releases
`v0.1.0-dev.N` produced by `scripts/release/build.sh` (the same script the
release workflow runs) and installed with the real installers
(`--bundle`, sha256 pin enforced). Clients ran on the panel host (a second
machine relative to the node): Xray 26.3.27 and Hysteria v2.14.0 built from
the pinned sources, kernel WireGuard in a network namespace, strongSwan
5.9.13, xl2tpd 1.3.18, pptp-linux. Only test endpoints were routed through
the tunnels so the management SSH session was never affected.

### Installation and updates
| Check | Result |
|---|---|
| `install.sh --domain p.vaslid.com --yes` on a clean server | PASS: DNS check, service, admin created, Let's Encrypt certificate issued (issuer YE2) |
| Node: panel install command (one-time token) + `install-node.sh` | PASS after fixes 2-3 below; enrolled, online, Hetzner/Germany detected |
| `update-panel.sh` (backup → migrate → health) | PASS, 10 consecutive updates (dev.1 → dev.10) |
| `update-node.sh` | PASS, 9 consecutive updates |

### Data planes (client → node → internet; egress must be the node IP)
| Protocol | Egress | Throughput | Accounting (panel vs client) |
|---|---|---|---|
| VLESS REALITY TCP (vision) | 91.107.245.100 | 24 Mbit/s | counted |
| VLESS WS + TLS (Let's Encrypt on node) | 91.107.245.100 | 310 Mbit/s | counted |
| VMess WS | 91.107.245.100 | 283 Mbit/s | counted |
| Trojan gRPC + TLS | 91.107.245.100 | 218 Mbit/s | counted |
| Shadowsocks 2022 | 91.107.245.100 | 302 Mbit/s | 5 × 20 MB → 100,189,536 B |
| WireGuard | 91.107.245.100 | 208 Mbit/s | 21,280,284 B vs 21,279,784 B on the client |
| Hysteria2 (salamander, pinned cert) | 91.107.245.100 | 243 Mbit/s | 20 MB counted (direction fixed, bug 7) |
| IKEv2 cert + EAP-MSCHAPv2 | 91.107.245.100 | 30 Mbit/s | 20,798,345 B vs SA 20,798,293 B |
| IPsec IKEv1 PSK + XAuth | 91.107.245.100 | 18 → 245 Mbit/s after MSS fix | 20,813,149 B |
| L2TP/IPsec PSK | 91.107.245.100 | 151 Mbit/s | 10,450,787 B vs ppp0 10,450,735 B |
| PPTP MS-CHAPv2 + MPPE-128 (**insecure; test only**) | 91.107.245.100 | 30-66 Mbit/s | 12,462,623 B (after bug 11) |

### Enforcement
| Check | Result |
|---|---|
| Quota 30 MB on a user downloading over VLESS WS TLS | cut at ~45 MB (10 s collection + 5 s poll at 2 MB/s), status `limited`, new connections refused, **xray not restarted** |
| Device limit 1: device A (IPv4) then device B (IPv6) | B cut after 7.7 s and blocked, A undisturbed for 70 s, xray not restarted |
| Speed limit 5 Mbit/s | Xray 4.9 · WireGuard 4.6 down / 5.0 up · IKEv2 4.5 · PPTP 4.8 Mbit/s · **Hysteria2 357 Mbit/s (not enforced per user, see known gaps)** |
| Shared quota across protocols | one user's usage summed over 6 protocols on the node |

### Published release v0.1.0-alpha.1 (GitHub release workflow) on the real servers
| Check | Result |
|---|---|
| Release workflow (tag push) | PASS: tests + real Xray e2e, amd64/arm64 bundles, 4 pinned installers, SHA256SUMS, notes |
| Published **update-node** one-liner (dev.10 → alpha.1) | PASS |
| Published **update-panel** one-liner (dev.5 → alpha.1) | PASS (backup + migrate + health) |
| Published **install** one-liner on a cleaned server, domain typed at the prompt | PASS: only question was the domain; new Let's Encrypt certificate; `Version v0.1.0-alpha.1 installed` |
| Backup → restore on the fresh install (migration) | PASS: users, usage, cores, hosts restored; node reconnected by itself (PKI restored); old subscription links keep working |
| Panel **install command** (published install-node.sh + one-time token) on a cleaned node | PASS: packages, bundled pptpd, enrolment, every core re-applied, 6 services running, no manual step |
| Panel **SSH auto install** on a cleaned node (dedicated key, from= restricted) | PASS: live job log, node online; finding: ECDSA host key pinned instead of the verified ED25519 (fixed, see 18) |
| Data-plane smoke after migration + reinstall | PASS: 5 Xray inbounds, WireGuard, Hysteria2 egress via the node |

### Hysteria2 through the agent (dev.11)
| Check | Result |
|---|---|
| Hysteria `auth: type: http` → agent | PASS |
| Speed limit 5 Mbit/s | down 4.65 Mbit/s, up 5.90 Mbit/s; unlimited user 352 Mbit/s |
| Sessions | real client IP recorded (`hy2ip:65.109.212.75`) |

### Multi-node (session 3) — panel + node 1 `n.vaslid.com` + node 2 `n2.vaslid.com` (91.107.240.43)
Node 2's ED25519 host key was matched with the fingerprint taken from the
server by the owner before any operational connection. Node 2 was installed
with the panel's install command (published v0.1.0-alpha.2), all 7 cores
activated on both nodes, one host per inbound/core per node.

| Check | Result |
|---|---|
| Every link protocol on both nodes (10 Xray configs, 2 × Hysteria2, 2 × WireGuard) | PASS: egress 91.107.245.100 for node-1 hosts, 91.107.240.43 for node-2 hosts |
| TLS inbound on node 2 | first FAIL (self-signed: ACME for node 1's domain) → fixed (20) → Let's Encrypt `CN=n2.vaslid.com` |
| Shared accounting, usage ratio 2 on node 2 | 20 MB VMess n1 → 20,000,206 B; 20 MB SS2022 n2 → 40,000,412 B; 10 MB WireGuard n2 → 21,230,936 B; user total = sum (81,951,576 B); node traffic stored raw |
| Quota 53.7 MB across nodes (20 MB on node 1, then node 2) | user `limited` at 61.7 MB, node-2 download cut, new connections refused on **both** nodes, WireGuard peer removed on both, **no xray restart** (after fixes 21-22) |
| Device limit 1 across nodes | device on node 1 (IPv4) kept running 70 s; device on node 2 (IPv6) cut after 5.8 s and blocked |
| Speed limit 5 Mbit/s with downloads on both nodes at once | 4.9 Mbit/s **per node** (≈ 9.8 Mbit/s total): limits are enforced per node |
| Admin disables the user during downloads on both nodes | traffic stopped on both within ~1.5 s (after fix 23), new connections refused, no xray restart |

### Bugs found on the real servers and fixed (with regression tests)
1. install.sh / install-node.sh sourced `/etc/os-release`; its `VERSION` overwrote the release version (download URL would have been `…/download/24.04.4 LTS…`).
2. Release workflow could not build Xray (`go get xray-core` instead of `xray-core/main`) — the release had never run.
3. Ubuntu 24.04 has no `pptpd`: node bundle now carries Debian 12 pptpd/bcrelay (sha256 pinned).
4. L2TP: `l2tp_ppp` lives in `linux-modules-extra` (absent on cloud images) — installer/updater install it; agent reports a clear error.
5. Xray never started: candidate config `config.json.new` (xray infers the format from the extension).
6. strongSwan rejected the L2TP connection (`remote_ts = dynamic[udp/%any]`).
7. Hysteria2 upload/download swapped.
8. Xray usage attributed to one protocol; now one email per protocol.
9. Xray restarted for every user change / kick (all users dropped); now live API updates. Then: `adu` silently added nothing (needs the full inbound, exits 0) → counts verified + drift self-heal.
10. IPv6 device kicks: xray reports `[addr]`, ss needs `[addr]` in filters.
11. PPTP sessions invisible to accounting, shaping and kicks (pptpd overrides `ipparam`).
12. IKEv2/XAuth shaping: hashlimit burst rejected by the nft backend — whole firewall update failed. CI now validates rules with the real `iptables-restore --test`.
13. Sessions starting after the last apply were never shaped (PPTP ran at 42 Mbit/s).
14. IPsec throughput 18 Mbit/s: TCP MSS clamping added (→ 245 Mbit/s).
15. REALITY default cover site www.microsoft.com fails from Hetzner; default is now www.apple.com.
16. Data race (`setService` vs `Status`) found by CI.
17. Hysteria2 per-user speed limit not enforced (no client address in hysteria's API) → auth through the agent.
18. SSH: Go negotiated the ECDSA host key while admins verify ED25519; first connection was TOFU only → fingerprint field + ED25519 preference + algorithm pinning.
19. tc: IPv4 and IPv6 u32 filters cannot share a priority (found by the new real-tc CI test).
20. Multi-node: ACME inbounds requested node 1's domain on every node → certificate domain per node from that node's host SNI.
21. Multi-node: cut-off kicked before pushing the state without the user → clients reconnected and kept the session; now state on every node first, then the kick.
22. Cutting off a speed-limited user restarted xray on every node (shaped outbound removed) → limits stay rendered while the user has access.
23. Admin disable/delete/link reset/bulk status: kick ran with the HTTP request context (cancelled after the response) and before the new state; bulk status never kicked → Manager.Revoke.

## Not yet executed (see release-readiness.md)
Real Ubuntu 24.04 panel + 2 nodes, all non-Xray data planes, shaper, installers, ACME, SSH flows, migration, WARP.
