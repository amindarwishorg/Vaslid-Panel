# Developer guide

How the code is organised, where a change belongs, and how to verify it.
Read [architecture.md](architecture.md) for the runtime picture and
[engineering-decisions.md](engineering-decisions.md) for the why.

## 1. Module map and dependency rules

```
cmd/vaslid-panel      CLI: run, setup, admin, backup, migrate-db
cmd/vaslid-agent      CLI: enroll, run, version
internal/
  contract/           panel ⇄ agent JSON types (NodeState, UsageBatch, Session, Kick)  ← no deps
  version/            build version + ContractVersion
  db/  store/         SQLite + migrations; ALL SQL lives in store/ (repositories)
  auth/ secretbox/    passwords (argon2id), TOTP, RBAC permissions; AES-GCM sealing of secrets
  protocols/          protocol plugins: validation (Normalize), desired-state renderer (Snapshot → NodeState)
  subscription/       client output: share links, WireGuard conf, mobileconfig/sswan, Xray JSON, HTML page
  nodes/              node manager: 5 s polling, state push, usage ingest, cut-off, device limit
  api/                HTTP handlers (REST + SSE), sessions/CSRF, audit — thin: validate, call store/protocols/nodes
  webui/              embeds web/ build output (dist/) into the panel binary
  certs/ tlsx/        private CA for mTLS; Let's Encrypt for the panel
  sshx/ jobs/ backup/ SSH install/update/terminal/migration; background jobs; backup/restore
  agent/              node agent: mTLS server, renderers + runtimes per data plane, netfilter/tc, usage journal
web/                  Vue 3 SPA — a client of /api only
scripts/              installers/updaters (release assets), release build
```

Rules (keep them; they are what makes UI and features replaceable):
- **`contract` is the only thing panel and agent share.** The agent never
  imports store/api/protocols; the panel never imports agent (tests excepted).
- **SQL only in `store`**; handlers never build queries.
- **Business rules live in `store`/`protocols`/`nodes`, not in `api` or `web`.**
  `api` decodes, checks permission, calls one domain function, audits, encodes.
- **`web` talks to the panel only through `web/src/lib/api.js`** (fetch +
  CSRF). No business rule exists only in the UI: the API validates
  everything again (Persian error messages come from the server).
- Daemon configs are rendered by **pure functions** (`RenderXray`,
  `RenderSwanctl`, `RenderHysteria`, `RenderIPTables`, `RenderTC`...) that are
  unit tested; side effects go through `agent.Runner` (no shell, argv only).

### v1.0.1 modules
- `internal/protocols/ippool.go` (IPView: ownership rules for render and
  subscription), `autohost.go` (automatic hosts), `internal/store/ippool.go`
  (pool, events, release lifecycle), `internal/api/ippool.go`,
  `hostcheck.go`, `subassets.go`; agent `ippool.go` (egress/ingress, IMDS
  discovery), netfilter chains `VASLID-EGRESS` (nat, first in POSTROUTING),
  `VASLID-POOL` (FORWARD, first), `VASLID-IPIN` (INPUT, first).
- Rule: anything that decides who may use what must go through
  `IPView.MayUse`/`FilterHosts` so the node state and the subscription agree.
- UI tests: `tests/ui` (Playwright, CI job `ui`); load pages with
  `open()` (a real page load) and assert results through the `api` fixture.

## 2. Build and run locally

```bash
make web            # npm ci + vite build into internal/webui/dist + JS tests
make test           # gofmt check, go vet, go test -race ./...
make build          # bin/vaslid-panel, bin/vaslid-agent (SPA embedded)
make e2e            # real Xray tunnels (builds Xray v26.3.27 from source)
cd web && npm run dev   # Vite dev server; proxies /api to https://127.0.0.1:8443
```

Run a dev panel without touching system paths:
`VASLID_ETC=$PWD/.dev/etc VASLID_DATA=$PWD/.dev/data bin/vaslid-panel run`
(`setup` creates the first admin; see `cmd/vaslid-panel/main.go`).

## 3. Replacing or redesigning the UI

The panel serves whatever is in `internal/webui/dist` under the secret panel
path, with relative asset URLs (`vite base: './'`). A new design can:
- keep Vue and replace `web/src/views/*`, `components/*`, `style.css`
  (all API calls stay in `lib/api.js`, translations in `lib/i18n.js`,
  Jalali dates in `lib/jalali.js`, formatting in `lib/format.js`), or
- be a different stack entirely: build it into `internal/webui/dist`, call
  `/api/...` with the session cookie and `X-CSRF-Token`, and use
  [api.md](api.md) as the contract. Nothing on the server depends on the UI.

UI conventions: Persian first (fa, RTL) with English via `t()`; numbers and
dates through the helpers; never show secrets the API did not return; every
action must also work on a 390 px wide screen.

## 4. Adding an API endpoint
1. Domain function in `store` (and/or `protocols`/`nodes`) with tests.
2. Handler in `internal/api/<area>.go`; register it in `auth.go` with the
   right permission wrapper (`need(auth.PermX, ...)` or `ownerOnly`).
3. `s.audit(r, "<action>", target, detail)` for every change; call
   `s.changed(r)` when node states must be re-rendered, `s.Nodes.Revoke(uid)`
   when a user loses access (never kick from the request context).
4. Document it in [api.md](api.md) — `TestAPIDocsListEveryRoute` fails
   otherwise — and add an API test (`internal/api/api_test.go` has helpers).

## 5. Database migrations
- Add `internal/db/migrations/000N_short_name.sql` (next number, append only).
  Never edit a migration that was released; write a new one.
- Migrations run in a transaction at start (`db.Migrate`). A binary refuses a
  database whose schema is newer than it knows, so a panel rollback to an
  older binary also restores the pre-update backup (the updater does both).
- Prefer additive changes (new tables/columns with defaults). New settings do
  not need a migration: add a `store.SetX` key with a default in
  `store.EnsureDefaults` and whitelist it in `api/settings.go`.
- Test with `db.OpenMemory()` (runs every migration).

## 6. Adding a protocol or data-plane feature
See [plugin-development.md](plugin-development.md). In short: contract type →
panel adapter (`protocols.CoreAdapter`) + renderer → subscription output →
agent runtime (render, apply, collect usage, sessions, kick) → UI form → tests.
Accounting must be idempotent: counters are cumulative, baselines are
persisted in the agent journal, and the panel ingests batches exactly once.

## 7. Agent changes
- New firewall or shaper rule: extend `NetPlan`, render it in
  `RenderIPTables`/`RenderIP6Tables`/`RenderTC`, and add a case to the
  `TestReal*` tests — CI runs them as root against the real `iptables`,
  `ip6tables` and `tc` (the nft backend rejected rules that looked valid).
- Contract changes: adding optional fields is compatible; changing meaning
  requires bumping `version.ContractVersion` (the panel refuses an agent with
  another contract version and asks to update it, so release both together).
- Never route test tunnels over the management SSH path (network namespaces,
  /32 routes); see `docs/test-evidence.md` for the real-server harness.

## 8. Tests and evidence
| Level | Where | Run |
|---|---|---|
| Unit / integration | `*_test.go` everywhere | `make test` |
| Real kernel rules | `internal/agent/realnet_test.go` | CI (root) or `VASLID_REAL_NETFILTER=1` as root |
| Real Xray tunnels | `internal/e2e` | `make e2e` |
| Real servers | Ubuntu 24.04 panel + nodes | build with `scripts/release/build.sh`, install with `--bundle`; record results in `docs/test-evidence.md` |

Requirement status lives in `docs/requirements/traceability.md`:
`VERIFIED` needs a test, `VERIFIED_REAL` needs a real-server run.

## 9. Branches
- `main` always holds the healthy, installable base: every commit on `main`
  passed CI, and releases are tagged from `main`.
- New features and the UI redesign live on their own branches
  (`feature/<name>`, `ui/<name>`), merged into `main` by pull request only
  after CI is green and, for agent/installer changes, a real-server check is
  recorded in `docs/test-evidence.md`.
- Hotfixes: `fix/<name>` from `main`, same rules.

## 10. Background jobs (SSH install/update/terminal, migration)
`internal/jobs` streams job output to the browser (Server-Sent Events).
`Job.Write` applies terminal semantics: `\r` rewrites the current line and
only complete lines are published (the unfinished one when the job ends), so
progress meters never hide later output. Installers print a progress meter
only when stderr is a terminal (`CURL_PROGRESS`).

## 11. Releases
1. Update `CHANGELOG.md` (the section of the version becomes part of the
   release notes).
2. Tag `vX.Y.Z` (stable) or `vX.Y.Z-rc.N` (pre-release: any tag with a
   hyphen) on the release commit and push the tag with the owner account.
   The workflow's build job (read-only, no credentials) runs every test and
   `scripts/release/build.sh`; the publish job attests every file (signed
   build provenance) and creates the release; an existing version is refused.
3. Test a candidate (`-rc.N`) on the test servers with the published commands;
   tag the stable version on the same commit (only CHANGELOG/docs may differ).
4. Verify: `sha256sum -c SHA256SUMS`, `gh attestation verify FILE --repo …`.
See [release-readiness.md](release-readiness.md) for the gates.

## 12. Coding standards
- Go: `gofmt`, `go vet`, `go test -race ./...` must pass; no new third-party
  dependency without a reason in engineering-decisions.md (the agent talks to
  xray's gRPC and charon's VICI with small hand-written encoders on purpose).
- Every fix comes with a regression test that fails without it; real-server
  findings are recorded in test-evidence.md with the version.
- Errors: wrap with context, never log secrets (keys, PSKs, tokens, links);
  user-facing messages Persian first.
- Concurrency in the agent: `applyMu` (applies, `reapply` reads the state
  under it), `collectMu` (collectors' baselines), `mu` (small fields). The
  agent loop must never block on an apply (use TryLock or a goroutine).
- Shell: `set -Eeuo pipefail`, quote every expansion, `mktemp -d` + trap
  cleanup, HTTPS only (`--proto '=https' --tlsv1.2`), sha256 check before
  extracting, secrets via stdin/environment, never on a command line.
- Commands on nodes only through `agent.Runner` (no shell); every value
  rendered into a daemon config is validated by the panel and encoded by the
  renderer.

## 13. Compatibility rules for v1.x
- **Panel ⇄ agent contract** (`internal/contract`, `version.ContractVersion`):
  additive JSON fields only; a breaking change bumps the contract version and
  the panel must keep talking to the previous one until nodes are updated
  (nodes are updated after the panel).
- **HTTP API** ([api.md](api.md)): additive within v1; removing or changing a
  field/route needs v2. The SPA is just one client of it.
- **Database:** append-only migrations; ids of users and nodes are never
  reused (monotonic counters); a binary refuses a newer schema (rollback
  restores the backup).
- **Installers/updaters:** the four published commands keep their form; every
  release pins the sha256 of its bundles.
- **Supported platform:** Ubuntu 24.04 (amd64, arm64) for panel and nodes.

## 14. Changing the look of the panel
Only `web/` changes: views, components, `style.css`, `lib/i18n.js` (both
languages). Keep `lib/api.js` as the only place that talks to the server, keep
the 390 px layout working (`tests/ui/mobile.js`) and run `tests/ui/smoke.js`
against a local binary (`make build`). No Go change is needed for a redesign.

## Running the panel behind a TLS-terminating proxy (v1.1.0)

`VASLID_TLS=off` serves plain HTTP on `VASLID_LISTEN` for a reverse proxy
that terminates TLS. Forwarded headers are ignored unless the proxy is
listed:

| Variable | Meaning |
|---|---|
| `VASLID_TRUSTED_PROXIES` | comma-separated IPs/CIDRs of the proxy (e.g. `127.0.0.1`). Only from these peers: `X-Forwarded-Proto: https` → session cookie `Secure` and HSTS; client address = right-most `X-Forwarded-For` entry that is not a trusted proxy (rate limits, audit log, devices). |
| `VASLID_COOKIE_SECURE=1` | always mark the session cookie `Secure` (a proxy that sends no `X-Forwarded-Proto`). |

Without them nothing forwarded is trusted (a client cannot spoof its address).
