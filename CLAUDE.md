# CLAUDE.md — working on Vaslid Panel

Read `docs/progress.md` and `docs/next-actions.md` first: they record where the
previous session stopped. Requirements live in `docs/requirements/traceability.md`
(atomic IDs, status per requirement). Never mark a requirement `VERIFIED`
without a test that exercises it.

## Layout
- `cmd/vaslid-panel` – panel binary (`run`, `setup`, `admin`, `backup`, `migrate-db`)
- `cmd/vaslid-agent` – node agent (`enroll`, `run`)
- `internal/store` – all SQL; `internal/db/migrations/*.sql` – versioned schema (append only)
- `internal/protocols` – panel side protocol plugins (validation, NodeState renderer)
- `internal/subscription` – client links/profiles/subscription page
- `internal/agent` – agent runtimes (xray, wireguard, hysteria2, strongswan, ppp, shaper)
- `internal/contract` – panel⇄agent JSON contract (bump `version.ContractVersion` on breaking change)
- `internal/api` – HTTP API; `internal/nodes` – polling, enforcement, install commands
- `web/` – Vue 3 + Vite SPA, built into `internal/webui/dist` (embedded)
- `scripts/` – install/update shell scripts (release assets)
- `tests/ui` – Playwright functional UI tests (CI); `tests/real` – real-server harness (echo observer, IP pool scripts)
- IP pool: docs/ip-pool.md; v1.0.1 state and plan: docs/v1.0.1-todo.md

## Commands
- `make test` – unit + integration tests (`go test ./...`)
- `make e2e` – real Xray tunnels (needs `XRAY_BIN`, see `make xray`)
- `make web` – build the SPA; `make build` – both binaries with the SPA embedded

## Rules
- Secrets are sealed with `secretbox` in the DB; never log or return private keys.
- System commands go through `agent.Runner` (no shell); validate every value rendered into daemon configs.
- Public repo: never commit `.env`, keys, certificates or real tokens.
- UI text is Persian first (fa), English second; RTL by default.

## Releases and real-server testing
- `scripts/release/build.sh VERSION` builds exactly what the release workflow
  publishes (bundles, pinned installers, SHA256SUMS, notes) into `dist/`.
  Pre-releases are tags `vX.Y.Z-alpha.N` pushed to GitHub (owner account);
  the workflow refuses an existing version.
- Test a build on real servers without publishing: copy `dist/` to the server
  and run `bash install.sh --bundle dist/vaslid-panel-linux-amd64.tar.gz ...`
  (all four installers accept `--bundle`; the sha256 pin is still enforced).
- Real-server evidence goes to `docs/test-evidence.md`; requirement status
  `VERIFIED_REAL` only for checks actually executed there.
- CI runs `TestReal*` as root: rendered iptables/tc must be accepted by the
  real kernel tools. Add a case there for every new firewall/shaper rule.
- Never route a test tunnel over the management SSH path: use network
  namespaces (WireGuard) or /32 routes to test endpoints (IPsec/PPP).
