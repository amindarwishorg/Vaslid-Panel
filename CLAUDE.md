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

## Commands
- `make test` – unit + integration tests (`go test ./...`)
- `make e2e` – real Xray tunnels (needs `XRAY_BIN`, see `make xray`)
- `make web` – build the SPA; `make build` – both binaries with the SPA embedded

## Rules
- Secrets are sealed with `secretbox` in the DB; never log or return private keys.
- System commands go through `agent.Runner` (no shell); validate every value rendered into daemon configs.
- Public repo: never commit `.env`, keys, certificates or real tokens.
- UI text is Persian first (fa), English second; RTL by default.
