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

## Not yet executed (see release-readiness.md)
Real Ubuntu 24.04 panel + 2 nodes, all non-Xray data planes, shaper, installers, ACME, SSH flows, migration, WARP.
