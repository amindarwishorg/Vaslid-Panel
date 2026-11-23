# Contributing

Thanks for helping. Please read [docs/developer-guide.md](docs/developer-guide.md)
first: it explains module boundaries, where a change belongs and how to test it.

## Workflow
1. Open an issue describing the bug (with versions and logs, no secrets) or
   the feature and the problem it solves.
2. Branch from `main` (`feature/…`, `ui/…`, `fix/…`; `main` must stay
   installable), keep the change focused, and add tests:
   - a regression test for every bug fix (name the real symptom in a comment);
   - new firewall/shaper rules get a case in `internal/agent/realnet_test.go`;
   - new API routes are documented in `docs/api.md` (a test enforces it).
3. `make web && make test` must pass (CI runs the same plus root-only real
   netfilter tests).
4. Update `CHANGELOG.md` (Unreleased) and, for user-visible changes, the
   Persian admin guide.

## Rules
- No shell in the agent: commands go through `agent.Runner` with argv.
- Validate every value written into a daemon config; never log or return
  private keys or passwords.
- SQL only in `internal/store`; migrations are append-only.
- UI text Persian first (with English in `web/src/lib/i18n.js`), RTL, works
  on a 390 px wide screen.
- Never commit `.env`, keys, certificates, real tokens, real subscription
  links or screenshots with unmasked addresses.
