# Release readiness

**Status: NOT production-ready.** Allowed label: `alpha` / pre-release only.

| Gate | Required | Current |
|---|---|---|
| Unit + integration tests green | yes | ✅ locally (`go test ./...`, race in CI) |
| Real Xray tunnels e2e | yes | ✅ 7 inbound variants, stats, quota cut-off |
| Web UI smoke (desktop + mobile) | yes | ✅ Playwright against the real binary |
| CI on GitHub Actions green | yes | ✅ run #1 (ubuntu-24.04): web, vet, race tests, real Xray e2e, shellcheck, build |
| Release workflow produced assets + SHA256SUMS | yes | ⛔ not run |
| Panel install on clean Ubuntu 24.04 with a real domain + LE certificate | yes | ⛔ BLOCKED_EXTERNAL |
| ≥ 2 nodes installed (command + SSH), all 7 protocols connecting from real clients | yes | ⛔ BLOCKED_EXTERNAL |
| Shared quota cut-off across ≥ 2 nodes and ≥ 3 protocols on real traffic | yes | ⛔ BLOCKED_EXTERNAL (verified for Xray only) |
| Speed limit and device limit measured on real clients | yes | ⛔ BLOCKED_EXTERNAL |
| Panel update + rollback, node update + rollback | yes | ⛔ BLOCKED_EXTERNAL |
| Backup → restore on another server / migration | yes | ✅ round-trip unit test · ⛔ real migration |

## Validation plan (needs: 1 panel VM + 2 node VMs, Ubuntu 24.04, one domain)
1. Run the panel command from the release notes; log in; obtain SSL.
2. Node A: one-line command. Node B: SSH auto install from the panel.
3. Create one core per protocol, activate on both nodes, hosts, a group, users.
4. Connect real clients (v2rayNG/Hiddify, WireGuard app, iOS IKEv2 profile,
   Windows L2TP/PPTP, Hysteria2) and record pass/fail per protocol in
   `docs/test-evidence.md`.
5. Quota: 1 GB limit, consume across protocols/nodes, confirm cut-off.
6. Device limit 2 with 3 devices; speed limit 5 Mbps measured with iperf/speedtest.
7. Update panel and nodes to a newer tag; force a failure to see rollback.
