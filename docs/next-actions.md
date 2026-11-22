# Next actions

1. Web UI (`web/`): dashboard, users, hosts, groups, nodes, cores, settings,
   Persian/English, RTL/LTR, Jalali date picker, 5 s refresh, mobile layout.
2. `scripts/install.sh`, `install-node.sh`, `update-panel.sh`, `update-node.sh`.
3. `.github/workflows/ci.yml` (tests, e2e with pinned xray) and `release.yml`
   (build xray/hysteria2 from pinned source, bundles, SHA256SUMS, release).
4. Docs: README, admin guide (fa), plugin guide, traceability with statuses.
5. Real-environment validation on Ubuntu 24.04 with ≥ 2 nodes (BLOCKED_EXTERNAL
   until infrastructure is available): WireGuard/strongSwan/xl2tpd/pptpd/
   hysteria2 data planes and the tc shaper have only rendering/parser tests.
