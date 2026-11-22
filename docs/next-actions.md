# Next actions (in order)

1. **Enable GitHub Actions** for the repository (Settings → Actions → Allow) so
   CI runs; fix anything shellcheck/CI reports.
2. **First pre-release** `v0.1.0-alpha.1`: push the tag (workflow `release.yml`)
   → verify assets, SHA256SUMS and the four commands in the notes.
3. **Real validation** (docs/release-readiness.md plan): 1 panel VM + 2 node
   VMs on Ubuntu 24.04, one domain. Record results in docs/test-evidence.md
   and move requirement statuses from BLOCKED_EXTERNAL to VERIFIED/failed.
4. Hysteria2: build from source in CI and add an e2e test like the Xray one.
5. Add Clash/sing-box subscription formats; IPv6 pools.
6. Reduce Xray kick disruption (runtime routing API instead of restart).
