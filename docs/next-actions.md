# Next actions (in order)

1. CI is green on GitHub Actions (run #1); keep it green.
2. **First pre-release** `v0.1.0-alpha.1` — owner action: the Claude session
   cannot push tags (git proxy returns 403). The owner runs
   `git tag -a v0.1.0-alpha.1 -m "pre-release" <commit> && git push origin v0.1.0-alpha.1`
   (or creates the tag in the GitHub UI: Releases → Draft a new release → new tag).
   The `release.yml` workflow then builds and publishes assets, SHA256SUMS and the
   four pinned commands; verify them.
3. **Real validation** (docs/release-readiness.md plan): 1 panel VM + 2 node
   VMs on Ubuntu 24.04, one domain. Record results in docs/test-evidence.md
   and move requirement statuses from BLOCKED_EXTERNAL to VERIFIED/failed.
4. Hysteria2: build from source in CI and add an e2e test like the Xray one.
5. Add Clash/sing-box subscription formats; IPv6 pools.
6. Reduce Xray kick disruption (runtime routing API instead of restart).
