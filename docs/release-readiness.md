# Release readiness

**Status: base version ready for review — NOT production-ready.** Releases
stay pre-releases (`-alpha` / proposed `-beta`) until the open gates below are
closed. Evidence: [test-evidence.md](test-evidence.md); limits:
[known-gaps.md](known-gaps.md).

## Base-version gates (install, nodes, health, security, docs)

| Gate | Status | Evidence |
|---|---|---|
| Unit, integration, race, real-kernel (iptables/ip6tables/tc), real-Xray e2e, web tests, installer checks in CI | ✅ green on every commit | GitHub Actions `CI` |
| Release workflow: bundles, pinned installers, `SHA256SUMS`, notes with the commands | ✅ v0.1.0-alpha.1 … alpha.8 | GitHub Releases |
| Fresh panel install on a brand-new Ubuntu 24.04 server with one published command (own DB/CA/admin/secret path, Let's Encrypt) | ✅ | session 5 (p2) |
| Backup → restore (in panel, and disaster restore with the published restore command; same data, keys, certificate) | ✅ | session 5 |
| Panel update + forced rollbacks (broken migration, panel not starting) + modified bundle refused + installer re-run | ✅ | session 5 |
| Node install with one published command on a clean server, enrolment (one-time token, mTLS), online in the panel, services after reboot | ✅ | session 6 (n3) |
| Node install from the panel UI over SSH (wrong fingerprint refused, live output, online, update, terminal) | ✅ (output fix in alpha.8) | session 6 part 2 |
| Node update + forced rollbacks (crash-looping agent, broken Xray) + enrolment kept | ✅ | sessions 4 and 6 |
| All 7 protocol families carry traffic from Linux clients | ✅ | sessions 2–6 |
| Accounting correct per protocol; shared quota across nodes; cut-off on all nodes | ✅ (overshoot documented) | sessions 3, 4, 6 |
| Device limit and per-node speed limit measured | ✅ | sessions 2–6 |
| Agent port reachable only from the panel; secrets sealed; checksum-pinned installers | ✅ | sessions 4, 6 |
| README, admin guide (fa), developer guide, API reference, CHANGELOG, SECURITY, CONTRIBUTING | ✅ | repository |

## Open before calling it production-ready

| Gate | Status |
|---|---|
| Real devices for every protocol (Android, Windows, macOS; IKEv2 PSK mode) | ⏳ only the owner's iPhone (IKEv2, Hysteria2 in V2Box) in the earlier environment |
| Demand-based aggregate speed limit across nodes | ⏳ not implemented (per node, or an even split — see known gaps) |
| In-panel migration over SSH on real servers | ⏳ CLI backup/restore validated instead |
| Ubuntu 26.04 support | ⏳ refused by the installer |
| Main servers on the latest release | ⏳ waiting for the owner's approval (they run alpha.4) |
| Load/scale test (many users and nodes) | ⏳ not done |
