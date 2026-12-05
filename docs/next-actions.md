# Next actions (in order)

## v1.3.0 + Vaslid VPN 1.0.0 — in progress (branch dev/v1.3.0)

Status per requirement: docs/v1.3.0-plan.md (Z-01 … Z-48). v1.3.0-rc.1 is
tagged (7a73d1d). Open, in order:
1. Update the test panel and both nodes from the rc.1 release
   (~/.vaslid-test/rel_update.sh); real checks on rc.1: lease switch at 100
   Mbit/s and unlimited, finding 103 (proxy to the node's own address
   refused, Hysteria2 too), overshoot 20/100/unlimited, aggregate speed,
   idle CPU.
2. Upgrade path v1.2.0 → rc.1 on `Vaslid-Mig-Test` (users created on
   v1.2.0, fingerprints in /root/pre-*.txt there); app release upload,
   backup with APK, restore; then delete the server and the
   mig1.hztest record.
3. Final app build (APK + AAB) from the release commit, replace the test
   releases on the test panel, final emulator pass.
4. Cleanup: AWS observer rules TCP 18080 / UDP 18054, vt-echo units, test
   users/cores of session 12 (or list them in the handover), Cloudflare
   protected-record check.
5. Stable: PR dev/v1.3.0 → main, tag v1.3.0, release verification,
   HANDOVER.md, final report.
6. Owner actions: register the app signing key with Google developer
   verification (known-gaps 58); a read-only Hetzner token if the API
   discovery is wanted; physical-phone tests; external penetration test.

## v1.2.0 — released (2026-12-04)

Released from PR #7 (dev/v1.2.0 → main); test panel and both nodes run
v1.2.0 (final smoke in test-evidence session 11). Open:
1. AWS (needs `aws login --profile vaslid-test`): remove the observer
   rules TCP 18080 / UDP 18054 from the test security group.
2. Physical phones (iOS On Demand, Android Always-on, kill switch, leaks);
   IKEv2 in PSK mode next to per-IP IKEv1 keys on a real charon
   (known-gaps 54); a 1000 Mbit/s path for the speed/overshoot test
   (known-gaps 55); an external penetration test.
3. Later scope: Ubuntu 26.04, dedicated IPv6, provider API integration.

## v1.1.0 — released (resume point)

Released from PR dev/v1.1.0 → main. Open for later: physical-phone tests
(iOS On Demand, Android Always-on, leaks on phones); an external
penetration test; Ubuntu 26.04; provider API integration (Hetzner/AWS
credentials in the panel) only if the owner wants it.

1. v1.0.0 is released (stable, from `main`). New features and UI changes on
   separate branches, following docs/developer-guide.md (sections 12–14:
   coding standards, v1 compatibility rules, changing the look of the panel).
2. Physical client devices: Android (v2rayNG/Hiddify, WireGuard, strongSwan),
   Windows (L2TP/PPTP/IKEv2), macOS, IKEv2 PSK mode — only the owner's iPhone
   was tested; every other result comes from Linux clients.
3. End IKEv2/PPP/Hysteria2 sessions of revoked users at the apply (today: at
   the next collection when the panel had not seen them, ≤ ~6 s).
4. Measured limits to improve if needed (docs/known-gaps.md): quota overshoot
   under heavy load without a speed limit (≤ 35 MiB measured), very large bulk
   operations (7–16 s applies).
5. Later scope: Ubuntu 26.04, more than 5000 users / 2 nodes, an external
   penetration test, per-key scopes for API keys.
