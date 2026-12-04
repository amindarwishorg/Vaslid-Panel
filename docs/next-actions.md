# Next actions (in order)

## v1.2.0 — in progress (resume point, 2026-12-03)

Branch `dev/v1.2.0`; latest pre-release tag `v1.2.0-rc.3` (rc.1 failed in
CI, rc.2 and rc.3 published). Read docs/v1.2.0-status.md first.

Done on real servers (test-evidence session 11): upgrade v1.1.0 → rc.2;
§13 scenario on AWS (all protocols, tamper); targeted revocation 0.3 s;
Hetzner endpoint model, Floating IP after reboot/networkd restart,
fail-closed cases; panel and agent rollback (finding 96); upgrade paths
from v1.0.0/1/2 and v1.1.0; rc.3 on all test servers; full subscription
40/40; §24–25 accounting/overshoot; §27 shared speed (finding 97, second
ENI unshaped); §28 device limit (block outlived a limit change: fixed);
§17 independent PSKs on charon (findings 98, 99: fixed).

Open, in order:
1. Tag rc.4 (fixes 97–99, device block) after CI; update the test panel
   and both nodes with the official scripts; short regression: §13
   matrix, PSK matrix, Hiddify subscription, speed on the second ENI.
2. §37 load test on v1.2.0 (users ld1–ld20 exist on the test panel).
3. Docs: release-readiness (v1.2.0 gates), progress, v1.2.0-status,
   traceability rows Y-24+ (§35–40).
4. PR dev/v1.2.0 → main, CI green, tag v1.2.0, verify the release.
5. Final environment (§44), cleanup (observer SG rules need AWS login,
   vt-echo units, API key vt-session11-revoke and /root/.vt-apikey on the
   panel host, /root/rb), HANDOVER.md (600), Persian report.

AWS API calls need `aws login --profile vaslid-test` (session expired
2026-12-03 ~22:50 UTC); SSH to the test node works without it.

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
