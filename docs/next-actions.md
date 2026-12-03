# Next actions (in order)

## v1.2.0 — in progress (resume point, 2026-12-03)

Branch `dev/v1.2.0`; latest pre-release tag `v1.2.0-rc.3` (rc.1 failed in
CI, rc.2 published). Read docs/v1.2.0-status.md first.

Done on real servers (test-evidence session 11): upgrade v1.1.0 → rc.2;
§13 scenario on AWS (all protocols, tamper); targeted revocation 0.3 s;
Hetzner endpoint model, Floating IP after reboot/networkd restart,
fail-closed cases; panel rollback rc.2 → v1.1.0 → rc.2; agent rollback to
v1.1.0 (finding 96, fixed in rc.3).

Open, in order:
1. rc.3: update the test panel and both nodes; repeat a short §13 check
   and the agent-rollback check (finding 96) on rc.3.
2. Upgrade paths from v1.0.0 / v1.0.1 / v1.0.2 / v1.1.0 to rc.3 on the
   temporary Hetzner server `Vaslid-Mig-Test` (mig1.hztest.vaslid.com):
   chain done up to v1.1.0; direct jumps with `~/.vaslid-test/mig_back.sh`.
   Delete the server and its DNS record afterwards.
3. §24–27 accounting/overshoot at 20/100/500/1000 Mbit/s; cross-node
   aggregate speed limit (Hetzner + AWS); Hiddify full-subscription check.
4. Docs: release-readiness, progress, traceability Y rows for §24–31.
5. PR dev/v1.2.0 → main, CI green, tag v1.2.0, verify the release.
6. Final environment (§44), cleanup (observer SG rules, vt-echo units,
   API key vt-session11-revoke), HANDOVER.md (600), Persian report.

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
