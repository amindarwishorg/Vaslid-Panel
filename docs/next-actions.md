# Next actions (in order)

## v1.4.0 + Vaslid VPN 1.1.0 — in progress (branch dev/v1.4.0)

Plan and status per item: docs/v1.4.0-plan.md (W-01…W-63). State at the
end of session 15 (2026-12-05):
- Done and verified: W-07, W-10, W-24…W-37 (app IKEv2 PSK+EAP / XAuth via
  the strongSwan helper, GeoIP + Nodes map, exit location, mock location,
  Vazirmatn, app UI W-36, About/Legal), W-32/W-33 panel design system
  (design.spec.js), W-34 subscription page locations.
- Test environment: test panel and node run v1.4.0-dev builds
  (`~/.vaslid-test/devdeploy.sh panel|node|ec2`); node debug drop-in
  `/etc/systemd/system/vaslid-agent.service.d/90-vt-kqdebug.conf` and the
  relay unit `vt-ikerelay` on the panel host are test-only: remove before
  the RC (list: `~/.vaslid-test/cleanup-todo.log`).
- AWS: the previous account (382433417724, eu-north-1) is retired and never
  used again. New test account: profile `ebrahim-test`, us-east-1, via
  `~/.vaslid-test/awsva`. One EC2 (aws-virginia, node 5) with EIPs
  3.225.79.57 and 32.196.104.242.
- Relay tunnels (session 16): done and verified on real servers (T-01…T-15,
  T-17). Open:
  - T-18/T-19: relay install/update through a published RC; upgrade from v1.3.0 with tunnels.
  - T-14: app through the relay.
  - Many tunnels per relay: unit tests only.
  - Live tunnel 1 (relay-tun → aws-virginia IP 3.225.79.57, WireGuard engine, strict) stays for the RC tests.
- Test-only items to remove before the RC: `~/.vaslid-test/cleanup-todo.log`, and on the node:
  - `/root/tundev-remote.sh`, `/root/.hy2link`;
  - the vt-echo / vt-dl units and `/root/vtdl`.
- Requirements matrix reconciliation (session 16): 46 rows were OPEN or IN PROGRESS. Order of work:
  1. (done) W-09 and W-05 real, session 16.
  2. W-08/W-12: restart, crash and multi-node quota runs.
  - Test-host state to clean up: panel.env `VASLID_LOG_LEVEL=debug`; AWS node drop-in vt-kqdebug.conf. AWS agent dev.268 was installed by hand (cross-compiled; `vaslid-agent.devprev` kept).
  - Flaky test: `TestWizardAndBulkRBAC`, temp-dir cleanup race (seen once).
  3. W-11: aggregate speed across 2 nodes (Hetzner + AWS).
  4. W-18…W-22: upload study with baselines and netem.
  5. W-43/W-45/W-46: security pass and regressions.
  6. W-38…W-41: Play Protect and Play readiness.
  7. W-47…W-57: matrices, backup, upgrade from every version, CI.
  8. RC (W-58/W-59), T-18/T-19 on the RC, stable, then W-60/W-61/W-63.
- External blockers: real phones (owner); an external penetration test.
- Next: W-08 rest (agent restart/crash mid-transfer, IKEv2/L2TP real),
  W-09 lease review, W-11/W-12, W-14/W-16/W-17 devices, W-18…W-22 upload,
  W-42 dependencies, W-43…W-46 security, W-47…W-57 regressions/upgrades/CI,
  then RC → stable (W-58/W-59), handover (W-60), report (W-61), DNS (W-63).

## v1.3.0 + Vaslid VPN 1.0.0 — released (2026-12-05)

Released from PR #9 (dev/v1.3.0 → main), tag v1.3.0 (a799adc); the app
files are attached to the same release. Test panel and both nodes run
v1.3.0; the test panel serves the final app 1.0.0. Status per requirement:
docs/v1.3.0-plan.md. Open:
1. AWS: `aws login --profile vaslid-test`, then remove the observer rules
   TCP 18080 / UDP 18054 from the test security group (nothing listens on
   them any more).
2. Owner: Google developer verification and Play submission
   (docs/android-play.md, known-gaps 58); physical-phone tests of the app
   (only the emulator was used); an external penetration test; a 1000
   Mbit/s path (known gap 55).
3. Later scope: kernel quota backstop (plan D3, known-gaps 63); panel
   redesign (Z-16); L2TP tunnel test for finding 106 (known-gaps 65).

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
