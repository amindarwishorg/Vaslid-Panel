# Next actions (in order)

## v1.4.0 + Vaslid VPN 1.1.0 — in progress (branch dev/v1.4.0)

Plan and status per item: docs/v1.4.0-plan.md (W-01…W-63). State at the
end of session 13 (2026-12-05):
- Done: speed scope per user (W-10), kernel quota with measured ratio and
  soft hold (W-05 real on Xray/Hy2/WG, W-07 bound), WireGuard billing fix
  (F-140-01), quota matrix 20…1300 MiB (W-08 partly).
- Test environment: test node runs `v1.4.0-dev.195` with a debug drop-in
  `/etc/systemd/system/vaslid-agent.service.d/90-vt-kqdebug.conf`
  (VASLID_KQ_DEBUG=1: remove before the RC); previous binary at
  `vaslid-agent.devprev`. Test panel runs `v1.4.0-dev.196` (schema 14).
  Build on the hosts: `~/.vaslid-test/devdeploy.sh panel|node|ec2`.
  Quota tests: `~/.vaslid-test/os4.sh` / `overshoot3.sh` (user lease2).
- Temporary AWS SG rules `vt-observer-v140` (18080/tcp, 18054/udp) and the
  vt-echo unit on EC2: remove after the tests (W-62 re-verify).
- Next: W-08 rest (agent restart/crash mid-transfer, multi-node, IKEv2/L2TP
  real), W-09 lease review, W-11 multi-node speed, W-12…W-17, then the
  Android, GeoIP, UI and release items in plan order.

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
