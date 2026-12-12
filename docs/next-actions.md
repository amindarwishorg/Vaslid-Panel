# Next actions (resume point, 2026-12-12, session 17)

Environment rebuilt (owner deleted the old Hetzner test servers; AWS us-east-1/Virginia is now the
owner's PRODUCTION and out of scope, like eu-north-1 and the old account). New test environment
(private details: ~/.vaslid-test/STATE.md): Hetzner Panel/Node/Tunnel test servers (nbg1) + Floating IP,
AWS us-west-1 (North California) one EC2 with main IP + 2 EIPs; DNS paneltest, nodetest, tun,
fip1.hztest, node/ip1/ip2.californiatest. Helpers: vt (SSH, pinned keys; `va` refused), awsca
(us-west-1 only), cf.sh (allowlist without virginiatest), rel_run.sh (published installers), seed-v130.sh.

Done this session:
- Owner prompts recovered to ~/.vaslid-test/prompts/ (600): main-53.md, tunnel-50.md, final-mission.
- Test panel + 2 nodes installed from the PUBLISHED v1.3.0 (realistic v1.3.0 environment for the
  upgrade test): 10 synthetic users, 5 IPs (public main IPs, dedicated FIP own1, selected EIP1
  shared1/2, dedicated EIP2 ded1), 52 automatic cores/hosts, real usage generated (v130-traffic.txt).
- W-16 per-device VPN credentials (c22537e): unit, render, config API, agent and real-Xray e2e tests.
- W-11 shared upload bucket per user (9c854f9): unit + real-kernel test on the relay host.

Remaining, in order:
1. Pre-upgrade snapshot of the v1.3.0 test panel (users, usage, expiry, IPs, cores, hosts, sub hashes).
2. Docs for W-16/W-11 (plan rows, known gaps 1 and 66, app-api.md, CHANGELOG, upgrade-1.4.0.md).
3. CI green → tag v1.4.0-rc.2 (+ app 1.1.0-rc.2 assets) → official update-panel/update-node v1.3.0 → rc.2
   on the test panel/nodes; compare with the snapshot (W-56 from v1.3.0, owner's priority).
4. Relay install from the release (T-18) on Vaslid-Tunnel-Test, tunnel to a California IP (T-14/T-19).
5. Real tests on rc.2: W-11 (Xray+Hy2 upload, two nodes), W-16/W-17 revoke latency, W-14 (app +
   V2Box/Hiddify + third device), W-49..W-54, W-47/W-53 (emulator), installers on a temp server + arm64.
6. Stable v1.4.0 + app 1.1.0, smoke from GitHub assets, HANDOVER.md, final Persian report.
