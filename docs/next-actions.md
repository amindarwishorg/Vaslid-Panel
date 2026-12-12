# Next actions (resume point, session 18, branch dev/v1.5.0)

Target: Panel/Agent/Relay **v1.5.0**, Vaslid VPN **1.2.0**. State: docs/v1.5.0-plan.md
(traceability U-01…U-27), docs/test-evidence.md session 18, CHANGELOG [1.5.0],
docs/upgrade-1.5.0.md.

Done: every IKEv2 root cause fixed and verified on the real path; app 1.2.0 UI (tabs, ping,
refresh, About); external devices (schema 17); speed/quota/upgrade/relay-reboot measurements;
security review round F-150; app 1.2.0 built and signed (dist/android, same signer f9d8b662…).
The temporary PREROUTING mark rule on the CA node is gone (the v1.5.0 agent renders the rule).

Release steps (in order):
1. CI green on dev/v1.5.0 → PR to main → merge.
2. Tag `v1.5.0-rc.1` on main → release workflow → install the official rc assets on the test
   panel/nodes (`update-panel.sh` / `update-node.sh` with the pinned sha256) → smoke: login, a
   subscription, IKEv2 + one Xray endpoint in the app, tunnels active.
3. Tag `v1.5.0` → release workflow → attach `dist/android/*` (APK, AAB, SBOM, notices, signer,
   SHA256SUMS, IPsec helper source) → install the official assets on the test environment.
4. `~/.vaslid-test/mk_handover_v150.sh v1.5.0 1.2.0` (HANDOVER.md, mode 600, admin URL with
   the secret path).

Test-path notes: emulator DNS → Mac `dnsov.py` (tun.vaslid.com → test panel host) → `vt-udpfwd`
(500/4500 → relay). Retarget both to test a node directly. The relay's echo/sink units are
transient (restart after a reboot). Always-on is off on the AVD; strongSwan 2.7.0 installed there.
Not done: battery (§21), Iranian upload (§23), many-flow test, external penetration test.
