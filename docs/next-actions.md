# Next actions (resume point, 2026-12-12, session 17, after the v1.4.0 release)

Released: **v1.4.0** (stable, tag on main e4459ad, PR #11) with Vaslid VPN for Android **1.1.0**
assets (APK/AAB/helper source uploaded over a slow link: check `gh release view v1.4.0` lists all
seven Vaslid-VPN-* files). RCs rc.1…rc.5. Test environment (~/.vaslid-test/STATE.md) runs v1.4.0
(panel, Hetzner node, California node, relay); official smoke done (smoke-v140.txt).

Open at this point (all closed on 2026-12-12; kept for the record):
1. California main IP changed by the stop/start test (54.67.159.216 → 18.145.66.11): after the node is
   online again, run IP sync and check what the panel does with the main IP entry; fix if needed.
2. In-app update 1.1.0-rc.3 → 1.1.0 on the emulator (equal version codes: ordered by name).
3. Plan rows W-58, W-59 (release assets), W-60 (HANDOVER: ~/.vaslid-test/mk_handover_ca.sh v1.4.0 1.1.0),
   W-61 (final Persian report); docs/progress.md session 17 summary.
4. Cleanup: relay units vt-echo/vt-sink expire by themselves; keep the environment for the owner.
