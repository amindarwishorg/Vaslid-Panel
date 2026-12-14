# Next actions (resume point, session 20 — v1.7.0 released)

Released: Panel/Agent/Relay **v1.7.0** (tag on 2d26690, rc.1 → stable, PR #21) and
Vaslid VPN **1.4.0** (same tree, signer f9d8b662…). State: docs/v1.7.0-plan.md
(X-01…X-31 and the owner's phone list), docs/test-evidence.md session 20, CHANGELOG
[1.7.0], docs/upgrade-1.7.0.md, known gaps 75–80. Test panel and all three nodes run
the official v1.7.0; the test panel's subscription domain is sub.hztest.vaslid.com.

Open, for the owner:
1. Phone list in docs/v1.7.0-plan.md with app 1.4.0 (private handover has the code):
   then OWNER VERIFIED / OWNER REPORTED for X-01…X-04.
2. Three ENIs on one EC2 (§21): needs `aws login --profile ebrahim-test`.
3. Real battery drain on a phone (NOT TESTED); Play publication (owner's).
4. Decide when to delete the test resources (cost in the private handover).

Open, engineering:
5. Known gap 80: intermittent IPsec download stall through the wg-hysteria2 tunnel.
6. IPsec traffic counters across rekey in the app (§27) on a phone.

Previous resume points: git history of this file.
