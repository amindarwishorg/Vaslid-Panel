# Next actions (in order)

1. Owner review of PR #1 (latest release candidate: **v0.1.0-rc.15**); on
   approval merge into `main` and tag the base version from `main` (proposed
   `v0.1.0-beta.1`, still a pre-release). Do not merge without that approval.
2. PPP admission before the interface comes up (`ip-pre-up` instead of
   `ip-up`): closes the ~ms window in which a refused L2TP/PPTP session can
   pass a few hundred KB (known gaps 1c).
3. Real devices: Android (v2rayNG/Hiddify, WireGuard, strongSwan), Windows
   (L2TP/PPTP/IKEv2), macOS, IKEv2 PSK mode — only the owner's iPhone was
   tested (earlier environment). Everything else was tested with Linux
   clients on the panel host (tests/real/panel-host).
4. Open limits (docs/known-gaps.md): quota overshoot is never zero (max
   +23 MiB unlimited without load, +72 MiB unlimited under 5000-user load);
   kicks per source IP; Ubuntu 26.04; scale beyond 5000 users / 2 nodes.
5. External penetration test (the security review is the project's own);
   per-key scopes for API keys.
6. After the merge, new features and UI changes on separate branches.
