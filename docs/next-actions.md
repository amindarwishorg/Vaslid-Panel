# Next actions (in order)

1. Owner review of PR #1 (latest release candidate: v0.1.0-rc.6); on approval
   merge into `main` and tag the base version from `main` (proposed
   `v0.1.0-beta.1`, still a pre-release).
2. Real devices: Android (v2rayNG/Hiddify, WireGuard, strongSwan), Windows
   (L2TP/PPTP/IKEv2), macOS, IKEv2 PSK mode — only the owner's iPhone was
   tested (earlier environment).
3. Open limits (docs/known-gaps.md): overshoot without a speed limit is
   ~0.3–0.5 s of line rate per node; device limit reacts within one poll
   cycle (~4 s); IKEv2/XAuth/L2TP/PPTP re-login of a held user while a node's
   disk is full; Ubuntu 26.04; scale beyond 1000 users / 2 nodes.
4. External penetration test; per-key scopes for API keys.
5. After the merge, new features and UI changes on separate branches.
