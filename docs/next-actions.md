# Next actions (in order)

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
