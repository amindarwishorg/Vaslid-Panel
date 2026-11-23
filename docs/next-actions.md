# Next actions (in order)

1. Owner review of PR #1; on approval merge into `main` and tag the base
   version (proposed `v0.1.0-beta.1`) from `main`.
2. With the owner's approval, update the three main servers to the latest
   release (they run alpha.4 and lack the alpha.5–alpha.8 fixes).
3. Real devices: Android (v2rayNG/Hiddify, WireGuard, strongSwan), Windows
   (L2TP/PPTP/IKEv2), IKEv2 PSK mode.
4. After the merge, new features and the UI redesign on separate branches.
5. Demand-based cross-node speed limit; live shaped-outbound add (no xray
   restart when a speed limit is added); immediate PPP shaping.
6. Ubuntu 26.04 support; in-panel SSH migration on real servers; Clash /
   sing-box subscription formats; IPv6 client pools; load test.
