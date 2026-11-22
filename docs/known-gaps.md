# Known gaps and risks (honest list)

1. **No real-infrastructure validation yet (BLOCKED_EXTERNAL).** This session
   ran in a container without systemd, kernel modules or public DNS. Not yet
   exercised on real Ubuntu 24.04 servers: installers, `vaslid-panel setup`,
   Let's Encrypt issuance, WireGuard/strongSwan/xl2tpd/pptpd/Hysteria2
   daemons, the tc/iptables shaper, SSH install/update/migration, WARP
   registration, GeoIP lookups. Their configs are covered by rendering tests only.
2. **GitHub Actions has not run yet** — no workflow runs appeared after push
   (Actions may be disabled for the repository). No release exists yet.
3. **Hysteria2** is not compiled in this environment (its module uses replace
   directives; the release workflow builds it from the git tag). Its config
   format and `/traffic`/`/online`/`/kick` API use are unverified against a live binary.
4. **Xray device kick** blocks user+IP through a routing rule which requires
   an Xray restart (brief interruption for all users of that node).
5. **WireGuard first-sample loss**: a brand-new peer's first ≤10 s of traffic
   is not counted (baseline semantics that prevent double counting after
   agent restarts).
6. **L2TP + IPsec XAuth** on one node must share the PSK (IKEv1 limitation, enforced).
7. **IPv6** client pools are not configured (IPv4 NAT only).
8. **Speed limit for Xray** relies on fwmark + connmark + ingress policing;
   policing (drop based) is coarser than queueing.
9. **Single admin session store in SQLite**; no SSO.
10. **Subscription formats**: base64 links and Xray JSON; Clash/sing-box
    formats are not generated yet.
