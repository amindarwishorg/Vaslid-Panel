# Next actions (resume point, session 18, branch dev/v1.5.0)

Target: Panel/Agent/Relay **v1.5.0**, Vaslid VPN **1.2.0**. Owner's real-phone results (OWNER
REPORTED): APK install with Play Protect OK, V2Box OK, every protocol tried OK except IKEv2,
XAuth OK; IKEv2 via the relay doubtful (app and downloaded profiles); upload could be better.

Done (commit 12ed2a6):
- Test path: the Mac's VPN (NordVPN) drops zero-checksum UDP (proven with a raw-socket probe),
  so ESP-in-UDP never reached the emulator. Clean path = user-space UDP forwarder on the test
  panel host (`vt-udpfwd`, ports 500/4500, re-sends with checksums) + Mac DNS override
  (`dnsov.py`, emulator `-dns-server 127.0.0.1`). Panel host's test strongSwan is stopped while it runs.
- IKEv2 root causes fixed: (1) .sswan/.mobileconfig pinned the ACME placeholder cert;
  (2) decrypted tunnel packets inherited the tunnel mark (shaper ingress connmark) → no data
  through a WireGuard relay; (3) relay MTU/MSS for IPsec clients.
- Real (emulator, clean path): built-in IKEv2 direct CA main 20 MB up/down + UDP + DNS from
  18.145.66.11; lockdown on → still connects; helper IKEv2 via relay (mark fix hot-applied on the
  CA node: `iptables -t mangle -I PREROUTING 1 -i vt+ -m policy --dir in --pol ipsec -j MARK --set-mark 0`,
  remove after the v1.5.0 agent is installed) 1 MB up/down + UDP from 50.18.100.223.

Next: IPsec engine T-07 (hypothesis: xfrmi if_id S vs client policies if_id 0 → XfrmInNoPols);
app UI (server/protocol tabs, ping UI with ProbeDetail/ProbeIKE, refresh states, About from
panel); then speed/quota/devices/SS2022/battery/MTU; release.
