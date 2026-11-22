# Next actions (in order)

1. Publish pre-release `v0.1.0-alpha.1` (tag push → release workflow) and
   validate the four published one-liners on the real servers:
   fresh panel install, node install via the panel command and via SSH from the
   panel, panel update, node update.
2. Hysteria2 per-user speed limit and client IPs: HTTP auth served by the agent.
3. Second node server → multi-node shared quota / device limit / SSH install.
4. Force the rollback paths of update-panel.sh / update-node.sh on a real server.
5. Real devices: iOS IKEv2 profile, Android (v2rayNG/Hiddify, WireGuard,
   strongSwan), Windows L2TP/PPTP.
6. Clash/sing-box subscription formats; IPv6 pools.
