# Next actions (in order)

## v1.1.0 (branch `dev/v1.1.0`, resume point — keep updated)

Done (commits d86b84d, 6f2e7a3): schema 0010 (IP access dedicated/selected/
public, `node_ip_users`, sync columns, `cores.auto_key`); store
`SetNodeIPAccess`, `SyncNodeIPs`, `BulkHostAccess`, user `create_group`;
agent feature `ip-access` (sessionEgress: ingress = egress for shared IPs,
per-address L2TP for shared IPs, Xray `InboundEgress`, WireGuard bound to a
shared IP, Hetzner metadata detection); panel IPView (MayUse/FilterHosts/
poolSpec for access modes, main IP never sent to agents); API sync/bulk/
access/wizard (`/provision` job); UI IPPool (sync, access, filters, bulk,
wizard), Hosts bulk access, Cores IP binding for every protocol, UserForm
"create group". Go tests, 10 web tests and 53 Playwright tests green.

Next (in order): real tests on AWS eu-north-1 + Hetzner test servers with an
rc build (selected/public isolation matrix, sync, wizard, every protocol),
overshoot at 20/100/500/unlimited Mbps, staged load on bigger instances,
mobile profiles (iOS on-demand, Android always-on guide), device management,
release security (tag ruleset), docs, release v1.1.0.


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
