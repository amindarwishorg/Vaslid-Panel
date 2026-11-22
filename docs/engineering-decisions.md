# Engineering decisions

## ED-1 Language: Go for panel and agent
The request asked for "the best, most secure, lightest" language. Evaluated:
Go, Rust, Node.js, Python, PHP.
- **Security**: memory safe; standard library has audited TLS 1.3, X.509,
  AES-GCM, HMAC; `golang.org/x/crypto` for Argon2id, SSH and ACME.
- **Weight / deployment**: one static binary per component (panel ≈ 22 MB with
  the UI embedded, agent ≈ 12 MB), no runtime to install — this is what makes a
  one-command installer reliable on a fresh Ubuntu 24.04.
- **Ecosystem fit**: Xray-core, Hysteria2 and WireGuard tooling are Go; our
  end-to-end tests build Xray from its Go module.
- Rust would be equally safe and lighter at runtime but slower to evolve and
  without the shared ecosystem. Node/Python/PHP need runtimes and are heavier.

## ED-2 UI: Vue 3 + Vite, no UI framework
~110 KB gzipped total, lazy loaded per page, RTL first. Persian is the source
text; English is a lookup table (`web/src/lib/i18n.js`). Hash routing lets the
SPA live under a secret admin path.

## ED-3 Database: SQLite (WAL) instead of PostgreSQL/MySQL
The panel is a single-host control plane. SQLite removes an external service
from the installer, gives a single consistent backup file (`VACUUM INTO`) and
handles the write rate (one usage transaction per node every 5 s). Pure-Go
driver (modernc.org/sqlite), no CGO.

## ED-4 Exactly-once accounting
At-least-once delivery + idempotent apply: batches carry `(epoch, seq)`; the
panel stores applied seqs in `usage_batches` and the highest seq per node in
the same transaction as the counters. Acks are epoch scoped so a recreated
journal is never truncated by a stale ack.

## ED-5 Device identity per protocol (honest limits)
| Protocol | What identifies a "device" | Limit |
|---|---|---|
| WireGuard | the peer key (one key = one device) | a key copied to two phones is one "device"; it cannot be split |
| IKEv2 / IPsec | IKE SA (each connection) | reliable per connection |
| L2TP / PPTP | PPP session | reliable per connection |
| Hysteria2 | connection count per user from the stats API | no stable device id |
| Xray | source IP of online connections (Xray online-IP stats) | users behind one NAT look like one device; one phone switching networks looks like two for a few minutes |
| Subscription | HWID header (Happ/v2RayTun etc.) or User-Agent+IP | opening a URL is not proof of a device |
Kicking: PPP → kill pppd; IKE → `swanctl --terminate`; Hysteria → `/kick`;
WireGuard → peer removed for 10 minutes; Xray → routing rule blocks that
user+source IP for 10 minutes (requires an Xray restart).

## ED-6 Speed limit in the data plane
Linux tc/iptables on the node: WireGuard and PPP by client address/interface
(HTB egress + ingress policing); IKEv2/XAuth by virtual IP (fwmark + HTB,
hashlimit for upload); Xray by routing each limited user to a freedom outbound
with `sockopt.mark`, HTB on egress and connmark-restored policing on ingress.
Hysteria2 cannot shape per user server-side; its core "rate cap" applies per
client connection.

## ED-7 IKEv2 authentication modes
"Certificate + username/password" = server certificate + EAP-MSCHAPv2 (works
natively on iOS/macOS/Windows/Android strongSwan). "PSK" = server
authenticated by PSK + EAP-MSCHAPv2 users (no per-user PSK, so usage is still
per user). L2TP and IPsec-XAuth on the same node must share one PSK because
IKEv1 main mode selects the PSK before the peer identity is known — the panel
rejects conflicting activations with this explanation.

## ED-8 Combinations rejected by design
- WebSocket + REALITY: REALITY needs raw TCP / gRPC framing.
- VMess + REALITY: REALITY is defined for VLESS/Trojan; clients do not support
  VMess+REALITY share links.
- Shadowsocks: raw TCP+UDP, no TLS (Xray).
- Two IKEv2 (or two L2TP/IPsec/PPTP) cores on one node: they share UDP 500/4500
  (or 1701/1723) in one daemon.

## ED-8b Self-signed TLS → certificate pinning
Xray 26 removed `allowInsecure` (found by our real e2e test). For "self-signed"
TLS inbounds the panel generates the certificate and puts its SHA-256 into
links (`pcs=`, `pinnedPeerCertSha256`); `allowInsecure=1` is kept only for old
clients. Hysteria2 uses `pinSHA256` the same way.

## ED-9 Supply chain
Installers are release assets with the sha256 of the bundles embedded; the
commands shown in the release notes and in the panel pin the sha256 of the
installer itself. Xray and Hysteria2 are compiled in the release workflow from
pinned upstream versions. Geo data comes from Loyalsoldier/v2ray-rules-dat and is
verified against the upstream sha256 files at build time.

## ED-10 Interpretation notes
- "گزارش اتصال اپ اندروید" is implemented as the connection report: every
  subscription fetch (client app, platform, IP, result) and recent data-plane
  sessions are shown in the user's Links popup.
- "ping" of hosts: TCP connect latency from the panel to the host port; for
  UDP-only protocols the node's agent port is used as the reference.
- Usernames inside the data plane are `u<ID>` (stable across renames and link
  resets) so accounting never splits.
