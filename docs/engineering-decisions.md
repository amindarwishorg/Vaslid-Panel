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

## Byte leases (shared quota) and demand-based shared speed limit (session 7)

**Problem.** Usage was enforced only by the panel after ingest: a node's 5 s
collection + the panel's 5 s poll + push/kick gave ~6 s average (≤ 11 s) of
traffic beyond the quota, and a node cut off from the panel enforced nothing.
The shared speed limit split the cap evenly, wasting the share of idle nodes.

**Policy channel.** After every poll cycle (all nodes polled in parallel,
every 5 s, or at once after an admin change) the panel computes a per-node
policy and sends it with `POST /v1/policy`:
- `byte_limits[uid]` — an **absolute ceiling in the node's own cumulative
  per-user byte counter** (raw bytes, journal epoch given). Idempotent: a
  retried or duplicated message cannot grant twice.
- `speed_mbps[uid]` — the user's current share of a shared (total) speed cap.
The node reports per-user `{cum, rate, held}` with its usage.

**Leases.** For a limited user with remaining quota R (charged bytes), each
node m holds an outstanding lease out_m = (ceiling_m − cum_m) × ratio_m.
Target share: R × w_n / Σw with w = recent rate × ratio + small idle weight,
boosted when the node reports the user as held (blocked by its lease). A
node's new lease is capped by R − Σ_{m≠n} out_m using the *confirmed*
(successfully pushed) leases of the other nodes, so Σ out ≤ R always holds;
decreases take effect at once, increases at most one cycle later.

**Enforcement on the node.** The agent keeps cum per user in its journal
(same atomic write as the usage batch) and holds a user locally — removed
from every data plane and its sessions killed — the moment cum ≥ ceiling.
Between collections the agent's **lease watch** reads the not-yet-collected
counters of Xray, Hysteria2 and WireGuard without resetting them (no journal
write) — every 500 ms, every 250 ms while a user is within ~3 s of its
ceiling at the rate seen between two reads — and holds the user at once
when cum + uncollected ≥ ceiling. A hold first closes the user's
connections (measured 22–54 ms), then removes the user from every data
plane (full apply 300–760 ms) and closes again whatever reconnected.
IKEv2/XAuth/L2TP/PPTP are checked by the 5 s and rate-based (1 s near the
ceiling) collections. Without a panel the ceilings stay: a node can never
exceed what it was granted. Restarts keep cum/ceilings (journal).
Bound: overshoot ≈ Σ over nodes of rate × (0.25–0.5 s + ~0.05 s) at the
final cut. Measured on 2 real nodes (session 7): +0.24 MiB at 5 Mbit/s,
+3.3 MiB at 20, +4.7 MiB at 100, +38 MiB at 500 Mbit/s per node, and
+46…148 MiB with no speed limit (~1–1.2 Gbit/s per node). Trade-off: a
shorter watch interval costs one `xray api` process per read.

**Shared speed.** For a user with a total cap L: a node whose measured rate
is ≥ 85 % of its share is saturated and asks for L; an unsaturated node asks
for 1.25 × its rate (min floor = max(0.5 Mbit/s, 5 % of L)). Max-min fair
water-filling gives the shares; increases are capped by L − Σ confirmed
shares of the other nodes, so the confirmed total never exceeds L. A node
without a share (new session) uses the floor until the next cycle (≤ 5 s);
a node that loses the panel keeps its last share.

## Fail-closed enforcement without a writable disk (session 7, round 2)

A user that may not connect (held by its byte lease, kicked, disabled,
expired, deleted) must stay out even when the node cannot write files —
the state of a full disk, of a charon restart that reloads a stale file, or
of a self-heal. Every data plane has an enforcement path that needs no file:

| Plane | Admission / removal without disk |
|---|---|
| Xray | live API `rmu` of clients the desired state no longer has; the drift heal never restarts xray from a config that could not be written; a repeated removal ("not found") is success |
| WireGuard | `wg set <iface> peer <key> remove` |
| Hysteria2 | login through the agent (in-memory decision) |
| IKEv2 / XAuth | the agent removes from charon's memory (VICI `unload-shared`) every `eap-u<id>` / `xauth-u<id>` secret not allowed by the state being applied — after every credential load and whenever the VICI connection comes back (charon restart); EAP and XAuth secrets are one type in charon, so both go; SAs of held users or devices over the limit are terminated on the up event |
| L2TP / PPTP | the `ip-up` hook asks the agent and ends the session unless the answer is "ok"; no answer (agent down) is a refusal |
| all of the above | every collection ends any remaining session of a held user |

The price of fail-closed: while the agent restarts, new Hysteria2 and
L2TP/PPTP logins are refused (established sessions continue).

## Device leases (session 7, round 2)

The panel pushes per node, for every user with a device limit, the limit and
the device identities active on the other nodes. The node admits a new
device only while the union of its own devices (live sessions plus
admissions not yet collected), the other nodes' devices and the new one
stays within the limit. One identity everywhere (`contract.DeviceIdentity`):
a client's source IP, a PPP session (only while live, so a reconnect is not a
second device). Enforcement points: Hysteria2 login, PPP `ip-up`, IKE up
event, Xray online IPs read in-process every 0.5 s. The panel's
`DevicePlan` stays as the fallback for two new devices on two nodes within
one poll cycle. Without the panel: the limit stays, the other nodes'
devices are trusted for 2 minutes, then only local devices count.

## Byte-lease watch latency and shaping (session 7, round 2)

The overshoot of a lease is the user's rate times the time between two
counter reads plus the cut. The watch reads every 100 ms; xray's counters
come from its StatsService over gRPC (unencrypted HTTP/2 on loopback, two
hand-encoded protobuf messages, no dependency) instead of a process per
read; WireGuard every 500 ms (100 ms near a ceiling). A "soft landing"
(throttling the user near its ceiling) was rejected for xray: routing is
per connection, so a new throttle would not apply to an ongoing download.

Xray users' download is shaped on an IFB device (ingress redirect, HTB +
fq_codel) instead of policed: a policer drops bursts and TCP backs off far
below the limit on long paths; a queue keeps the rate. Policing remains the
fallback without the ifb module and for client uploads.

## Lease accounting across nodes and cut-off order (rc.13/rc.14)

- **A lowered lease never frees bytes already spent.** The panel computes a
  node's lease from the counter of its last poll; at high rates the node has
  counted more by the time the push arrives. The agent therefore collects at
  once when a ceiling is lowered or set and answers with its counter when
  that is above the new ceiling; the panel records `max(ceiling, counted)`.
  The alternative (a two-phase "revoke, then grant" with an extra round trip
  per user) was rejected: one more round trip per cycle and no gain over an
  answer the agent can give in the same call.
- **Cut first, collect after.** A hit of the 100 ms watch holds the user at
  once from the uncollected counters (pre-hold, valid until the next
  collection, which then decides); the full collection takes 100–200 ms at
  line rate on a loaded node.
- **The sockets to close come from xray itself**, read before the user leaves
  the inbound (`GetAllOnlineUsers` once, `GetStatsOnlineIpList` only for
  online users), not from the last collection's sessions: a connection newer
  than that collection was otherwise left running.
- **Revocation does not depend on the panel's kick.** The agent closes open
  xray connections of users removed by a new state at the apply, and every
  collection ends remaining sessions of users the node no longer serves. The
  panel kicks only users it saw connected (parallel per node); a bulk delete
  of thousands of users no longer means thousands of calls per node.
- **No early hold.** Holding before the ceiling (cum + pending + rate × read
  interval) would remove most of the remaining overshoot at the cost of
  denying bytes the user paid for; it was not adopted. The overshoot is
  reported as measured instead (known-gaps item 4).

## v1.2.0: every IP independent, endpoint egress, one core per IP

**ED-11 The main IP is a pool entity.** Every IPv4 of a node, the main one
included, has an ownership mode (available, dedicated, selected, public,
disabled) separate from its operational status. The main address also
carries the management plane (agent API, SSH, ACME on port 80); the agent
never filters those, so restricting the main IP only removes users from the
cores on it. Alternative rejected: keeping the main IP always public (the
v1.1.0 limitation the owner asked to remove).

**ED-12 Egress by endpoint.** A session leaves from the IP it connected to
(Xray per-inbound `sendThrough`, SNAT per tunnel source for IPsec/L2TP/
WireGuard, one Hysteria2 process per core bound to its IP). This is what lets one user own
several IPs and use shared and public IPs at the same time. Nodes that had
dedicated owners keep the v1.1.0 owner-egress model after the upgrade
(`nodes.owner_egress`) until the admin switches them: changing how existing
customers leave the node is an operator decision, not an upgrade side
effect.

**ED-13 One core per node + IP + protocol + variant.** IKEv2, XAuth and
L2TP become separate strongSwan connections bound with `local_addrs`, each
with its own identity, certificate and PSK; L2TP runs one xl2tpd per IP.
IKEv1 main mode selects the PSK by address before any identity is known, so
XAuth and L2TP on the same IP must share it (enforced by the panel);
different IPs are independent. charon's EAP secrets are global: an IKEv2
user of another IP can finish EAP on a foreign connection, so the agent
terminates such IKE SAs on the up event (measured 20–60 ms, no traffic
mapped). The split of old shared cores is a SQL data migration (0012) so it
runs exactly once, inside the schema transaction, keeping host ids.

**ED-14 Old agents get a compatible state, fail-closed.** A node without
the `ip-cores` feature receives the v1.1.0 shape (one IPsec connection per
kind with the union of users, main IP outside the pool). Modes only the new
model can serve are refused by the API for such nodes; when they already
exist (agent rolled back), the main IP's mode still limits the node-wide
cores and the union (security review 96). Dropping such users entirely was
rejected: it would cut customers who keep a valid path.

**ED-15 Targeted revocation measured with server pacing.** Removing a user
from an IP ends only the sessions on that IP's cores (Xray per-inbound
`ss -K` from the access log, IPsec SA/xl2tpd per core, Hysteria2 per core).
The measurement uses an observer that paces its sending (`/bytes?rate=`):
a client-side limit lets megabytes queue in the server's socket buffer and
measures that backlog, not the revocation (the v1.1.0 figure of 6.5 s was
mostly that; v1.2.0 measures 0.30 s).

**ED-16 No cloud credentials in the panel.** IP sync uses instance metadata
(AWS IMDSv2) and the node's own interfaces; the wizard prints the provider
firewall ports and ready `aws`/`hcloud` commands with placeholders instead
of holding AWS or Hetzner tokens. Users keep their VPN whatever happens to
cloud credentials.

**ED-17 PPTP removed.** MS-CHAPv2/MPPE is broken; the migration deletes
PPTP cores and hosts (usage history kept, audit entry) and the node updater
removes only a Vaslid-managed pptpd.

## v1.3.0: Xray versions (2026-12-04)

- **App engine: Xray-core v26.11.9** (commit 676eaf66, pseudo-version
  `v1.260327.1-0.20261109052709-676eaf66f8f0`: the release tags are not
  valid Go module versions), gRPC 1.85, websocket fix: `govulncheck` of the
  engine is clean. Consequences handled: Xray ≥ 26.11 refuses unencrypted
  VLESS/Trojan to public addresses (the panel marks those endpoints
  `plain_unencrypted` for the app); `freedom.domainStrategy` replaced by
  `targetStrategy`.
- **Nodes: Xray-core v26.3.27 + dependency pins** (release build script,
  `XRAY_DEP_PINS`, Hysteria v2.14.0 with `HYSTERIA_DEP_PINS`). A node
  Xray upgrade changes server behaviour (private targets blocked by
  default on proxy inbounds, deprecations) and needs a full real protocol
  regression; the dependency pins close the server-side DoS issues (gRPC
  panic and HTTP/2 memory exhaustion) without that risk. Remaining:
  GO-2026-6651 (known gaps 60).
- Client/server compatibility (app 26.11.9 ⇄ node 26.3.27) is checked on
  real nodes from the emulator (test evidence session 12).

## v1.4.0: kernel quota (D3/E2)

**What it is.** An nftables table `inet vaslid_quota` with one named quota
object per leased user and maps from every plane to it: Xray outbounds by
socket mark (`0x10000000|uid`, replies by conntrack mark), WireGuard and
IKEv2 by tunnel address (forward chain), L2TP/PPTP by `ppp` interface,
Hysteria2 by client address and port. The quota object drops the user's
packets once its threshold is passed; it counts in the kernel, per packet,
independently of the engines' counters and of the agent's read interval.
Thresholds are moved over netlink (`google/nftables`, the counter is kept).
Off (and the engine lease alone enforces, as before) when `nft` is missing.

**Threshold.** `used(kernel) + allowed × ratio × 1.02 + 256 KiB`, where
`allowed` = lease ceiling − engine counter (collected + pending, read
consistently under the collection lock) and `ratio` the user's measured
kernel/engine bytes since its first move (bounded to [0.8, 1.5]: XAuth
measures ~0.98 and WireGuard ~0.92, and a floor of 1 let the engine pass
the lease by the difference; 1.05, or 1.15
for Hysteria2, before a measurement; 1.0 for a user only on IKEv2, XAuth,
L2TP or PPTP on the node, whose engine counters count the same inner packets
as the kernel — those planes are not peeked by the lease watch, so a burst
inside one collection interval meets the first threshold alone). With the ratio at least 1 and the 2 %
margin plus slack the kernel never passes the threshold before the engine's
ceiling: **the lease alone decides when a user is cut; the kernel only
bounds the overshoot.** (With a measured ratio below 1 the kernel may stall a
user just before the ceiling: a pause until the next collection re-arms the
threshold from the exact engine total, never a cut. Moves keep the kernel
counter that goes with the engine total they use — the anchor — so a move
between two collections of an IPsec/PPP user cannot hand a running burst out
again.) Thresholds are moved after each collection, on every
watch read once the allowance fell below 3/4 of the last move, on lease
changes and every 30 s. A spent allowance never moves a threshold up.

**Bound (W-07).** overshoot ≤ in-flight buffer + 2 % × last allowance +
256 KiB, where the in-flight buffer is the data already accepted by the
kernel into the proxy's sockets before the drop (download: the destination
socket's receive queue; upload: what the proxy already read from the client
into its send queue). It is not recallable by a packet filter; measured
(single TCP stream, Hetzner → AWS Stockholm): ≤ 7 MiB at a 500 Mbit/s user
limit, ≤ 14 MiB at ~1 Gbit/s unlimited, ≤ 2 MiB for quotas ≤ 100 MiB
(test-evidence, session 13). Before (engine + lease watch only, rc.8):
≤ 30 MiB.

**Soft hold.** With the kernel quota in front of the user, an exhausted
lease first stalls the user (connections stay open) and the user is
reported held, so the panel moves the rest of the quota to this node at
once; the user is taken out (removed, connections closed) only after 3 s
without a raise. A lease that ends before the quota no longer cuts the
connection.

## v1.4.0: what is counted per plane

| Plane | Counted bytes |
|---|---|
| Xray (all transports) | proxied payload, both directions (Xray user stats) |
| Hysteria2 | proxied payload (Hysteria2 traffic API) |
| WireGuard | encrypted tunnel bytes (peer counters): ~6–10 % above payload for bulk TCP |
| IKEv2 / IPsec | inner IP packets of the SA (ESP counters) |
| L2TP / PPTP | inner IP packets on the ppp interface |

WireGuard bytes of a peer removed between two collections (hold, kick,
apply) are captured right before the removal and charged at the next
collection (v1.4.0; before, they were lost).
