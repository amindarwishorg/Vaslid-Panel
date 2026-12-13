# IP Pool — dedicated user IPs (v1.0.1, extended in v1.0.2)

A node can have several public IPv4 addresses. Each address can be given to
**one user**: that user's VPN traffic on the node leaves the internet from
that address on every protocol, and nobody else's traffic does. Nodes with a
single address keep working exactly as before; the pool is optional.

Persian summary: هر نود می‌تواند چند IP عمومی داشته باشد و هر IP فقط به یک
کاربر اختصاص داده می‌شود؛ ترافیک اینترنت آن کاربر روی همه پروتکل‌ها فقط از
همان IP خارج می‌شود و ترافیک هیچ کاربر دیگری از آن خارج نمی‌شود. در صورت هر
خرابی، سیستم به‌جای خروج از IP دیگر، ترافیک را قطع می‌کند (Fail-Closed).

## 1. Model

```
node ──< node_ips (public_ip ⇄ local_ip, owner_user_id?, status, domain, provider ids)
core ── core_nodes(core, node, ip_id?)   a core can be bound to one IP per node
host ── ip_id?                           automatic hosts of a dedicated IP
ip_events                                history of every pool operation
```

- **One owner per IP** (a column), **one dedicated IP per user per node**
  (unique index), assignment by a conditional `UPDATE … WHERE status IN
  ('available','reserved') AND owner_user_id IS NULL` inside a transaction:
  two concurrent assignments of one IP cannot both succeed (tested with 8).
- **Statuses:** `available` · `reserved` · `assigned` · `provisioning` ·
  `releasing` · `error` · `disabled`.
- **Release:** `assigned → releasing`, the node's desired revision is bumped
  and recorded; the IP becomes `available` only after the node has applied
  that revision (the old owner is gone from the node, its sessions closed).
  It cannot be assigned again before that.
- **User deleted:** its IPs are released (they stay in the pool). Releasing
  in Vaslid never releases the cloud address (e.g. the AWS Elastic IP).
- **Error:** the agent reports whether each local address is configured; a
  missing address puts an assigned IP in `error` and its owner is held off
  the node until it is back (then `assigned` again automatically).

## 2. What the node enforces (agent)

| Protocol | Owner's egress | Others on the owner's address |
|---|---|---|
| Xray (VLESS/VMess/Trojan/SS, all transports) | per-user outbound with `sendThrough` = owner's local IP (IPv4), before admin routes (block rules still apply) | a core bound to an IP listens only there and serves only its owner; dialing a dedicated address on another port is dropped |
| Hysteria2 | only cores **bound** to the owner's IP serve the owner (listen + outbound `bindIPv4`); a shared Hysteria2 core has one outbound for all users, so owners are never served by it | bound core serves only the owner |
| WireGuard | SNAT of the owner's fixed peer address | a bound core's port is accepted only on its address |
| IKEv2, IPsec XAuth | SNAT of the session's virtual IP, mapped when the session comes up | an SA that dialed another owner's address is not mapped (no traffic) and terminated |
| PPTP | SNAT of the session address, mapped in `ip-pre-up` before the interface carries traffic | session refused (the dialed address is read from `pptpctrl`'s TCP 1723 socket) |
| L2TP/IPsec | v1.0.2: one `xl2tpd` per dedicated address (`vaslid-xl2tpd@<slot>`, bound to it, own /26 of 10.71.0.0/16); the owner dials its own IP and leaves from it (the shared xl2tpd moves to the main address) | only the owner is admitted on its address's daemon; nodes with an older agent serve L2TP on the main address only (their per-IP L2TP hosts are hidden) |

Fail-closed rules (all verified on a real EC2 node, see test-evidence.md):

- While a pool is active, IPsec/PPP client addresses the agent has not
  mapped yet are dropped (`VASLID-POOL`); owners of an inactive IP (disabled,
  error, agent without the feature) are dropped and removed from every core.
- A dedicated tunnel address never takes the shared NAT: if its own SNAT
  rule is missing it leaves un-NATed and is dropped upstream (measured: no
  traffic, never the shared address). The agent checks the pool chains every
  minute and re-applies them (measured: 52 s).
- Shared users on a pool node are SNATed to the node's **main source
  address**, never MASQUERADE: MASQUERADE takes the interface's first
  address, which on EC2 (cloud-init) can be a dedicated secondary IP — a
  shared WireGuard user left from another user's IP before this fix.
- The main address of a node is never dedicated (warning, owner held off).
- A node whose agent does not announce the `ippool` feature never gets a
  dedicated owner (an older agent would ignore the pool).
- No dedicated IPv6: owners' outbounds are IPv4-only; tunnels carry no IPv6.
- Proxied/tunnelled users cannot reach the instance metadata service
  (169.254.0.0/16), the node itself or private ranges (tested via WireGuard
  and Xray: no answer). The test instance uses IMDSv2 with hop limit 1.

### v1.0.2 additions

- **Several network interfaces**: a dedicated address on another interface
  than the default route (AWS: a second ENI once the first one's IPv4
  limit is reached; t4g.small/t3.small hold 4 per ENI) gets its own routing
  table (`2000+ifindex`), a `from <address>` rule for the node's own
  traffic (Xray `sendThrough`, Hysteria2) and a routing mark (mangle
  `VASLID-ROUTE`) for tunnelled owners, whose SNAT then leaves through that
  interface. Verified on AWS (ip4 on ens6): every protocol from its IP.
- **Same port on the dedicated IP and the shared address** (Xray,
  Hysteria2): when a bound core uses a port that a shared core also uses,
  the agent makes the shared listener bind the main address only (agent
  feature `shared-main-listen`; older agents keep the port conflict check).
  WireGuard's kernel socket always takes every address, so WireGuard ports
  stay unique per node.
- **Rollback guard**: `/usr/local/lib/vaslid/agent-guard.sh` runs before
  every agent start (systemd drop-in), so also before an older agent after a
  rollback. For an agent without the IP pool (v1.0.0) it removes the newer
  agent's pool chains, SNATs every VPN client pool (and anything from a
  dedicated address) to the main address and closes the dedicated addresses
  to new connections; for v1.0.1 it stops the per-IP L2TP daemons. The panel
  holds owners off a node whose agent lacks the pool and keeps the
  ownership; when a v1.0.2 agent starts again the guard removes itself and
  the pool is restored (tested with traffic, including a reboot on v1.0.0).

## 3. Panel workflow

1. Node page → **IP Pool** → *Detect node IPs*: local addresses; on AWS the
   agent reads the associated public IP of each private address from IMDSv2
   (no AWS credentials anywhere). Or *Register IP* by hand
   (public ⇄ local, provider, domain, AWS ids).
2. Cores → activate a core on the node and pick the node's IP in
   **IP ورودی و خروجی** (Xray, Hysteria2, WireGuard can be bound; the same
   port on different IPs is allowed). IPsec/PPP daemons are shared per node.
3. Hosts are created automatically (one per inbound/core and, for
   IKEv2/XAuth/PPTP, one per pool IP) — **Ungrouped**: nobody can use them
   until you make them Public or assign groups. Hosts of a dedicated IP are
   shown only to that IP's owner, whatever the groups say.
4. IP Pool → **Assign to user**. From then on every protocol of that user on
   the node leaves from that IP. **Release** returns it to the pool after the
   node confirmed; **Disable** holds the owner off (keeps the ownership).

## 4. AWS EC2 (Elastic IP ⇄ secondary private IP)

Step by step (fa/en), including a new ENI and a Hetzner Floating IP: `docs/add-ip-guide.md`.

On EC2 a public Elastic IP is not on the instance: it is associated with a
private IP of an ENI. Per address:

```bash
# all commands in the instance's region; check the instance id first
aws ec2 assign-private-ip-addresses --network-interface-id eni-… --secondary-private-ip-address-count 1
aws ec2 allocate-address --domain vpc --tag-specifications 'ResourceType=elastic-ip,Tags=[{Key=Name,Value=vaslid-ip}]'
aws ec2 associate-address --allocation-id eipalloc-… --network-interface-id eni-… \
    --private-ip-address 172.31.x.y --no-allow-reassociation
```

`--no-allow-reassociation` makes AWS refuse to move an Elastic IP that is
associated elsewhere. Ubuntu's cloud-init configures secondary private IPs
at boot; the agent also adds a missing pool address to the main interface
(and removes the ones it added when they leave the pool). Then *Detect node
IPs* in the panel. The security group must allow the cores' ports and TCP 80
(Let's Encrypt HTTP-01 for the IPs' domains).

**Stop/start and the main IP (measured, v1.4.0 test, us-west-1).** The
instance's own public IP (auto-assigned, not an Elastic IP) is released when
the instance is stopped. While Elastic IPs are associated with the primary
network interface, AWS does **not** assign a new one at start: the node then
has only its Elastic IPs, the main IP's hosts stop working and a DNS name
that pointed to it now points to an address you no longer own (another
customer may get it). Prefer a reboot (keeps the IP) over stop/start. If a
stop/start is needed and the main IP must stay a separate address: give it
an Elastic IP of its own, or recover as tested: disassociate the Elastic
IPs, stop, start (a new auto IP is assigned), associate the Elastic IPs with
their secondary private IPs again, **update** (do not delete: resolvers then
cache the missing name for up to the zone's negative TTL, 30 min here) the
DNS record of the node and the main IP's hosts, wait until the node is
online and run *Detect node IPs*. Since v1.4.1 *Detect node IPs* follows the node's
new main address in the pool (before, it only reported a mismatch and kept
the released one); an automatic location is looked up again, a manual one
kept, and a main IP with an owner or selected users gets a visible note.

**Capacity** is not fixed in the code. It depends on: the account's Elastic
IP quota (`aws service-quotas get-service-quota --service-code ec2 --quota-code L-0263D0A3`),
IPv4 addresses per ENI and ENIs per instance type
(`aws ec2 describe-instance-types --instance-types c7i-flex.large`), free
addresses in the subnet, and node resources. More IPs: raise the quota or
change the instance type, add the addresses, *Detect*, assign — existing
users are not interrupted (Xray per-user outbounds change live).

Cost (eu-north-1, Dec 2026, check current prices): every public IPv4 costs
about $0.005/h (≈ $3.6/month), also when attached; the test instance
c7i-flex.large is ~$0.09/h on demand.

## 5. Other providers

The pool is provider-agnostic: register `public ⇄ local` by hand.
- **Hetzner** additional/floating IPs are routed to the server: the public
  address is the local one (leave *local* empty); the agent adds it to the
  main interface if missing (`/32`).
- **Routed subnets** and other providers: register each address with the
  local address the kernel must use. Do not assume AWS-style NAT.

## 6. Cloud credentials

The panel and the nodes never need cloud credentials: discovery uses the
instance metadata service; allocating/associating addresses is done by the
admin (console/CLI). A future automatic cloud integration must use short-lived
role credentials with the minimum permissions (`ec2:DescribeAddresses`,
`ec2:AllocateAddress`, `ec2:AssociateAddress`, `ec2:DisassociateAddress`,
`ec2:AssignPrivateIpAddresses`, `ec2:UnassignPrivateIpAddresses`,
`ec2:DescribeNetworkInterfaces`, restricted by tag), never root keys; an
expired credential must never affect running VPN users.

### 6.1 v1.3.0: Hetzner Cloud token (optional, read only)

*Settings → Security → Hetzner Cloud token* (owner only). Create the token
in the Hetzner Cloud Console (*Security → API tokens*) with **Read**
permission; the console is the only place tokens are created. The panel:

- checks the token with `GET /locations` (reads no project resource) and
  stores it sealed; it is never returned by the API or shown again;
- during *Discover* / *Sync* of a node whose agent reports a Hetzner server
  id (metadata service), reads only `GET /servers/<id>` and
  `GET /floating_ips/<id>` for the Floating IPs assigned to that server —
  never a project-wide list, never a write call;
- lists Floating IPs assigned at Hetzner but missing on the OS as
  *(not configured)*: *Add* registers them as kind *floating* and the agent
  brings them up on the main interface;
- after *Sync*, names pool Floating IPs that Hetzner no longer reports on
  this server (moved to another server or unassigned).

Without a token everything works as before (metadata discovery only). A
revoked or expired token only disables this extra information; running
users are never affected.

## 7. Backup, restore, migration

The pool (addresses, owners, events, core bindings) is in the panel
database and in every backup. A restore brings back the same owners; a
released IP restored as `releasing` completes again after the node applies.
Restoring never touches cloud resources. Migration 0007 creates the tables
(no data change for nodes without a pool).

## 8. Troubleshooting

- IP in `error`: the local address is not on the node (`ip -4 addr`); the
  agent adds it on the next apply if it can; check the ENI assignment.
- Owner cannot connect: IP disabled/error, or the node's agent is older than
  v1.0.1 (IP Pool shows *not supported*).
- TLS configs of an IP fail: its domain must be an A record (DNS only) to
  the public IP and TCP 80 open; Hosts → *Check connection* shows the
  certificate and DNS result.
- Verify egress: from a client, `curl` an echo service through the VPN and
  compare with the IP Pool table (tests/real/echo is the observer used in the
  release tests).

## 9. v1.1.0: access modes, IP sync, automatic cores

Persian summary: در v1.1.0 هر IP یک موجودیت مستقل با سه حالت دسترسی است:
«اختصاصی» (یک کاربر، مثل قبل)، «اشتراکی برای کاربران منتخب» (مجموعه‌ای از
کاربران) و «عمومی» (همه کاربران مجاز به‌جز صاحبان IP اختصاصی همان نود). در حالت
اشتراکی/عمومی هر کس از طریق همان IP وصل شود از همان IP خارج می‌شود. IP اصلی نود
همیشه عمومی است. «همگام‌سازی IPهای نود» همه آدرس‌ها را از نود می‌خواند و
«ایجاد خودکار Coreها» برای هر IP هسته و هاست می‌سازد.

### 9.1 Model

```
node_ips.access        dedicated | selected | public   (independent of status)
node_ips.status        available | reserved | assigned | releasing | error | disabled
node_ip_users(ip,user) the users of a selected IP (deleted users leave every set)
node_ips.kind          primary | secondary | elastic | floating | routed | manual
node_ips.source        manual | sync;  iface, last_seen_at, missing_since
cores.auto_key         core created by the IP wizard (IP + variant)
```

- **Dedicated**: unchanged from v1.0.1/v1.0.2 (one owner, every protocol
  of the owner on the node leaves from it, nobody else uses it).
- **Selected**: the users in the set may use the address. Whoever connects
  *through* the address (a core bound to it, an IPsec/PPP session that
  dialed it) leaves from it (ingress = egress); elsewhere they leave as
  before. An owner of a dedicated IP can be put in a set explicitly.
- **Public**: every user allowed by the hosts' groups, except owners of a
  dedicated IP on that node (they always leave from their own IP).
- **Main IP** (`kind primary`, found by the sync): always public, managed
  in the panel only (hosts, automatic cores); it is never sent to agents as
  a pool address, so an older agent or the rollback guard can never treat
  it as dedicated. Restricting who uses it is done with host groups.
- **Transitions** (all transactional, audited in `ip_events`):
  free → dedicated (`assign`), free → selected/public (`access`),
  selected ⇄ public and member changes live (removed users' sessions end at
  once), anything → free only through `release` → `releasing` until the
  node applied the revision without it → `available`. A dedicated IP never
  becomes shared (or someone else's) without that release.
- **Agents**: selected/public need the agent feature `ip-access` (v1.1.0).
  On older agents those IPs are inactive: nobody is served on them
  (fail-closed); dedicated IPs keep working.

### 9.2 What the node enforces for shared addresses

| Protocol | Ingress = egress on a selected/public address |
|---|---|
| Xray (all variants), Shadowsocks | the bound core listens only there with only the allowed users; a routing rule per bound inbound sends its traffic through an outbound bound to the address (shaped users keep their shaper mark); an inbound on an address out of service is blocked |
| Hysteria2 | bound core: listen and `bindIPv4` on the address, only allowed users |
| WireGuard | a core bound to the address: its peers are SNATed to it; nobody while it is out of service |
| IKEv2, IPsec XAuth | the session is mapped by the address it dialed: allowed user → SNAT to that address; anyone else → not mapped (dropped) and terminated |
| L2TP/IPsec | one `xl2tpd` per address in service (also shared ones); only allowed users are admitted |
| PPTP | the dialed address is read from the control connection; same rule |

A free pool address (available/reserved/disabled/error) accepts no session
at all; a dedicated owner held off the node is refused everywhere.

### 9.3 IP sync

Nodes → IP Pool → **Sync node IPs** (`POST /api/nodes/{id}/ips/sync`):
the agent lists every IPv4 address of the node; on AWS it reads the public
address associated with each private one, the ENI and the instance from
IMDSv2; on Hetzner it reads the server and region from the metadata
service. No provider credentials anywhere (none in the agent, none in the
panel). New addresses are added `available` (usable by nobody until the
admin decides); known ones are refreshed (only empty fields are filled; an
Elastic IP re-associated to an unused synced address is followed, on an
address in use it is only reported); vanished ones get `missing_since`
and an event, never deleted. Real runs: Hetzner (main + Floating IP) and
AWS (main + 4 Elastic IPs on two ENIs, `ens5`/`ens6`), second run
unchanged (docs/test-evidence.md, session 10).

### 9.4 Automatic cores and hosts (wizard)

IP Pool → **⚡ Create cores automatically** on any IP (main included):
users and access mode → protocols (every Xray protocol/transport/security
combination the code supports, Shadowsocks methods, Hysteria2, WireGuard,
IKEv2, XAuth, L2TP, PPTP) → group. It runs as a job with live progress:
IP and DNS checks, access, one core per variant bound to the IP with free
ports on that address (TLS variants only with a domain whose A record is
the IP; REALITY default SNI `www.apple.com`), the node's IKEv2/XAuth/L2TP/
PPTP daemon reused or created, hosts (Ungrouped unless a group is
chosen), apply, the core status on the node and a client-like check of
every TCP host. Idempotent (cores keyed by IP + variant). Items are
reported `ok`, `warn` (running on the node but the port is not reachable
from the internet or the certificate is not valid yet), `skipped` or
`error`. The manual way (Cores page) stays; there every protocol can now
be bound to an IP.

## 10. v1.2.0: every IP independent, one core per IP, PPTP removed

### 10.1 Model
- **Every IPv4 of a node is a pool entity, the main IP included**, with
  its own domain, provider ids (ENI, allocation), ownership mode, users,
  cores, hosts, health, last sync and audit trail. Ownership modes for
  every IP: *available* (nobody), *dedicated* (one user), *selected* (the
  listed users), *public* (every user without a dedicated IP on the node),
  *disabled*. Operational states (releasing, error, missing) are separate.
- **The main IP's management plane is never filtered**: the agent API,
  SSH and ACME (port 80) on the main address keep working whatever its
  ownership. Restricting the main IP removes users from the cores on it,
  never the address itself.
- **Egress = endpoint**: a session leaves from the IP it connected to. A
  user may own several dedicated IPs (also on one node) and use shared and
  public IPs at the same time. Mandatory scenario (§13): main → A, IP2 → B,
  IP3 → {A, C}, IP4 public, IP5 available ⇒ A uses main, IP3, IP4; B uses
  IP2, IP4; C uses IP3, IP4; IP5 nobody.
- **Compatibility**: nodes that had dedicated owners before v1.2.0 keep
  the v1.1.0 model ("an owner leaves from its own IP on every node-wide
  core", `nodes.owner_egress = 1`) after the upgrade, so nothing changes
  for existing users. The IP pool page switches a node to the endpoint
  model (*Egress mode*); switching back is refused while a user owns two
  IPs of the node or the main IP is not public. Main-IP ownership modes and
  several dedicated IPs per user need the endpoint model and an agent that
  announces `ip-cores` (v1.2.0); older agents keep v1.1.0 behaviour.
- **One core per (node, IP, protocol, variant)**. IKEv2, XAuth and L2TP
  cores are separate strongSwan connections (`local_addrs` = the IP's
  local address, own identity, certificate and PSK) in one charon; L2TP
  gets one xl2tpd per IP. The IP wizard creates only the cores and hosts
  of the IP it runs on (keys `ip<id>:<protocol>`; a second run reuses
  them).
- **IKEv1 limitation**: L2TP and XAuth on the *same* IP share the PSK
  (main mode chooses the PSK by address before any identity is known);
  different IPs have independent PSKs. The panel enforces both: changing
  the PSK of one of the two cores of an IP changes it on the other in the
  same request. On the node each address's key is loaded for (address,
  `%any`), so charon picks the key of the address the client dialled
  (a key for the address alone lost to a `%any` key: security review 98).
- **Upgrade**: migration 0012 splits every shared IPsec core of v1.0.x /
  v1.1.0 that had hosts on pool IPs into one core per IP (same config,
  credentials, port and server identity; hosts keep their ids and groups;
  audit `migration_ip_cores`).

### 10.2 What the node enforces
- The agent's pool spec contains the main IP as an entry (`main`) when the
  node uses the endpoint model; ingress filtering by local address and
  core, egress SNAT per entry. A session on an IP the user may not use is
  refused (fail-closed), never sent out of another IP.
- **Targeted revocation**: when a user loses an IP (release, member
  removal, ownership change) the agent ends only the sessions that the new
  state no longer allows: IPsec SAs of that IP's connection, L2TP sessions
  of that IP's xl2tpd, Hysteria2 sessions of that core, Xray connections of
  the removed inbound (`ss -K` by inbound port, source address from the
  access log). The user's sessions on other IPs stay up. Old agents get the
  v1.1.0 node-wide kick.
- **Addresses the agent added** (Hetzner Floating IP, AWS secondary private
  address) are added again on start and whenever they disappear (heal loop
  every minute, e.g. after a systemd-networkd restart).

### 10.3 PPTP
Removed (MS-CHAPv2/MPPE is not secure). Migration 0012 deletes PPTP cores
and hosts (audit `migration_pptp_removed`, usage history kept); the node
updater removes a Vaslid-managed pptpd. **Rollback effect**: a panel
rolled back to v1.1.0 restores PPTP only from a backup taken before the
upgrade; the v1.1.0 node installer installs pptpd again.

### 10.4 Status levels of a host (§21)
The host check reports *Configured* (core applied on the node),
*Listening* (daemon running with the port, from the agent), *Reachable*
(TCP/TLS from the panel; UDP cannot be proven from the panel), and
*Authenticated* / *Traffic verified* (a session / counted bytes of the
protocol on the node: per node and protocol, not per host). Each level has
its own evidence; none is inferred from another. Firewalls: the agent
opens the OS firewall (ufw, when active) for every core port. Cloud
firewalls (AWS security group, Hetzner Firewall) are not changed by the
panel — it holds no cloud credentials (security decision: cloud APIs stay
out of the panel and the data plane). The IP wizard ends with the exact
ports of the cores it created and ready `aws ec2
authorize-security-group-ingress` / `hcloud firewall add-rule` commands for
the admin.
