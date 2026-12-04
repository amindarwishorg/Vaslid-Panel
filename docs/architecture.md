# Architecture

```
                 admins (browser, fa/en)          VPN users (apps, browser)
                        │ HTTPS (session + CSRF)          │ HTTPS /sub/<token>
                        ▼                                 ▼
┌──────────────────────────── vaslid-panel (Go, one static binary) ──────────────────────────┐
│ api/         REST API, RBAC, 2FA, audit, SSE job streams, subscription endpoints           │
│ webui/       embedded Vue 3 SPA (Persian default, RTL/LTR, Jalali)                          │
│ store/ db/   SQLite (WAL) + versioned migrations; secrets sealed with AES-256-GCM          │
│ protocols/   protocol plugins: validation + desired-state renderer (contract.NodeState)    │
│ subscription/ share links, WireGuard conf, mobileconfig/sswan, Xray JSON, HTML page        │
│ nodes/       5 s polling, state push, usage ingest, quota cut-off, device-limit, commands  │
│ tlsx/        Let's Encrypt (autocert) for panel + subscription domains                      │
│ certs/       private CA: signs node certificates, panel client certificate                 │
│ backup/ sshx/ jobs/  backup/restore, SSH install/update/terminal/migration                  │
└───────────────────────────────┬────────────────────────────────────────────────────────────┘
                                │ mutual TLS 1.3 (panel CA), JSON contract v1
          ┌─────────────────────┼──────────────────────────┐
          ▼                     ▼                          ▼
   vaslid-agent (node A)  vaslid-agent (node B)   ...  (Ubuntu 24.04)
   ├─ Xray (all xray cores merged; stats API, online IPs, shaping marks)
   ├─ WireGuard (wg-quick per core, live `wg syncconf`)
   ├─ Hysteria2 (one unit per core, userpass + trafficStats/kick)
   ├─ strongSwan swanctl (IKEv2 EAP, IKEv1 XAuth, L2TP transport)
   ├─ xl2tpd (one per IP) + pppd hooks (per-session accounting)
   ├─ netfilter: NAT for client pools, tc/iptables per-user shaping
   └─ usage journal (seq + epoch, crash-safe baselines)
```

## Flow (spec: node → protocol → host → group → user)
1. Admin adds a node and runs the generated one-line command (or SSH auto install).
   The agent enrols with a one-time token, receives a certificate signed by the
   panel CA and listens on the agent port, accepting only the panel's client cert.
2. Admin creates a core (protocol) and ticks the node: `PUT /cores/{id}/nodes`
   bumps the desired revision and syncs that node immediately.
3. Hosts point clients at a core (and, for Xray, a specific inbound) on a node,
   with overrides. Groups restrict hosts; hosts in no group are public.
4. The renderer computes, per node, which users may use which inbound/core
   (active or on-hold users × accessible hosts on that node) and pushes a typed
   `NodeState`. The agent renders daemon configs and reloads only what changed.

## Accounting (shared quota)
- Agents read counters every 5 s (Xray stats with reset over gRPC, WireGuard
  peer counters, Hysteria `/traffic?clear=1`, strongSwan child-SA bytes and
  VICI events, PPP interface counters + ip-down totals) and append a batch
  `{seq, entries}` to a durable journal before acknowledging anything.
- The panel pulls `POST /v1/usage {ack_seq, ack_epoch}` every 5 s. Each batch is
  applied in one SQLite transaction guarded by the unique `(node, seq)` ledger
  and `last_usage_seq`; redelivery never double counts. A new journal epoch
  resets the sequence safely; re-enrolment keeps the cursor.
- All protocols and nodes add to the same `users.used_bytes` (× node usage
  ratio). Crossing the limit flips the status to `limited`, re-renders every
  node without the user and ends live sessions.

## Enforcement on the nodes (works while the panel is down)
- **Byte leases:** the panel splits each user's remaining quota into per-node
  ceilings (`/v1/policy`); a node holds the user locally when its counter
  reaches its ceiling. A 100 ms watch reads uncollected counters of users near
  a ceiling (25 ms in the last ~0.5 s), holds first and collects after. A
  lowered lease is answered with the node's counter, so bytes already spent
  are never granted to another node.
- **Device leases:** each node admits/refuses devices locally (Hysteria2 at
  login, PPP in `ip-pre-up`, IKEv2 on the up event, Xray from its online
  list) with the other nodes' devices from the panel.
- **Fail-closed:** a user that may not connect is removed live from xray and
  WireGuard, its IKEv2/XAuth secrets are unloaded from charon over VICI, PPP
  and Hysteria2 logins ask the agent (no answer = refused) — also when the
  disk is full and the config files cannot be rewritten.
- **Revocation:** a user removed from a node's state has its open
  connections closed (Xray per client ip:port from the access log in tmpfs;
  other protocols at the next collection).
- **Isolation:** proxied users cannot reach the node itself (loopback),
  link-local (cloud metadata) or private ranges (kernel rule on the xray
  socket mark, Hysteria2 ACL).
Details and measured limits: engineering-decisions.md, known-gaps.md.

## Device limit
Two layers: (1) subscription devices — each client fetching the subscription is
registered (HWID header or UA+IP fingerprint); beyond the cap new devices get
HTTP 403. (2) data-plane sessions — nodes admit devices locally (device
leases, above); the panel also groups reported sessions into devices across
protocols and nodes and rejects the newest ones beyond the cap (see
engineering-decisions.md for per-protocol identity limits).

## Address pools
WireGuard core subnet default 10.66.0.0/16 (user IP = base + 1 + user id),
IKEv2 10.73.0.0/16, IPsec XAuth 10.72.0.0/16, L2TP 10.71.0.10-10.71.3.250
(PPTP 10.74.x was removed in v1.2.0).

## Files
Panel: `/usr/local/bin/vaslid-panel`, `/etc/vaslid/{master.key,pki/,panel.env}`,
`/var/lib/vaslid/{vaslid.db,acme/,backups/}`. Node: `/usr/local/lib/vaslid/bin/`,
`/etc/vaslid-agent/{agent.json,agent.crt,agent.key,ca.crt,xray/,hysteria/}`,
`/var/lib/vaslid-agent/{usage.json,state.json}`.
