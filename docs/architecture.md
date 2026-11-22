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
   ├─ xl2tpd / pptpd + pppd hooks (per-session accounting)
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
- Agents read counters every 10 s (Xray stats with reset, WireGuard peer
  counters, Hysteria `/traffic?clear=1`, strongSwan child-SA bytes, PPP
  interface counters + ip-down totals) and append a batch `{seq, entries}` to a
  durable journal before acknowledging anything.
- The panel pulls `POST /v1/usage {ack_seq, ack_epoch}` every 5 s. Each batch is
  applied in one SQLite transaction guarded by the unique `(node, seq)` ledger
  and `last_usage_seq`; redelivery never double counts. A new journal epoch
  resets the sequence safely.
- All protocols and nodes add to the same `users.used_bytes` (× node usage
  ratio). Crossing the limit flips the status to `limited`, re-renders every
  node without the user and kicks live sessions.

## Device limit
Two layers: (1) subscription devices — each client fetching the subscription is
registered (HWID header or UA+IP fingerprint); beyond the cap new devices get
HTTP 403. (2) data-plane sessions — agents report live sessions; the panel
groups them into devices across protocols and nodes and kicks the newest ones
beyond the cap (see engineering-decisions.md for per-protocol identity limits).

## Address pools
WireGuard core subnet default 10.66.0.0/16 (user IP = base + 1 + user id),
IKEv2 10.73.0.0/16, IPsec XAuth 10.72.0.0/16, L2TP 10.71.0.10-10.71.3.250,
PPTP 10.74.0.10-10.74.3.250.

## Files
Panel: `/usr/local/bin/vaslid-panel`, `/etc/vaslid/{master.key,pki/,panel.env}`,
`/var/lib/vaslid/{vaslid.db,acme/,backups/}`. Node: `/usr/local/lib/vaslid/bin/`,
`/etc/vaslid-agent/{agent.json,agent.crt,agent.key,ca.crt,xray/,hysteria/}`,
`/var/lib/vaslid-agent/{usage.json,state.json}`.
