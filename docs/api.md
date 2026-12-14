# Vaslid Panel HTTP API

The web UI is a pure client of this API: everything the UI does can be done by
another front end or a script. The API is versioned with the panel release; the
panel ⇄ agent contract has its own version (`internal/version.ContractVersion`).

Base URL: `https://<panel-domain>/api/...`. The secret panel path printed by
the installer (e.g. `/x7k2.../`) only hides the web UI; the API is always under
`/api/` and every call except login, enrolment and health needs authentication.

## Authentication

| Method | How | Notes |
|---|---|---|
| Session (UI) | `POST /api/auth/login {"username","password","totp"?}` sets a `Secure; HttpOnly; SameSite=Strict` cookie and returns `{"csrf": "..."}` | Unsafe methods (POST/PUT/DELETE) need header `X-CSRF-Token: <csrf>` and a same-origin `Origin`. Login is rate limited. |
| API key (scripts) | `Authorization: Bearer vsl_...` | Created by an owner in Settings → API key (shown once). An API key acts as an owner; no CSRF. |

Errors: HTTP 4xx/5xx with `{"error": "<Persian message>"}`. 401 = not logged in,
403 = missing permission (or CSRF), 400 = validation, 404 = unknown object.

Permissions (`internal/auth`): `users`, `hosts`, `groups`, `nodes`, `cores`,
`settings`; owners have all and are the only ones who manage admins, API keys,
restore, restart and migration.

```bash
# example: list active users with an API key
curl -fsS -H "Authorization: Bearer $VASLID_KEY" "https://panel.example.com/api/users?status=active&per_page=50"
```

## Endpoints

Bodies are JSON. `{id}` is a numeric id. Times are Unix seconds; sizes are bytes
unless the field name says `_gb` / `_mbps`.

### Session and admins
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| POST | /api/auth/login | public | `{username, password, totp?}` → `{csrf, admin}` |
| POST | /api/auth/logout | any | |
| GET | /api/auth/me | any | current admin, permissions |
| POST | /api/auth/password | any | `{current, new}` |
| POST | /api/auth/2fa/setup | any | → `{secret, otpauth_url}` |
| POST | /api/auth/2fa/enable | any | `{code}` |
| POST | /api/auth/2fa/disable | any | `{password, code}` |
| GET | /api/admins | settings | |
| POST | /api/admins | owner | `{username, password, permissions[]}` |
| PUT | /api/admins/{id} | owner | `{password?, permissions[]}` |
| DELETE | /api/admins/{id} | owner | |
| GET | /api/apikeys | settings | |
| POST | /api/apikeys | owner | `{name}` → key (shown once) |
| DELETE | /api/apikeys/{id} | owner | |
| GET | /api/notifications | any | recent audit events |

### Dashboard and metadata
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/dashboard | any | users, traffic, nodes, system usage |
| GET | /api/dashboard/traffic | any | `?node=<id>&days=1\|7\|14\|30` |
| GET | /api/meta | any | protocols, transports, defaults, version |
| GET | /api/health | public | `{"status": "ok"}` (used by the updater and monitoring) |

### Users
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/users | users | `?status=&search=&group=<id>\|none&page=&per_page=` |
| GET | /api/users/summary | users | counts per status, top consumers, expiring soon |
| POST | /api/users | users | `{username, data_limit_gb, expire_at?, device_limit, speed_limit_mbps, note, on_hold, group_ids[], create_group?, group_name?}` (0 = unlimited). `create_group`: also create a group (named `group_name`, default the username) and join it, in the same transaction (an existing group name is refused; nothing is created). |
| POST | /api/users/bulk | users | `{prefix, count, start_from, data_limit_gb, expire_at?, group_ids[], device_limit, speed_limit_mbps, on_hold, note}` |
| POST | /api/users/actions | users | `{ids[] \| all + filter{status,group,search}, action: "delete" \| "status:active\|disabled\|..."}` |
| GET | /api/users/{id} | users | user, groups, devices, online sessions |
| PUT | /api/users/{id} | users | same body as create |
| DELETE | /api/users/{id} | users | revokes on every node |
| POST | /api/users/{id}/status | users | `{status: "active"\|"disabled"}` |
| POST | /api/users/{id}/reset-links | users | new UUID/secret/subscription token; old links stop on every node |
| POST | /api/users/{id}/reset-usage | users | |
| GET | /api/users/{id}/subscription | users | every link/profile of the user (same items as the subscription page) |
| GET | /api/users/{id}/devices | users | |
| DELETE | /api/users/{id}/devices | users | forget all devices |
| DELETE | /api/users/{id}/devices/{did} | users | |
| PUT | /api/users/{id}/devices/{did} | users | `{name}` — the admin's name for a device (≤ 64) |
| POST | /api/users/{id}/devices/{did}/disconnect | users | ends the user's live sessions from the device's last address on every node → `{sessions}` (the device may reconnect; delete it or lower the limit to keep it out) |

### Groups and hosts
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/groups | any | |
| POST | /api/groups | groups | `{name, note, host_ids[], user_ids[]}` |
| GET / PUT / DELETE | /api/groups/{id} | groups | |
| GET | /api/groups-candidates | groups | `?search=` users to add (default: 100 most recent) |
| GET | /api/hosts | any | `?protocol=` — each host also has `access` (`public`\|`groups`\|`ungrouped`), `state` (`ready`\|`pending`\|`error`\|`disabled`), `state_detail`, `origin` (`manual`\|`auto`), `customized` |
| POST | /api/hosts | hosts | `{remark, address, protocol, core_id, inbound_id?, node_id?, port?, sni, alpn, fingerprint, path, host_header, security, allow_insecure, fragment_*, public, group_ids[]?, disabled, ip_id?}` — non-Xray hosts keep only address/node (Hysteria2 also `sni`: its certificate domain). Access: `public: true` = every eligible user; `group_ids` = members only (exclusive with public); neither = Ungrouped (nobody). Omitting `group_ids` keeps the current groups. Editing an automatic host's connection settings marks it `customized` (never rewritten by syncs) |
| PUT / DELETE | /api/hosts/{id} | hosts | |
| POST | /api/hosts/{id}/check | hosts | check a host like a client: DNS (Cloudflare proxy, points to the node?), real TLS handshake with the link's SNI and chain/name verification, insecure/pinned links → `{ok, verified, cloudflare, dns_match, subject, issuer, not_after, issues[]}` |
| POST | /api/hosts/bulk-access | hosts | `{ids[], mode: add_group\|set_group\|remove_group\|ungroup\|public, group_id}` (≤ 1000) — one result per host `{results[{id, ok, error}]}`; hosts of a pool IP keep the IP's access rule whatever their groups |

### Nodes
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/nodes | any | |
| POST | /api/nodes | nodes | `{name, address, agent_port, usage_ratio}` |
| GET / PUT / DELETE | /api/nodes/{id} | nodes | |
| POST | /api/nodes/takeover | owner | raise this panel's instance generation: nodes held by another copy of the panel (restored from the same backup, or the server migrated from) accept only this panel from then on (agent fencing, v1.0.2) |
| POST | /api/nodes/{id}/sync | nodes | push state now, returns `{online, error?}` |
| POST | /api/nodes/{id}/install-command | nodes | one-line installer with a one-time token (1 h); running it re-enrols the node (new pinned certificate) |
| POST | /api/nodes/{id}/agent-update | nodes | update the node **through its agent** (mTLS, no SSH): the agent downloads the published `update-node.sh` of the panel's release, checks the pinned sha256 and runs it detached (built-in rollback) |
| GET | /api/nodes/{id}/agent-update | nodes | `{state: running\|done\|failed\|inactive, log}` of the last agent-run update (from the updater's own log file on the node; colour codes removed) |
| POST | /api/nodes/{id}/rotate-cert | nodes | renew the node's mTLS certificate (new key on the node, no downtime; also automatic 60 days before expiry) → `{cert_not_after}` |
| POST | /api/nodes/{id}/revoke-cert | nodes | stop trusting the node's certificate (lost/stolen node key); the node must be enrolled again |
| GET / PUT / DELETE | /api/nodes/{id}/ssh | nodes | stored SSH credentials (sealed): `{username, port, auth_method: password\|key\|panel_key, password?, private_key?, passphrase?, host_key_fingerprint: "SHA256:...", accept_unverified_host_key?}` — a fingerprint is required unless first-use trust is chosen explicitly |
| POST | /api/nodes/{id}/ssh/adopt-panel-key | nodes | job: authorize the panel's own SSH key on the node with the stored credentials, verify it, switch to it and forget the stored password/key |
| POST | /api/nodes/{id}/ssh/revoke-panel-key | nodes | job: remove the panel key from the node and forget its SSH credentials |
| GET | /api/settings/panel-ssh-key | nodes | the panel's SSH public key, fingerprint and the `from="<panel IP>"` restricted `authorized_keys` line (private key never returned) |
| POST | /api/settings/panel-ssh-key/rotate | owner | job: new panel key on every panel-key node (add → verify → remove old); switches only when all succeed |
| GET | /api/settings/hetzner | settings | `{"configured": bool}` — whether a Hetzner Cloud token is stored (the token is never returned) |
| PUT | /api/settings/hetzner | owner | `{"token": "…"}`: checked against the Hetzner API (`/locations`, reads no project resource), stored sealed; empty token removes it. Used read-only for Floating IP discovery of each Hetzner node's own server |
| POST | /api/nodes/{id}/ssh/install | nodes | starts a job (install over SSH) → `{job}` |
| POST | /api/nodes/{id}/ssh/update | nodes | starts a job (update over SSH) |
| POST | /api/nodes/{id}/ssh/exec | nodes | `{command}` → job (terminal) |
| GET | /api/jobs/{id} | any | Server-Sent Events: live job output, final status |

### IP pool (dedicated user IPs, docs/ip-pool.md)
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/nodes/{id}/ips | nodes | `{ips[], counts{status: n}, total, events[], supported, access, l2tp, features[], synced_at, sync_error}` — `supported`: the agent has `ippool`; `access`: `ip-access` (selected/public IPs, v1.1.0). Every IP has `access` (dedicated\|selected\|public), `user_ids` (selected), `source` (manual\|sync), `iface`, `last_seen_at`, `missing_since` |
| POST | /api/nodes/{id}/ips | nodes | `{public_ip, local_ip?, provider: manual\|aws\|hetzner\|other, kind: primary\|secondary\|floating\|routed, region, domain, note, aws_allocation_id, aws_association_id, aws_instance_id, aws_eni_id}` — registers an address (IPv4); `local_ip` empty = the public address is on the interface. Never calls a cloud API |
| POST | /api/nodes/{id}/ips/sync | nodes | v1.1.0 IP sync: reads every address of the node (AWS: public IP per private address from IMDSv2; Hetzner: metadata service) and adds new addresses (`source` sync, available), refreshes known ones, marks vanished ones `missing_since` (row and history kept); never overwrites admin fields or creates duplicates. `{result{added[], updated[], missing[], back[], unchanged, skipped[], errors[], synced_at}, note, instance_type}` |
| POST | /api/nodes/{id}/ips/configure | nodes | v1.6.0: the agent adds an address assigned at the provider and shown `(not configured)` by discovery to the OS (`{local_ip}`). AWS: only an address the EC2 metadata lists for one of the instance's ENIs (interface by MAC, prefix from the subnet, interface brought up for a new ENI); Hetzner: a public IPv4 as /32 on the main interface. Kept by the agent (`os-addrs.json`, re-added on start); netplan is not edited. Needs agent feature `configure_ip`. Then call sync. `{local_ip, prefix, iface}` |
| GET | /api/xray/releases | nodes | v1.6.0 Xray version manager: the 20 newest official XTLS/Xray-core releases from GitHub (cached 1 h, `?refresh=1`), each `{tag, name, published, prerelease, notes, url, amd64, arm64, recommended, incompatible, advisories[]}` (GitHub security advisories whose range covers it); `{releases, recommended, min_compatible, fetched_at, error?}` |
| GET | /api/nodes/{id}/xray | nodes | `{supported, setting{auto_update, last_auto_at, last_auto_result}, state{current, previous, bundled, running, arch, last_error, history[]}, xray_version}` (agent feature `xray_manager`) |
| POST | /api/nodes/{id}/xray/install | nodes | `{version}` (a release tag from the list, or `bundled`). Refused: unknown tag, older than `min_compatible`, no asset for the node's architecture. The agent downloads the release zip, checks it against the release's SHA2-256 `.dgst`, runs `xray run -test` with the node's config, switches vaslid-xray with a systemd drop-in (outside the release bin dir, so node/panel updates keep the choice), smoke-tests the service and its API, and switches back on any failure. Audited. `{state}` |
| POST | /api/nodes/{id}/xray/rollback | nodes | switch to the previous version. `{state}` |
| PUT | /api/nodes/{id}/xray/auto | nodes | `{enabled}`: automatic Xray updates for the node (off by default, also for nodes from older versions) |
| POST | /api/xray/auto/run | nodes | run one automatic round now (also every 6 h): nodes with auto on, in id order, go to the newest stable, compatible release without a known advisory; the first failure stops the round. `{results[{node, result}]}` |
| POST | /api/nodes/{id}/ips/bulk | nodes | `{ids[], action: release\|disable\|enable\|access, access?, user_ids?}` (≤ 500) — one result per IP `{results[{id, ip, ok, error}]}` |
| GET | /api/ips | nodes | every pool IP of every node with `node_name` (search and filters in the UI) |
| POST | /api/nodes/{id}/egress-mode | nodes | v1.2.0: `{owner_egress}` — `false` = endpoint model (every IP independent, the main IP included; a session leaves from the IP it connected to; needs an agent with `ip-cores`), `true` = the v1.1.0 model (an owner leaves from its own IP on every core; refused while a user owns two IPs of the node or the main IP is not public). The IP list (`GET /api/nodes/{id}/ips`) reports `endpoint`, `ip_cores`, `owner_egress`. |
| GET | /api/ip-wizard/options | nodes | the Xray variants the code supports `{id, protocol, transport, security, needs_domain, insecure}`, Shadowsocks methods, other protocols, default REALITY SNI |
| POST | /api/nodes/{id}/ips/{ipid}/provision | nodes | automatic cores & hosts for one IP: `{access: keep\|dedicated\|selected\|public, user_ids[], xray[], shadowsocks[], hysteria2, wireguard, ikev2, ipsec, l2tp, pptp, group_id, reality_sni}` → 202 `{job}`; progress lines on `GET /api/jobs/{job}`, the last line `RESULT [items]` (`{key, core, core_id, created, hosts[], status: ok\|error\|skipped\|pending, error, checks[]}`). Idempotent (cores keyed by IP + variant) |
| GET | /api/nodes/{id}/ips/discover | nodes | the node's local IPv4 addresses and, on AWS, the associated public IP of each (instance metadata via IMDSv2, no credentials) with `in_pool` |
| PUT | /api/nodes/{id}/ips/{ipid} | nodes | same body as POST; the addresses of an assigned/releasing/bound IP cannot change |
| DELETE | /api/nodes/{id}/ips/{ipid} | nodes | remove from the pool (refused while owned, releasing or bound); the cloud address is not touched |
| POST | /api/nodes/{id}/ips/{ipid}/{action} | nodes | `assign` `{user_id}` (available/reserved only; 409 on a concurrent assignment; one IP per user per node), `access` `{access: selected\|public, user_ids[]}` (v1.1.0: free IP or an IP that already is selected/public; removed users' sessions are closed; a dedicated IP must be released first), `release` (→ releasing until the node applied it, then available), `disable`, `enable`, `reserve` |
| GET | /api/users/{id}/ips | users | dedicated IPs the user owns |
| PUT | /api/nodes/{id}/ips/{ipid}/geo | nodes | v1.3.0: approximate location of the IP `{country, country_code, region, city, postal, lat, lon, accuracy_km}` (stored as manual; a lookup never overwrites it), `null` clears it. Used by the app's optional location sync |
| POST | /api/nodes/ips/geo/refresh | nodes | v1.4.0: looks up the location of every node address now (ipwho.is, then ipapi.co, then the provider's data centre; manual entries stay) → `{updated}`. The panel also does this on its own every 10 minutes for missing or 30-day-old locations (GeoIP setting on) |

### Relay tunnels (v1.4.0, docs/tunnel.md)
A relay is a node with role `relay` (`POST /api/nodes` with `"role": "relay"`, installed with the node SSH install or the node install command); it serves no cores. A tunnel joins a relay to ONE exit IP of a pool.

| Method | Path | Perm | Body / notes |
|---|---|---|---|
| PUT | /api/nodes/{id}/role | nodes | `{role: exit\|relay}` — refused while the node has cores or tunnels |
| GET | /api/tunnels | nodes | `{tunnels[], relays[]}`: every tunnel with `relay_name`, `exit_name`, `exit_ip`, `endpoint` (what clients dial), `routes` (clients are sent to the relay now), `ports[{proto, ingress_port, exit_port, kind}]`, `status` (pending\|provisioning\|active\|degraded\|reconnecting\|unreachable\|failed\|disabled\|recovering), `health{relay, exit, expected_egress, egress_ok, skipped}`; every relay with its load (`cpu_percent`, memory, `rx_rate`/`tx_rate`, forwarded connections `conns`). Keys are never returned |
| POST | /api/tunnels | nodes | `{name, relay_node_id, exit_ip_id, engine: wireguard\|ipsec, ingress_ip?, ingress_domain?, mode: strict\|fallback, scope: all\|selected, core_ids[]}` → the tunnel (disabled). One tunnel per exit IP |
| PUT / DELETE | /api/tunnels/{id} | nodes | edit (the exit IP cannot change) / delete (only the tunnel: nodes, IPs, cores, hosts, users untouched) |
| POST | /api/tunnels/{id}/enable | nodes | assigns the relay ports (400 on a port conflict or an IP without cores) and starts provisioning; clients move to the relay after the first healthy check (handshake, probes through the tunnel, the exit IP's egress verified) |
| POST | /api/tunnels/{id}/disable | nodes | clients back to the exit IP at once; both nodes remove the tunnel |
| POST | /api/tunnels/{id}/rotate-keys | nodes | new WireGuard keys / IPsec PSK; both sides renegotiate |
| POST | /api/tunnels/{id}/restart | nodes | both nodes apply the tunnel again |
| POST | /api/tunnels/{id}/test | nodes | syncs both nodes now and returns the tunnel after a fresh health check |
| GET | /api/tunnels/{id}/events | nodes | `{events[{at, kind, detail}]}` (status changes, key rotations, admin actions) |
| POST | /api/tunnels/benchmark | nodes | `{relay_node_id, exit_ip_id, seconds?}` → `{job_id}`: measures the direct path and every engine on temporary tunnels (RTT, jitter, loss, MTU, upload/download/both-ways Mbit/s, CPU of both nodes, handshake time) and recommends an engine |
| GET | /api/tunnels/benchmark | nodes | `?relay_node_id&exit_ip_id` → `{benchmark{results[], recommended, created_at}}` (the latest) |
| GET | /api/echo-ip | public | the caller's address as text (exit IP verification; rate limited) |

### Cores (protocols), inbounds, routing
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/cores | any | `?protocol=` |
| POST | /api/cores | cores | `{name, note, protocol, config{}, secrets{}, placement?{node_id, ip_id, group_id}}` — config per protocol: see `internal/protocols/cores.go` (`HysteriaConfig`, `WireGuardConfig`, `IKEv2Config`: `cert_source` panel/self/custom/acme). v1.2.0 `placement` (new cores only): activate on the node, bind to the IP (0 = main/shared), create the hosts and add them to the group (0 = Ungrouped) in the same request; a failed step deletes the new core. PPTP is refused (removed in v1.2.0). |
| GET / PUT / DELETE | /api/cores/{id} | cores | |
| PUT | /api/cores/{id}/nodes | cores | `{node_ids[], ip_bindings?: {"<node id>": <ip id or 0>}}` activate on nodes (applied immediately); creates the automatic hosts (Ungrouped). Xray/Hysteria2/WireGuard cores can be bound to a pool IP per node (listen there, only its owner) |
| POST | /api/cores/{id}/inbounds | cores | Xray inbound: `{tag, protocol, transport, security, port, sni, alpn[], fingerprint, path, host_header, service_name, ss_method, tls_mode, reality_dest, reality_private_key, short_ids[]}` |
| PUT / DELETE | /api/cores/{id}/inbounds/{iid} | cores | |
| POST | /api/cores/{id}/outbounds | cores | `{tag, link, note}` (share link or WireGuard conf) |
| POST | /api/cores/{id}/warp | cores | register a Cloudflare WARP outbound |
| DELETE | /api/cores/{id}/outbounds/{oid} | cores | |
| PUT | /api/cores/{id}/routing | cores | `{rules: [xray routing rules]}` |
| POST | /api/cores/{id}/import | cores | import an Xray JSON config |
| POST | /api/tools/reality-keys | cores | → `{private_key, public_key}` |
| POST | /api/tools/self-signed | cores | `{name}` |
| GET | /api/tools/panel-cert | cores | panel certificate for IKEv2 |

### Settings, backup, migration
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/settings | settings | |
| PUT | /api/settings | settings | any of `panel_domain, panel_path, sub_domain, sub_path, acme_email, geoip_enabled, server_name, vpn_dns, speed_limit_scope (node\|total), xray_proxy_header, sub_show_dedicated_ip (0\|1), device_expiry_days (0–3650, v1.1.0: subscription devices not seen for that many days are removed; 0 = never), app_allow_insecure (0\|1, v1.4.0: the app may use Xray configs whose TLS certificate is not verified; default 0)`; v1.4.0: speed_limit_scope is the scope of NEW users (default total), each user has its own `speed_scope` |
| POST | /api/settings/ssl | settings | obtain the panel certificate now |
| GET | /api/settings/backup | owner | downloads a `.tar.gz` (DB snapshot + master key + CA key: owner only since v1.0.0) |
| POST | /api/settings/restore | owner | multipart upload of a backup |
| POST | /api/settings/restart | owner | |
| POST | /api/settings/migrate | owner | `{host, username, port, auth_method, password? \| private_key?, passphrase?, host_key_fingerprint?}` → job |

### Vaslid app (v1.3.0, docs/app.md)
| Method | Path | Perm | Body / notes |
|---|---|---|---|
| GET | /api/app/settings | settings | app settings (`store.AppSettings`: enabled, download limits and reset time zone, default login/device/session limits, code visibility, messages, colors, minimum version, ...) |
| PUT | /api/app/settings | settings | same object; validated; `version` increments (the app refetches) |
| GET | /api/app/text-keys | settings | v1.6.0: the app texts the panel may override (`key`, `max` runes, the app's own `fa`/`en`, `area`); overrides go in the settings' `texts` (`{key: {fa, en}}`, empty = the app's text); `legal` (operator name, privacy/terms links, notice; the licenses always stay) and `hide_exit_ip` (display only) |
| POST | /api/app/popups/{name}/reset | settings | v1.7.0: `welcome`, `maintenance` or `update` gets a new revision: every device shows it again |
| POST | /api/app/refresh-all | users | v1.7.0: `{"spread_seconds"?: 0–3600, default 120}`; every app fetches its endpoints again (random delay within the spread). No rotation, no sign-out. At most once a minute (429 with `retry_after`) |
| GET | /api/app/refresh-status | users | v1.7.0: `{revision:{rev,at,spread_seconds}, counts:{applied,received,failed,prepared,offline,unsupported}, devices:[{device_id,user_id,username,name,app_version,status,error,last_seen_at,at}]}` |
| GET | /api/app/refresh-users | users | v1.8.0, `?offset=&limit=` (≤100): per user with app devices `{users:[{id,username,status,refresh: updated\|pending\|failed\|offline\|unsupported,endpoints,protocols[],nodes[],online,last_fetch,devices:[{id,name,app_version,online,last_seen_at,fetched_at,target_rev,received_rev,applied_rev,error}]}],total,counts,revision}`. "updated" only when every reporting device fetched the current configuration and applied the revision asked; an offline device is never "updated" |
| POST | /api/app/refresh-users/{id} | users | v1.8.0: retry one user: that user's app devices fetch again at their next report (a revision for them only). At most once per 30 s per user (429 with `retry_after`) |
| GET | /api/app/stats | users | devices, active devices, logins, failures, downloads today |
| GET | /api/app/events | users | `?kind=prefix&user_id=&limit=` login, security, download and admin events (no codes or tokens) |
| GET | /api/app/devices | users | every app device (or `?user_id=`) with confidence, version, last IP and VPN state |
| POST | /api/app/devices/{did}/{action} | users | `revoke` (device must enroll again), `logout` (tokens invalid, session version bumped), `rename` `{name}` |
| GET | /api/app/releases | settings | uploaded APKs (version, flavor, sha256, signer, active, mandatory) |
| POST | /api/app/releases | settings | multipart `file` (APK ≤ 300 MiB), `flavor` direct\|play, `notes_fa`, `notes_en`, `mandatory`: the APK is parsed (package `com.vaslid.vpn`, version, v2/v3 signer); a signer different from the active release is refused |
| POST | /api/app/releases/{id}/activate | settings | `{mandatory}` — the release served on subscription pages and offered as update |
| DELETE | /api/app/releases/{id} | settings | removes an inactive release and its file |
| GET | /api/users/{id}/app | users | `{access, devices[], downloads, download_history}`; `?reveal=1` includes the login code (audited) |
| PUT | /api/users/{id}/app | users | `store.AppAccessPatch`: `code_enabled, code_visible (-1\|0\|1), code_expires_at, login_limit, max_devices, max_sessions, download_limit` (-1 = default, 0 = unlimited), `app_enabled, reset_login_count, remove_code` |
| POST | /api/users/{id}/app/code | users | `{code?}` — new random code (empty) or the given one (6 of `23456789ABCDEFGHJKMNPQRSTUVWXYZ`; 409 if another user has it) → `{code}` |
| POST | /api/users/{id}/app/revoke-all | users | revokes every app device of the user |
| POST | /api/users/{id}/external-devices | users | v1.5.0 `{name}` → `{device, url}`: an external client's own subscription link and credentials (kind `external`; one device on the nodes; at most the user's device limit and 20; revoke with `/api/app/devices/{did}/revoke`; a link reset gives it a new link) |
| GET | /api/app/devices/{did}/link | users | v1.5.0 `{url}` of an active external device (audited) |
| POST | /api/users/{id}/app/reset-downloads | users | clears today's download counters |

### App API (public, Vaslid VPN app; docs/app-api.md)
| Method | Path | Notes |
|---|---|---|
| GET | /api/app/v1/info | panel name, app enabled, minimum version, messages, colors, server time |
| POST | /api/app/v1/challenge | single-use nonce (2 min) for enroll/token |
| POST | /api/app/v1/enroll | `{code, nonce, public_key, signature, attestation[], device{}}` → `{device_id, confidence, tokens}`; layered brute-force budget |
| POST | /api/app/v1/token | `{device_id, refresh_token, nonce, signature}` → rotated tokens; refresh reuse revokes the device |
| GET | /api/app/v1/account | bearer: account, limits, devices, settings, update |
| GET | /api/app/v1/config | bearer: endpoints (Xray outbounds, IKEv2 parameters) |
| POST | /api/app/v1/state | bearer: `{state, protocol, host_id}` → `{allowed, reason?, status, settings_version}` (session limit) |
| GET | /api/app/v1/whoami | bearer: the request's source IP and the stored location of that IP |
| POST | /api/app/v1/logout | bearer: ends this device's session |
| POST | /api/app/v1/update-ticket | bearer: one-time download URL of the active direct release |

### Node enrolment (agent → panel)
| Method | Path | Notes |
|---|---|---|
| POST | /api/agent/enroll | `{token, csr, ...}` one-time token from the install command → node certificate signed by the panel CA |
| POST | /api/agent/install-report | `{token, error}` — the node installer reports why it failed (token of that node, up to 1 h after expiry; rate limited; text cleaned); shown on the node page until the node enrols |

## Subscription (public, per user token)
| Path | Returns |
|---|---|
| `GET <sub_path>/<token>` | base64 link list for apps (v2rayNG, V2Box, Hiddify, Streisand, ...), HTML page for browsers; 403 beyond the device limit |
| `GET <sub_path>/<token>/json` | Xray JSON configs (v2rayNG "custom config") |
| `GET <sub_path>/<token>/file/<host>/<kind>` | `wg` (.conf), `mobileconfig` (iOS/macOS IKEv2), `sswan` (strongSwan app) |
| `POST <sub_path>/<token>/app/ticket` | v1.3.0: form (CSRF bound to the token) → 303 to a one-time download URL; refused past the daily limit |
| `GET\|HEAD <sub_path>/<token>/app/get/<ticket>/<name>.apk` | the APK stamped with this panel's address; counted once per ticket on the first GET, Range/resume/HEAD free for 30 min |
| `<sub_path>/<token>/reset` | user self-service link reset (form on the HTML page, CSRF bound to the token) |

## Agent API (panel → node, mutual TLS)
Not for scripts: only the panel's client certificate is accepted and the
firewall admits the port only from the panel. In the other direction the
panel accepts only the certificate pinned for that node at enrolment (exact
fingerprint), so a deleted node, a re-enrolled node's old certificate or
another node's certificate is refused.

| Method | Path | Notes |
|---|---|---|
| GET | /v1/status | versions, applied revision, services, system metrics |
| PUT | /v1/state | full desired `contract.NodeState` (idempotent, revisioned) |
| POST | /v1/usage | `{ack_seq, ack_epoch}` → journal batches (exactly-once ingest) |
| POST | /v1/kick | `{user_id, protocol?, device_key?}` |
| POST | /v1/policy | byte-lease ceilings and shared speed shares (see engineering-decisions) → `{epoch}` |
| POST | /v1/update | `{url, sha256, version}` — only a GitHub release `update-node.sh` of that version, sha256-verified, run with `systemd-run` |
| GET | /v1/update | state and last log lines of that run |
| POST | /v1/cert/csr | new node key (kept on the node, 0600) → `{csr}` |
| POST | /v1/cert/install | `{cert_pem}` — must be issued by the panel CA for this node and match the pending key; served at once |
| GET | /v1/ping | `?target=host:port` TCP latency from the node |
| POST | /v1/tunnel/bench | v1.4.0: `contract.TunnelBenchRequest` `{action: listen\|run\|result\|stop, spec, seconds, direct_addr?}` — temporary benchmark tunnel (slots 16001+); `run` starts the measurement on the relay and returns at once, `result` → `{done, result}` |

Types: `internal/contract/contract.go`. A breaking change bumps
`version.ContractVersion`; agents report it and the panel refuses mismatches.
