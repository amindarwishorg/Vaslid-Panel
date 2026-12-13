# App API (`/api/app/v1`) — reference

The API between the Vaslid VPN app and its panel. Design, threat model and
limits: [app.md](app.md). Admin routes: [api.md](api.md) (*Vaslid app*).

* JSON over HTTPS only. Requests carry `X-Vaslid-App-Version` and
  `X-Vaslid-App-Build` (informational).
* Authenticated routes take `Authorization: Bearer va1.…` (access token).
* No cookies, no CSRF (bearer tokens are not sent automatically by
  browsers).
* Errors: `{"error": "<code>", "message_fa": "…", "message_en": "…"}`. The
  app shows the message in the UI language and acts on the code.

## Flow

```
challenge ─► enroll(code, key, signature, attestation) ─► tokens
                                   │
              access token (15 min)┘└ refresh token (60 days, rotating)
challenge ─► token(device_id, refresh, signature) ─► new pair (old refresh spent)
```

## Routes

### `GET /info`
Panel name, `app_enabled`, `min_version_code`, messages (fa/en), colors,
`server_time`. No authentication (the login screen uses it).

### `POST /challenge`
→ `{"nonce": "<base64url>", "expires_in": 120}`. Single use, 2 minutes.
30 per minute per source address.

### `POST /enroll`
```json
{"code": "AB3C7K", "nonce": "…", "public_key": "<SPKI DER base64>",
 "signature": "<ECDSA P-256 ASN.1 base64 over \"vaslid-enroll\\n<nonce>\\n<hex sha256(SPKI)>\">",
 "attestation": ["<cert DER base64>", "…"],
 "device": {"name": "Pixel 8", "os_version": "15", "app_version": "1.0.0", "app_build": 1000000, "flavor": "direct"}}
```
→ `{"device_id": 12, "confidence": "tee", "tokens": {"access_token": "va1.…", "access_expires_at": …, "refresh_token": "vr1.…", "refresh_expires_at": …}}`

The attestation challenge is the nonce's raw bytes. A wrong code and an
unknown code give the same answer (`code_invalid`); every failure counts
against the brute-force budgets.

### `POST /token`
30 per hour per device and 60 per minute per source address.

`{"device_id": 12, "refresh_token": "vr1.…", "nonce": "…", "signature": "<over \"vaslid-refresh\\n<nonce>\\n<device id>\">"}`
→ a new token pair. Presenting an already rotated refresh token revokes the
device (`device_revoked`).

### `GET /account` (bearer)
`{server_time, user{username, status, expire_at, on_hold, data_limit,
used_bytes, remaining_bytes (-1 = unlimited), lifetime_up/down,
speed_limit_mbps, device_limit, …}, app{devices, max_devices, login_count,
login_limit, max_sessions, this_device{id, name, confidence, created_at}},
subscription_url, settings{version, app_name, maintenance_*, update_msg_*,
support, help_url, colors, mock_location, auto_reconnect_default,
welcome_*, min_version_code}, update}`. `settings.version` changes when the
admin saves the app settings. `update` is `null` or the active release of
the device's flavor `{version_name, version_code, mandatory, size, sha256,
signer_sha256, min_sdk, notes_fa, notes_en, released_at}`.

### `GET /config` (bearer)
`{"version": "<hash>", "dns": [...], "endpoints": [AppEndpoint]}` — see
`internal/subscription/appconfig.go`. `engine` is `xray` (with `outbound`,
optional `extra_outbounds`), `ikev2` (with `ikev2{server, remote_id,
username, password, ca_cert}`: Android's own IKEv2 with a certificate),
`charon` (v1.4.0, with `charon{mode, server, port, remote_id, username,
password, psk}`) or `none` (with `reason`: `ikev2_server_id`, `ikev2_cert_ecdsa`, `plain_unencrypted`, `insecure_not_allowed`, `insecure_tls_engine`, `unsupported link`; panels before v1.4.0 also sent `ikev2_psk_eap` and `legacy_vpn`). Contains the
user's proxy credentials: the app keeps it only in its encrypted store.

`charon` endpoints run on the app's strongSwan helper (`android/charon`,
GPLv2+): `mode` is `ikev2-psk-eap` (IKEv2, server authenticated with the
PSK, user with EAP-MSCHAPv2) or `ikev1-xauth-psk` (IPsec XAuth: IKEv1 main
mode PSK + XAuth). IKEv2 cores in `psk` mode use it with `remote_id` =
the core's `server_address`; `cert` cores whose certificate path does not
work on Android (server ID other than the address dialed, ECDSA
certificate) use their PSK + EAP connection with `remote_id`
`psk.<server_address>` when the core has a PSK, otherwise they stay `none`
with the reason. `username` is the user's IPsec name (`u<id>`). App
versions without the helper (before v1.1.0, or a build for another ABI)
treat `charon` as unusable.

v1.4.0: each endpoint has `security_class`, how its traffic is really
protected: `reality`, `tls` (certificate verified or pinned), `tls_noverify`
(TLS without verification and without a pin), `protocol` (the protocol's own
encryption, no TLS: VMess, Shadowsocks AEAD, VLESS encryption, WireGuard),
`ipsec`, `none`. `tls_noverify` and `none` endpoints are `engine: none`
with `insecure_not_allowed` unless the panel setting `app_allow_insecure`
is `1`; with it, `none` endpoints the engine accepts are offered and
`tls_noverify` ones still get `insecure_tls_engine` (Xray 26 removed
`allowInsecure`). Subscription links for other clients are unchanged. L2TP connections are
not listed at all (v1.4.0): they stay on the subscription page and in the
device profiles.
v1.4.0 (W-16): on nodes whose agent has `device-creds`, the endpoints carry
the device's own credentials (Xray UUID/password, Hysteria2 password,
WireGuard key and address, EAP/XAuth name `u<user>.d<device>`); on older
nodes the user's. The device's credentials are counted as its user's
(traffic, quota, speed, access to dedicated/selected IPs).
A user who may not connect (limited, expired, disabled, on hold) gets
`{"version": "blocked-<status>", "blocked": "<status>", "endpoints": []}`.

### `POST /state` (bearer)
`{"state": "connecting|connected|disconnected|error", "protocol": "vless", "host_id": 3}`
→ `{"allowed": true, "status": "active", "settings_version": 4}`.
`allowed` is false when the account may not connect (`status` says why) or,
for `connecting`/`connected`, with `"reason": "session_limit"` when other
devices of the user reported a connection in the last 10 minutes and the
session limit is reached, or (v1.4.0, `connecting` only) with
`"reason": "device_limit"` when the account's device limit is already used
by other devices online on the nodes — the app and every other client
(V2Box, WireGuard, IKEv2, …) count against the same limit. How the nodes
count a device (v1.4.0, W-16): an app device connects with its **own VPN
credentials** (sent in `/config` on nodes whose agent has `device-creds`)
and is one device wherever it connects from (`dev:<id>`; two phones behind
one NAT address are two devices, an address change stays one); any other
client uses the user's subscription credentials and is counted by its
client address (clients behind one NAT address count once — a physical
device cannot be told apart from the protocol data). Revoking or signing
out an app device removes its credentials from every node and closes its
connections at once.
v1.4.0: the answer has `server_time_ms` (the panel's clock); before a
Shadowsocks 2022 (limit 30 s) or VMess (120 s) connection the app compares
the phone's clock with it and reports `clock_skew` instead of retrying.

### `GET /whoami` (bearer)
`{"ip": "…", "geo": {country, country_code, region, city, postal, lat, lon, accuracy_km, source, manual}}`
(`geo` absent when the panel has no location for the IP).
Called through the tunnel, so `ip` is the exit IP.

### `POST /logout` (bearer)
Deletes the device's tokens (the device stays registered; logging in again
needs the code).

### `POST /update-ticket` (bearer, direct flavor)
→ `{"url": "https://…/api/app/v1/dl/<ticket>", "sha256", "signer_sha256",
"version_code", "version_name", "size", "expires_in": 1800}`. 4 per hour per
device. `GET /dl/<ticket>` serves the stamped APK (Range
supported, 30 min).

## Error codes

| HTTP | `error` | Meaning / app action |
|---|---|---|
| 400 | `bad_request` | malformed request |
| 400 | `challenge_invalid` | nonce unknown, used or expired: get a new one |
| 400 | `code_invalid` | wrong, unknown, disabled or expired code |
| 400 | `signature_invalid` | signature does not match the key |
| 400 | `play_flavor` | update tickets are for direct builds |
| 401 | `token_invalid` | access token unknown/expired: refresh |
| 401 | `device_revoked` | device removed by the admin or refresh reuse: sign out |
| 401 | `account_deleted` | sign out |
| 403 | `account_disabled` | show message |
| 403 | `app_disabled` | app access off for the user or panel |
| 403 | `device_limit` / `login_limit` | limits of the code/account |
| 404 | `no_release` / `not_found` | nothing to download / unknown route |
| 409 | `key_in_use` | this device key is enrolled already: create a new key |
| 429 | `rate_limited` | back off (brute-force budget or request rate) |
| 503 | `busy` | download slots full: retry later |

## v1.7.0 additions

- `GET /info` → `hide_server_address` (bool): the sign-in screen does not show the
  address the app already has (stamp, pairing link, last sign-in).
- `GET /account` → `refresh_rev` (top level) and in `settings`:
  `refresh {manual_only, skip_on_open, on_connect, interval_minutes}`,
  `popups {welcome|maintenance|update: {enabled, title_fa, title_en, text_fa,
  text_en, max_shows, rev, from, until, required}}`, `hide_unsupported`,
  `hide_server_address`; `legal` gains `hidden, title_fa, title_en,
  privacy_label_fa/en, terms_label_fa/en, order[]`.
- `GET /config` records the current refresh revision as received (header
  `X-Vaslid-Refresh-Rev`).
- `POST /state` accepts `applied_rev` and `apply_error`; the answer carries
  `refresh_rev` and `refresh_spread_s` (the app waits a random delay up to the
  spread before fetching).
- `GET /account` → `bases[]`: the official app addresses (subscription domain
  first, then the panel domain). An app whose address is no longer listed (the
  subscription domain was changed) moves to the first listed address that
  answers `GET /whoami` with its own `device_id` over valid HTTPS; a listed
  address is never replaced.
- `GET /whoami` → `device_id`.
- On a subscription domain that differs from the panel domain only the
  subscription pages, this API and `/api/health` are served (admin API,
  agent enrolment and the echo check: 404).
All fields are optional; apps before 1.4.0 ignore them.
