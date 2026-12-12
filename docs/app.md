# Vaslid VPN app (Android) — design, security and operation

Panel v1.3.0 ships the backend of the **Vaslid VPN** Android app
(`com.vaslid.vpn`, app v1.0.0). The app has no backend of its own: it talks
only to the panel that issued its login code (`/api/app/v1`, reference:
[app-api.md](app-api.md)), and its VPN traffic goes only to that panel's
nodes.

## User journey

1. The user opens their subscription page. The **Vaslid VPN app** card shows
   their 6-character login code, a **Download** button and a pairing QR.
2. The downloaded APK already knows the panel: the panel stamps its own
   address into the APK Signing Block when serving it (see *Bootstrap*). The
   user only types the code.
3. The app creates a device key, enrols with the code and shows three tabs:
   **Account**, **Protocol** (servers), **Connection**.

Other entry points: the pairing link `vaslid://pair?panel=https://…&code=…`
(the card's button or QR; opens an installed app with the code filled in);
typing the panel address (Play builds, or an APK from elsewhere).

## Bootstrap: how the app finds its panel

| Source | When | Trust |
|---|---|---|
| APK stamp (ID-value pair `0x56534c44` "VSLD" in the APK Signing Block, JSON `{"v":1,"panel":"https://…","api":"/api/app/v1","name":"…"}`) | direct downloads from the subscription page | The pair sits outside the signed data (v2/v3 signatures stay valid: verified with `apksigner` in `internal/apk` tests). Anyone who can alter the file in transit could change it; the file is served over HTTPS and the app accepts only `https://` panels with publicly trusted certificates. |
| `vaslid://pair` link / QR | an installed app, Play builds | user action; https only |
| typed address | fallback | https only |

The stamp is built once per (release, panel address) and cached on disk
(`/var/lib/vaslid/app/stamped`).

## Login codes

* 6 symbols from `23456789ABCDEFGHJKMNPQRSTUVWXYZ` (31 symbols without
  0/O, 1/I/L): 31⁶ ≈ 8.9 × 10⁸ codes, from a CSPRNG (`crypto/rand`).
* Stored as `HMAC-SHA256(key, code)` for lookup (the key is random, sealed
  with the master key in setting `app_code_key`) and as a sealed copy for
  display to the user and the admin. Never in plain text, never in logs or
  audit entries (tests check the events).
* Input is forgiving: lower case, Persian/Arabic digits and separators are
  normalised.
* Per user: enabled/disabled, visible on the subscription page or not,
  optional expiry, login limit (default 5 successful logins), device limit
  (default 3), concurrent session limit (default unlimited), APK download
  limit (default 2/day). `-1` = panel default, `0` = unlimited.
* The admin can regenerate, set a chosen code (unique), remove it, reveal it
  (audited) or reset the login counter.

### Brute force

Enrolment failures are counted per source address (10 per 15 min), per /24
(IPv4) or /48 (IPv6) (30 per hour) and panel-wide (120 per hour). When a
budget is spent, even a correct code is refused (429) until it recovers. At
most 120 × 24 = 2 880 guesses a day panel-wide: the chance to hit one of
*N* active codes in a day is 2 880·N / 8.9 × 10⁸ (≈ 0.03 % for N = 100).
Every failure is an `app_events` entry (`security.login_failed`) without the
code.

## Device identity

* **Key**: EC P-256 generated in the Android Keystore (StrongBox when the
  phone has it, else TEE), non-exportable, purpose SIGN.
* **Enrolment**: `challenge` gives a single-use nonce (2 min). The key is
  generated with that nonce as attestation challenge; the app sends the SPKI,
  a signature over `vaslid-enroll\n<nonce>\n<sha256(SPKI)>` and the
  attestation chain.
* **Attestation** (`internal/attest`): chain signatures, Google root
  (RSA or EC "Key Attestation CA1"), leaf key = enrolled key, challenge =
  nonce, `attestationApplicationId` package `com.vaslid.vpn`. Result: *strongbox*, *tee* or *software*
  (no or unverifiable attestation). The panel shows the confidence; it does
  not refuse software keys (emulators, old phones), so attestation raises
  assurance but is not an access gate. Rooted phones can still produce
  hardware-backed keys; attestation proves where the key lives, not that
  the OS is intact.
* **Tokens**: opaque `va1.` access tokens (15 min) and `vr1.` refresh tokens
  (60 days), stored as SHA-256. Every refresh requires a fresh nonce signed
  by the device key (proof of possession): a copied refresh token is useless
  on another phone. A refresh token used twice revokes the device (theft
  detection). `session_version` fences tokens: force logout bumps it.
* No hardware identifiers (IMEI, serial, Android ID, MAC) are collected.

### Honest limits (external clients)

Subscription links (v2rayNG, Hiddify, …) are unchanged: whoever has the link
has the account's protocols, as before; the panel's own subscription device
limit (HWID header) is advisory for such clients. Device binding with
proof of possession applies only to the Vaslid app. Revoking an app device
ends its tokens at once (API) and its config cannot be refreshed; the proxy
credentials it already fetched stay valid until the admin resets the user's
credentials ("reset links"), exactly like a copied subscription link.

## What the app may use

`GET /config` returns the user's hosts (the same set as the subscription,
after IP-access filtering) as endpoints:

| Engine | Protocols | In the app |
|---|---|---|
| `xray` | VLESS, VMess, Trojan, Shadowsocks (all panel transports/securities), Hysteria2, WireGuard | Xray-core 26.11.9 in the app (gomobile AAR) |
| `ikev2` | IKEv2 cert mode (EAP-MSCHAPv2) | Android's built-in client (`Ikev2VpnProfile`, Android 11+) |
| `none` (`plain_unencrypted`) | VLESS without TLS/REALITY/encryption and Trojan without TLS to a public address | Xray ≥ 26.11 refuses them (the traffic would cross the internet unencrypted); listed with the reason |
| `none` | IKEv2 PSK + EAP, L2TP/IPsec, IPsec XAuth PSK | listed with the reason: Android offers apps no API for L2TP/XAuth (the system "legacy VPN" types are not available to apps) and its IKEv2 client has no PSK + EAP mode. These remain usable with OS profiles / strongSwan. |
| `none` (`ikev2_server_id`) | IKEv2 cert mode whose server address (identity) differs from the host address | Android's built-in client expects the server to identify as the address dialed (real test: charon "no matching peer config"). Use the host's own domain as the core's server address (the per-IP cores of the IP pool already do). |
| `none` (`ikev2_cert_ecdsa`) | IKEv2 cert mode with an ECDSA certificate (source panel, custom, or a self-signed one made before v1.3.0) | Android's built-in IKEv2 verifies RSA signatures only (real test: "Unrecognized ASN.1 objects for Signature algorithm and Hash"). Self-signed IKEv2 certificates are RSA-2048 from v1.3.0 (an older one: **regenerate**, then reinstall the iOS/strongSwan profile), and agent v1.3.0 obtains RSA Let's Encrypt certificates for `acme` cores. The panel's own certificate (source `panel`) is ECDSA. |

Every Xray variant the panel can produce is validated against Xray's own
parser in CI (`android/engine` tests load the golden file generated by
`internal/subscription` tests), and VLESS-ws, VMess, Shadowsocks (AEAD and
2022) and WireGuard carry real traffic through the engine in tests.

## Usage: what is counted and in which unit (Z-03)

- **Counted**: the bytes a node's engine forwards for the user in both
  directions: proxied payload for Xray and Hysteria2; for WireGuard,
  IKEv2/IPsec and L2TP/PPP the IP packets inside the tunnel (inner IP and
  TCP/UDP headers included, outer encapsulation — UDP/ESP/WireGuard
  headers — not). DNS queries through the tunnel count like any traffic.
  Measured: an in-app IKEv2 download of 21.0 MB was counted as 22.4 MB
  (headers and background traffic of the phone), 300 MB per user over
  VLESS as payload + ~460 B (test evidence).
- **Units**: binary everywhere — 1 KB = 1024 bytes, 1 MB = 1024 KB,
  1 GB = 1024 MB — in the panel (quota entered in GB = 2^30 bytes), on the
  subscription page and in the app. The app writes sizes exactly like the
  subscription page ("3.25 GB" / "۳٫۲۵ گیگابایت"; tests `TestPageBytes`
  and the app's `FormatTest` use the same values). The panel's admin pages
  show two decimals ("3.25 GB"), the same unit.

## VPN behaviour

* **Routes**: 0.0.0.0/0 and ::/0 into the TUN. IPv6 is blocked inside the
  tunnel (the panel's endpoints are IPv4; an IPv6 flow must neither leave
  outside the VPN nor fail open). DNS queries go to the TUN resolver and are
  answered through the proxy (`queryStrategy UseIPv4`).
* **Engine sockets** are protected (`VpnService.protect`) so they use the
  real network.
* **Kill switch**: Android's *Always-on VPN* + *Block connections without
  VPN* (the app links to the setting and shows whether lockdown is on).
  During an in-app reconnect the TUN stays up, so traffic is blocked, not
  leaked.
* **State machine**: Disconnected → Connecting → Connected →
  (Reconnecting)* → Disconnected. A disconnect by the user (button,
  notification, tile) is final; auto reconnect (default on, switchable)
  only restores a connection the user wanted. Backoff 1, 2, 4, 8, 15, 30 s.
  Network changes restart the engine at once.
* **Panel checks**: `state` before connecting (concurrent session limit,
  account state) and every 5 minutes while connected. An unreachable panel
  does not block connecting: the data plane enforces quota, expiry and
  revocation anyway.
* **Mock location** (optional, off by default, admin can hide it): after
  connecting, the app asks the panel for the exit IP (`whoami`, through the
  tunnel) and the location the panel stores for that pool IP
  (`node_ips.geo`, set by the admin: *Nodes → IPs → location*). It feeds
  that city-level location to Android's test providers, which works only if
  the user selects Vaslid VPN as *mock location app* in Developer options.
  Stopping removes the providers.

## Downloads

* The subscription page's button POSTs for a **ticket** (CSRF bound to the
  subscription token); reloading the page counts nothing.
* The first GET of a ticket counts the download (per user per day, plus
  optional per IP and per browser-cookie limits) in one SQLite transaction:
  parallel requests cannot pass the limit. HEAD, `Range` and resumed
  requests of the same ticket are free for its 30 minutes.
* Day boundary: 00:00 in the configured time zone (default UTC).
* Panel-wide concurrent download slots (default 8) and an optional per
  download rate limit.
* Admin: reset a user's counter, see 14 days of history.
* APK files are **not** in panel backups (size): after a restore the
  release list shows `file_present: false` until the APK is uploaded again.

## Releases and updates

* *App → Releases*: upload an APK; the panel reads package, version and the
  v2/v3 signing certificate. A release signed by another key than the active
  one is refused (it could not update installed apps and may be forged).
  Activate one release per flavor; mark it mandatory to block older apps
  (`min_version_code` in settings blocks too).
* Direct builds update in place: `update-ticket` → download → the app checks
  sha256 and that the signer equals its own → PackageInstaller.
* Pre-releases share the version code of the version they lead to
  (1.1.0-rc.1, 1.1.0-rc.2 and 1.1.0 are all 1001000). With equal codes the
  app compares the version names in semantic-version order (rc.1 < rc.2 <
  1.1.0), so a device on an RC is offered the next RC and the stable
  release, never an older build (from app 1.1.0-rc.2; rc.1 itself only
  compares codes, so a device on rc.1 needs the next build installed once
  by hand).
* Play builds (`play` flavor, AAB) update through Google Play; Play re-signs
  APKs, so they carry no stamp.
* **Google Play Protect** (certified Android devices, protections on):
  the first install or update of an APK Google has not seen shows "App
  scan recommended". The valid path is **Scan app**: Play Protect sends
  the APK to Google, and when the scan says it is safe, it offers
  **Install** (measured on the emulator with Play Protect on, 1.0.0 →
  1.1.0-rc.1 in-app update: scan ≈ 40 s, verdict SAFE, install allowed,
  session kept). Users should choose *Scan app*, not turn Play Protect off.
  Android also asks once for "Install unknown apps" for Vaslid VPN (the
  app is the installer of its own updates). The lasting fix is the owner's
  Android developer verification (known gap 58).

## Signing

The release key is created and kept **outside the repository**
(`~/.config/vaslid/android/vaslid-release.jks` and
`~/.config/vaslid/android-signing.properties`, mode 600). It never goes to
CI: CI builds and tests the debug variants only, and the release APK/AAB
are built and signed on the owner's machine with `scripts/android/build.sh`.
Losing the key means installed apps cannot be updated: keep an offline
backup. For Google Play, enrol in Play App Signing with this key as upload
key.

## Building

```
cd android/engine && gomobile bind -target=android/arm64,android/arm,android/amd64 \
   -androidapi 26 -javapkg com.vaslid -trimpath -ldflags="-s -w -buildid= -checklinkname=0" \
   -o ../app/libs/vaslid-engine.aar .
cd android && ./gradlew :app:assembleDirectRelease -Pvaslid.version=1.0.0
```

`scripts/android/build.sh` does both and writes to `dist/android`. Needs Go,
the Android SDK (platform 37.1), NDK r30 and JDK 17+.

## Release assets and how to check them

Attached to the panel release on GitHub (same tag), next to the panel files:

| File | What |
|---|---|
| `Vaslid-VPN-<v>.apk` | direct APK (self-update, panel stamp added by the panel at download) |
| `Vaslid-VPN-<v>-play.aab` | Play bundle (upload to Play; Play re-signs) |
| `Vaslid-VPN-<v>.sbom.cdx.json` | SBOM, CycloneDX 1.5: Go modules compiled into the engine and the release runtime classpath (`scripts/android/sbom.py`) |
| `Vaslid-VPN-<v>-THIRD_PARTY_NOTICES.txt` | licences of the bundled code (the same text the app shows under Account → Licences) |
| `Vaslid-VPN-SIGNER.txt` | SHA-256 of the APK signing certificate |
| `Vaslid-VPN-SHA256SUMS` | sha256 of the files above |

```
sha256sum -c Vaslid-VPN-SHA256SUMS
apksigner verify --print-certs Vaslid-VPN-<v>.apk | grep SHA-256   # must equal Vaslid-VPN-SIGNER.txt
```

Provenance: the panel and node files carry GitHub build attestations
(`gh attestation verify`); the app files do not, because they are built and
signed outside CI (the key never goes to GitHub). Their proof of origin is
the APK signature (the certificate in `Vaslid-VPN-SIGNER.txt`, the same one the panel
checks for every uploaded release and the app checks before an update).
