# Vaslid VPN on Google Play: readiness (Z-37)

Persian summary: نسخه Play برنامه (flavor `play`، فایل AAB) آماده بارگذاری
است، اما انتشار در Google Play کار مالک است: حساب توسعه‌دهنده تأییدشده،
فرم VPN Service، فرم Data safety، سیاست حریم خصوصی روی یک نشانی عمومی و
تصمیم درباره قابلیت «موقعیت مکانی شبیه‌سازی‌شده» (پایین‌تر). این سند پاسخ‌های
فنی همه فرم‌ها را از روی کد برنامه آماده کرده است.

Status: the build is ready (`scripts/android/build.sh VERSION` → `dist/android/*.aab`);
**publishing is an owner action** (developer account, forms, listing). Nothing
here was submitted to Google. Facts below are taken from the code
(`android/app`, `docs/app-api.md`); re-check them after any app change.

## 1. Build

| Item | Value |
|---|---|
| Package | `com.vaslid.vpn` |
| Flavor | `play` (no self-update, no `REQUEST_INSTALL_PACKAGES`, no stamped panel address) |
| Format | Android App Bundle, release-signed with the upload key (`docs/app.md` §signing; enrol in Play App Signing) |
| minSdk / targetSdk | 26 / 37 |
| In-app IKEv2 / IPsec XAuth | IKEv2 with a server certificate: Android's own client (`Ikev2VpnProfile`, Android 11+). IKEv2 PSK/PSK+EAP/EAP and IPsec XAuth: the app's own strongSwan charon helper (since 1.1.0; `libvaslidcharon.so`, GPL-2.0+, every ABI of the AAB). The complete corresponding source is a release asset (`Vaslid-VPN-<v>-ipsec-helper-source.tar.gz`); keep it available as long as the AAB is distributed |
| Third-party SDKs | none for analytics, ads, crash reporting or tracking. Engine: Xray-core (MPL-2.0), Go modules, strongSwan (GPL-2.0+), OpenSSL (Apache-2.0); notices in the app (About → Legal → Licences) |
| Checked for 1.1.0-rc.1 | AAB manifest: no `REQUEST_INSTALL_PACKAGES`; permissions INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE(+SPECIAL_USE), POST_NOTIFICATIONS, ACCESS_MOCK_LOCATION (§5), BIND_VPN_SERVICE/BIND_QUICK_SETTINGS_TILE (service protection); targetSdk 37; signer = the 1.0.0 release key |

## 2. Permissions and why

| Permission | Use |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | connect to the user's own panel and VPN servers; follow network changes for reconnects |
| `BIND_VPN_SERVICE` (service) | the VPN itself (`VpnService` for Xray/WireGuard/Hysteria2 endpoints; `VpnManager` platform profile for IKEv2) |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE` | the running VPN connection with its notification (subtype declared in the manifest: VPN) |
| `POST_NOTIFICATIONS` | connection notification with a disconnect action |
| `ACCESS_MOCK_LOCATION` | optional "location of the server" feature (§5); only works when the user selects the app as mock location app in Developer options |
| Quick Settings tile (`BIND_QUICK_SETTINGS_TILE`) | connect/disconnect tile |

## 3. VPN Service declaration (Play Console → App content → VPN service)

- Core functionality: the app is a VPN client for the user's own Vaslid
  panel; the VPN is the app's main purpose.
- The app does not collect personal or sensitive data through the VPN, does
  not redirect or manipulate user traffic for monetisation, and shows no
  ads. Traffic goes only to the servers of the panel the user signed in to.
- Encryption: all in-app protocols are encrypted (REALITY/TLS, Shadowsocks
  AEAD/2022, VMess, WireGuard, Hysteria2/QUIC, IKEv2/IPsec); unencrypted
  VLESS/Trojan endpoints are listed as not usable.

## 4. Data safety form (answers from the code)

Data goes only to **the panel the user signs in to** (operated by the
service provider, not by the app developer); the developer receives
nothing. All requests use HTTPS.

| Data type (Play category) | Collected? | Purpose | Notes |
|---|---|---|---|
| Device or other IDs | Yes | App functionality, account management (device limit, revocation) | a per-install key pair in Android Keystore (public key + Key Attestation chain sent at login) |
| Device info: model, Android version, app version | Yes | Account management (device list for the provider and the user) | sent at login |
| App activity: connection state (connecting/connected/disconnected), protocol and server chosen | Yes | App functionality (session limit), account management | `POST /state` |
| IP address | Processed by the panel (request origin; `GET /whoami` returns the exit IP) | App functionality (shows the verified exit IP, server location) | not stored by the app |
| Approximate location | No (the app does not read the device location) | | the mock location feature writes a location, it does not read one |
| Personal info (name, email, phone), contacts, files, messages, browsing history, web traffic content | No | | the panel counts bytes per user, not content |

- Data is encrypted in transit: yes. The user can request deletion: through
  the provider (the panel admin deletes the device or account); logging out
  deletes the app's tokens on the device and the panel.
- No data is shared with third parties by the app.

## 5. Mock location — owner's decision before Play

The app can set Android's location to the chosen server's location (only
after the user selects Vaslid VPN as "mock location app" in Developer
options; providers are removed on disconnect). Google Play policy treats
apps that falsify location with care; the feature is user-initiated and
disclosed in the app. **Decision for the owner**: keep it in the `play`
flavor (explain it in the listing and review notes) or build the Play
flavor without it. The `direct` APK is not affected.

## 6. Privacy policy (text to host on a public URL)

> **Vaslid VPN — privacy policy**
>
> Vaslid VPN is a client for a Vaslid panel run by your VPN provider. The
> app sends data only to that panel, over HTTPS: a key generated on your
> device (and Android's attestation of it), your device model and Android
> and app versions, and the connection state (connecting/connected/
> disconnected, protocol and server). Your provider uses this to manage
> your account, your devices and session limits. Your VPN traffic goes to
> the provider's servers; the provider counts how many bytes you use, not
> what you send. The app contains no advertising, analytics or tracking
> code and the app's developer receives no data. To delete your data, ask
> your provider; signing out removes the app's credentials. Contact: (the
> owner's support address).

## 7. Listing assets

- Icon: launcher icons in `android/app/src/main/res` (adaptive,
  monochrome); export the 512×512 PNG from the SVG sources in
  `internal/brand/files/logo/`.
- Screenshots: the emulator screenshots of the three tabs (fa and en) can be
  retaken from the `vaslid-test` AVD; Play needs at least 2 phone
  screenshots.
- Content rating questionnaire: utility app, no user-generated content.

## 8. Owner checklist

1. Verified developer account (also needed for the direct APK from 2026/27,
   known gap 58).
2. Create the app, enrol in Play App Signing with the upload key.
3. Upload the AAB from the release (`Vaslid-VPN-<version>.aab`), internal
   testing track first.
4. Fill VPN Service, Data safety (§3–4), host the privacy policy (§6).
5. Decide on mock location (§5).
