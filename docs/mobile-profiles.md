# Mobile profiles: Connect On Demand, Always-on, kill switch

Persian summary: پنل برای IKEv2 دو پروفایل اپل می‌سازد: معمولی و «On Demand»
(اتصال خودکار در Wi‑Fi و داده همراه و پس از تغییر شبکه/ری‌استارت). این Kill
Switch نیست: تا برقراری دوباره اتصال، برنامه‌ها ممکن است مستقیم به اینترنت
وصل شوند. قفل کامل («Always-On VPN» اپل) فقط روی آیفون Supervised با MDM ممکن
است. در اندروید «VPN همیشه روشن» و «مسدود کردن اتصال‌های بدون VPN» تنظیم
سیستم‌عامل است که کاربر خودش روشن می‌کند؛ فایل اشتراک نمی‌تواند آن را فعال کند.

## What the panel provides

| Client | File / link | Automatic (re)connect | Blocks traffic without VPN |
|---|---|---|---|
| iOS/iPadOS/macOS, IKEv2 | `.mobileconfig` (standard) | no (manual) | no |
| iOS/iPadOS/macOS, IKEv2 | `-ondemand.mobileconfig` (v1.1.0) | yes: Wi-Fi, cellular, any network; after a network change, sleep or reboot (MOBIKE enabled) | **no** (Connect On Demand is not a kill switch) |
| iOS, Always-On VPN | — | — | only on a **supervised** device: Apple's Always-On VPN (`VPNType` AlwaysOn, IKEv2) installed by an MDM; not offered by the panel |
| Android, strongSwan (IKEv2) | `.sswan` | strongSwan + Android "Always-on VPN" | yes, with Android's "Block connections without VPN" (the user turns both on) |
| Android, Hiddify/v2rayNG etc. (VpnService apps) | subscription link | Android "Always-on VPN" for that app | yes, with "Block connections without VPN" |
| Android, built-in VPN (IKEv2/IPSec) | text details | depends on the OEM's built-in client | Android 12+ built-in IKEv2 clients can be set always-on on most devices |
| L2TP/IPsec (built-in) | text details | iOS removed L2TP; recent Android removed L2TP from the built-in client | no — reconnection is **not** a kill switch |
| WireGuard app | `.conf` / QR | WireGuard's on-demand (iOS) / Always-on (Android) | Android: with "Block connections without VPN"; iOS: no |

The on-demand profile's rules (IKEv2 dictionary):

```xml
<key>OnDemandEnabled</key><integer>1</integer>
<key>OnDemandRules</key>
<array>
  <dict><key>InterfaceTypeMatch</key><string>WiFi</string><key>Action</key><string>Connect</string></dict>
  <dict><key>InterfaceTypeMatch</key><string>Cellular</string><key>Action</key><string>Connect</string></dict>
  <dict><key>Action</key><string>Connect</string></dict>
</array>
<key>DisconnectOnIdle</key><integer>0</integer>
```

Both profiles have their own identifiers, so a user can install both and
choose in Settings → VPN. The user can turn "Connect On Demand" off in the
VPN's settings at any time.

## Android: turning on Always-on and the block (guide for users)

1. Settings → Network & internet → VPN (Samsung: Connections → More
   connection settings → VPN).
2. Tap the gear next to the VPN app (strongSwan, Hiddify, WireGuard, …).
3. Turn on **Always-on VPN** and **Block connections without VPN**.

The subscription page shows this text next to IKEv2 configs. The panel
cannot turn it on (it is an OS permission; enterprise devices can force it
with an MDM).

## What was tested

- Profile generation: unit test (valid XML/plist, on-demand rules present
  only in the on-demand profile, distinct identifiers). The standard profile
  still works with the IKEv2 test harness (it parses the profile:
  `tests/real/ippool/ike_test.sh`).
- **Owner's manual test on a real phone after the v1.1.0 release:
  successful** (reported by the owner; device model, OS version and the
  individual steps were not recorded here and are not assumed).
- Not run by the development sessions on any physical device: Connect On
  Demand behaviour after network changes, sleep and reboot, Always-on and
  the block, DNS/IPv6 leaks on phones (docs/known-gaps.md, items 46–47).

## v1.2.0
- IKEv2 cores are per IP: every IP has its own connection, server identity
  and certificate, so the subscription page offers one profile (standard
  and on-demand) per IKEv2 host; a profile only works on the IP it was
  made for. Profile generation is unchanged (same unit tests); on a real
  client the per-IP IKEv2 profiles were checked with the strongSwan harness
  (test-evidence session 11), not on a phone.
- No claim changed: Connect On Demand is still not a kill switch.
