# Vaslid charon helper (GPLv2+)

A separate program that the Vaslid VPN Android app starts for **IKEv2
PSK + EAP** and **IKEv1 PSK + XAuth** connections, which Android's own VPN
API does not offer. It is strongSwan's IKE daemon (charon) with its
user-space ESP (libipsec) and a small bridge (`jni/vaslid/`) that talks to
the app over a local socket:

- the app's `VpnService.protect()` for charon's IKE sockets (descriptor
  passed over the socket),
- the TUN device: charon reports the virtual IP, DNS servers and routes;
  the app builds the interface with `VpnService.Builder` and passes the
  descriptor back,
- connection state (up, down, authentication failures, unreachable).

No root, no hidden API, no custom cryptography (OpenSSL). The app only
accepts a peer with its own UID on a randomly named abstract socket.

## Licence

This directory is licensed under the **GNU General Public License,
version 2 or later** (see `COPYING`), like strongSwan. Parts of
`jni/vaslid/` are adapted from strongSwan's Android frontend
(`src/frontends/android/app/src/main/jni/libandroidbridge`, tag 6.1.0);
the original copyright notices are kept in each file. The app talks to the
helper only through the socket protocol described in `jni/vaslid/ipc.h`.

The binaries in the app (`lib/<abi>/libvaslidcharon.so`,
`libstrongswan.so`, `libcharon.so`, `libipsec.so`) are built from:

| Component | Version | Source | SHA-256 of the release archive |
|---|---|---|---|
| strongSwan | 6.1.0 | https://download.strongswan.org/strongswan-6.1.0.tar.bz2 | `fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4` |
| OpenSSL (statically linked) | 3.5.10 | https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz | `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03` |
| bridge | this directory | `jni/vaslid/` | — |

When the pins were set (2026-12-05) the release signatures were verified:
strongSwan with the strongSwan release key (Andreas Steffen,
`948F 158A 4E76 A27B F3D0 7532 DF42 C170 B34D BA77`), OpenSSL with the
OpenSSL release key `C46E D3F2 CBEF DA1F DAAD A442 64ED 7B1D CCE7 1CB2`
listed in OpenSSL's `doc/fingerprints.txt`. `build.sh` refuses archives
with another checksum.

OpenSSL is licensed under the Apache License 2.0, which is compatible with
GPLv3; strongSwan's licence (GPLv2 or later) permits distribution under
GPLv3 terms for the combined helper binaries.

## Build

    ANDROID_HOME=… android/charon/build.sh [arm64-v8a armeabi-v7a x86_64]

Output: `android/app/src/main/jniLibs/<abi>/` (not committed; the release
script and CI run this before Gradle). The helper is an executable named
`lib*.so` so that Android installs it with the app's native libraries,
the only place an app may execute files from (`useLegacyPackaging`).
