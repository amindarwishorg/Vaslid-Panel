# Test evidence

## Session 19 — v1.6.0 / Vaslid VPN 1.3.0 development (2026-12-13)

Environment: test panel (Hetzner `paneltest`, v1.5.0), exit nodes `hetzner-node` and
`aws-california` (us-west-1), relay `relay-tun` (`tun.vaslid.com`); tunnel 1 WireGuard
engine → EIP1 50.18.100.223, tunnel 2 IPsec engine → EIP2 54.193.133.191, both strict.
Client = the test panel host, in a network namespace NAT'ed like a mobile network
(`tests/real/client/tunwg.sh`, `tunipsec.sh`); observer `vt-echo` on the panel host
(receiver-counted upload). Kind of test: **real servers, real client software**
(wireguard-go = the userspace WireGuard of Android clients; strongSwan 5.9.13 charon =
a kernel-IPsec client like Android's built-in VPN), access network **simulated** only
in one respect: ICMP "fragmentation needed" dropped on the client (`noicmp`).

### V-01/V-02/V-03 Tunnel root cause: DF packets larger than the tunnel MTU

Owner reported (Android 1.2.0, physical phone): IKEv2 and WireGuard through a tunnel do
not work, direct IKEv2 does. Reproduced on the real relay path:

| Client (through the relay) | Client MTU | ICMP | Exit IP | DNS | Upload 8 MB (receiver) | Download 20 MB | HTTPS POST 64 kB |
|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), tunnel 1 | 1360 (panel's value) | yes | 50.18.100.223 | ok | 8 000 000 B, 4.3 s | 20 MB, 5.3 s | 200 |
| same | 1360 | **no** | 50.18.100.223 | ok | 8 000 000 B, 4.3 s | 20 MB, 5.4 s | 200 |
| same | **1420** (stale/manual config, clients ignoring the hint) | **no** | 50.18.100.223 | ok | **0 B (30 s timeout)** | 20 MB, 5.4 s | **FAIL** |
| IKEv2 EAP (kernel IPsec), tunnel 2 | path default (1500) | yes | 54.193.133.191 | ok | 8 000 000 B, 6.5 s | 20 MB | 200 |
| same | path default | **no** | 54.193.133.191 | ok | **0 B (30 s timeout)** | 20 MB | **FAIL** |
| same | inner 1360 | no | 54.193.133.191 | ok | 8 000 000 B, 4.7 s | 20 MB, 5.3 s | 200 |
| XAuth PSK (kernel IPsec, IKEv1), tunnel 2 | path default | **no** | 54.193.133.191 | ok | **0 B (30 s timeout)** | 20 MB, 5.2 s | **FAIL** |

Symptom = owner's report: connected, the exit IP and DNS work, downloads work, every
upload and HTTPS POST stalls. Cause: VPN clients send full-size UDP with DF set
(userspace WireGuard; ESP-in-UDP copies DF from the inner TCP packet); the relay's
tunnel carries 1420 (WireGuard) / 1400 (IPsec); the relay drops the packet and sends
ICMP "fragmentation needed", which the client never receives on networks that filter
ICMP (common on mobile networks). v1.5.0 lowered the MTU only in the configurations the
panel generates, which native clients (Android's built-in IKEv2/IPsec), old downloaded
configs and manual setups do not use.

Fix (agent, `RenderTunnelDF`): an nftables table `ip vaslid_tun` on the relay clears DF
on packets carrying a tunnel mark (prerouting, priority mangle+10, before the forward
MTU check). The relay fragments them inside the encrypted tunnel; the underlay never
carries IP fragments; the exit reassembles. Kernel lab first (`dflab.sh`, netns only,
Ubuntu 24.04 kernel): 0/20 DF datagrams of 1472 B through a 1420 link without the rule,
20/20 with it. Root CI test `TestRealTunnelDFClear` does the same with the rendered table.

After deploying the dev agent (v1.6.0-dev.354, 27a8f84) on the relay only:

| Client | MTU | ICMP | Exit IP | Upload 8 MB | Download 20 MB | HTTPS POST |
|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), tunnel 1 | 1420 | no | 50.18.100.223 | 8 000 000 B, 4.x s | 20 MB, 5.2 s | 200 |
| IKEv2 EAP kernel client, tunnel 2 | path default | no | 54.193.133.191 | 8 000 000 B, 4.x s | 20 MB, 5.4 s | 200 |
| XAuth kernel client, tunnel 2 | path default | no | 54.193.133.191 | 8 000 000 B, 4.6 s | 20 MB | 200 |

### V-04 L2TP/IPsec through a tunnel; V-01 IKEv2 through the WireGuard engine

L2TP/IPsec (kernel transport-mode SA + xl2tpd + pppd in the client netns, ICMP filtered),
user ded1, EIP2 via tunnel 2 (IPsec engine), relay with the fix:

| PPP MTU | Exit IP | DNS | Upload 8 MB | Download 20 MB | HTTPS POST |
|---|---|---|---|---|---|
| 1400 | 54.193.133.191 | ok | 8 000 000 B, 4.x s | 20 MB, 6.x s | 200 |
| 1500 | 54.193.133.191 | ok | 8 000 000 B, 4.3 s | 20 MB, 6.x s | 200 |

First data transfer of L2TP through the IPsec engine (v1.5.0: rendered only).

Bug found while moving UDP 500/4500 to the WireGuard engine: a **disabled** tunnel kept
its relay ports (query and the unique index of `tunnel_ports`), so tunnel 1 logged
"port 500/udp held by another tunnel" every cycle and never carried IPsec. Fixed: only
enabled tunnels hold ports, an enabled tunnel takes a port kept by a disabled one
(`TestRelayPortsOfDisabledTunnelFree`; panel v1.6.0-dev.356). After the fix, tunnel 1
(WireGuard engine, scope all, tunnel 2 disabled), user shared1, IKEv2 EAP kernel client:

| ICMP | Exit IP | Upload 8 MB | Download 20 MB | HTTPS POST |
|---|---|---|---|---|
| no | 50.18.100.223 | 8 000 000 B, 4.65 s | 20 MB | 200 |
| yes | 50.18.100.223 | 8 000 000 B, 4.61 s | 20 MB, 5.3 s | 200 |
| WireGuard MTU 1420, no ICMP (regression) | 50.18.100.223 | 8 000 000 B, 4.26 s | 20 MB, 5.3 s | 200 |

Then restored: tunnel 1 selected cores 41–45, tunnel 2 enabled again (took 500/4500 back).

### V-10…V-13 AWS hot-add (us-west-1, c7i-flex.large, node aws-california)

Baseline: one ENI (eni-0829…, enp39s0), main 172.31.27.86 → 18.145.66.11, EIP1
172.31.22.180 → 50.18.100.223, EIP2 172.31.27.161 → 54.193.133.191 (both tunnelled
through the relay), instance limits 3 ENIs × 10 IPv4.

**Reproduction of the owner's report (agent v1.5.0, then dev builds).**
1. Secondary private IP 172.31.19.95 + EIP3 13.56.44.151 on the existing ENI, DNS
   ip3.californiatest.vaslid.com. Discovery listed it as `(not configured)` and **sync
   skipped it silently** (owner: "partial IP detection"). Configured by hand like the
   owner (`ip addr add`), sync added it (IP 6).
2. The wizard without a domain: non-TLS variants ok. With the domain and TLS variants:
   **every xray core of the IP (REALITY, VMess-WS, SS included) and hysteria2 were
   reported ✗ error** "obtaining a Let's Encrypt certificate (in progress)" although the
   certificate came ~10 s later (owner: "TLS error").
3. A node-wide core on port 80 (VLESS-WS moved to 80, as an admin may do): every order
   failed, `acme ... err="port 80 unavailable: listen tcp :80: bind: address already in
   use"`, TLS cores served the self-signed certificate (owner: "port busy" + TLS errors).
   With a core bound to the new IP's port 80 only, the order still succeeded.

**Fixes (dev.358–364) and real results.**
| Check | Result |
|---|---|
| Port 80 held node-wide by xray, new ACME order for ip3 (agent dev.358) | `acme: port 80 busy, challenge redirected addresses=172.31.19.95`, certificate obtained in 3.7 s, no `vaslid-acme-80` rule left; `openssl s_client` on 13.56.44.151:443: issuer Let's Encrypt YE1 |
| `TestRealACMERedirect80` (root, netns, relay host) | PASS (challenge via redirect, pass-through to the real listener, no rule after undo) |
| *Configure on the node OS* for 172.31.19.95 after removing it (owner's case, agent dev.360) | `{"iface":"enp39s0","prefix":20}` (prefix from the subnet in IMDS); `os-addrs.json` written |
| Address removed, agent restarted (reboot persistence) | re-added after 2 s |
| New ENI eni-0af5… (vaslid-ca-eni2, device 1) + EIP4 13.56.219.193 on 172.31.26.73 | Ubuntu brought enp40s0 up by DHCP (metric 200); sync added IP 7 (`ready`) |
| Wizard on IP 7 with domain ip4.californiatest.vaslid.com (panel dev.361), certificate removed first | "… issuing Let's Encrypt certificate", "✓ valid certificate issued", vless-ws-tls `cert_verified=true` |
| Readiness (`GET /nodes/2/ips`) | main/IP2/IP3/IP6 `online`, IP 7 `ready` before cores |

Real traffic from the panel host (`tests/real/client/ipcheck.sh`, xray/hysteria clients with
certificate verification, upload counted by the receiver vt-echo), user shared1:

| IP | Configs | Exit IP | Upload 8 MiB | Download 20 MiB | HTTPS POST |
|---|---|---|---|---|---|
| EIP4 13.56.219.193 (new ENI) | 6 xray (trojan-tcp-tls, vless-tcp-reality, vless-tcp-tls, vless-ws-tls, vmess-ws, ss-2022) + hysteria2 (LE cert) | 13.56.219.193 ×7 | 8 388 608 B ×7 | 20 971 520 B ×7 | 200 ×7 |
| EIP3 13.56.44.151 (existing ENI) | same 6 xray + hysteria2 | 13.56.44.151 ×7 | 8 388 608 B ×7 | 20 971 520 B ×7 | 200 ×7 |
| EIP4 | WireGuard (wireguard-go, MTU 1420, ICMP filtered) | 13.56.219.193 | 8 000 000 B, 4.4 s | 20 MB, 5.3 s | 200 |
| EIP4 | IKEv2 EAP (kernel) | 13.56.219.193 | 8 000 000 B | 20 MB, 5.5 s | 200 |
| EIP4 | XAuth PSK (kernel) | 13.56.219.193 | 8 000 000 B, 4.9 s | 20 MB | 200 |
| EIP4 | L2TP/IPsec (PPP MTU 1400) | 13.56.219.193 | 8 000 000 B | 20 MB, 7.x s | 200 |

Hysteria2 on EIP3 was created before the IP had a domain and kept its self-signed
certificate (`insecure` link): documented in `docs/add-ip-guide.md` (domain first).
No stop/start of the instance.

### V-14 Hetzner: new Floating IP on an online node (nbg1, Vaslid-Node-Test)

New FIP vaslid-test-fip2 167.233.177.86 assigned with `hcloud floating-ip assign` (the
existing fip1 167.233.191.168 kept). Without a Hetzner token in the test panel, the IP was
added by hand (public = local, kind floating, domain fip2.hztest.vaslid.com): the agent
(dev.363) put 167.233.177.86/32 on eth0 within seconds (pool logic since v1.0.1), readiness
`ready`. Wizard (all variants): 12 cores ✓, Let's Encrypt waited for and issued,
`cert_verified=true` on 10443/12443/20000. Real traffic (panel host → Nuremberg):

| Configs | Exit IP | Upload 8 MiB | Download 20 MiB | HTTPS POST |
|---|---|---|---|---|
| 6 xray + hysteria2 (LE cert) | 167.233.177.86 ×7 | 8 388 608 B ×7 | 20 971 520 B ×7 | 200 ×7 |
| WireGuard (MTU 1420, no ICMP) | 167.233.177.86 | 8 000 000 B, 0.09 s | 20 MB, 0.22 s | 200 |
| IKEv2 EAP / XAuth / L2TP (kernel clients) | 167.233.177.86 ×3 | 8 000 000 B ×3 | 20 MB ×3 | 200 ×3 |

### V-15/V-16 Xray version manager (real, AWS node, agent/panel dev.366–367)

Release list from GitHub (20 newest, real): v26.11.9 … v26.2.4; GHSA-5wf9-h793-w73c
(`>= v26.1.13`, patched `>= v26.7.11`) marks v26.1.13–v26.6.27 (first build showed every
release from v26.1.13 as vulnerable: GitHub gives only the lower bound; fixed, dev.367).

| Step | Result |
|---|---|
| Install v26.10.31 (downgrade from bundled v26.11.9) | 7 s: download, SHA2-256 from `.dgst` ok, `run -test` ok, drop-in `50-vaslid-xray-version.conf`, restart, smoke ok; `ps`: `/var/lib/vaslid-agent/xray-versions/v26.10.31/xray run …` |
| Real traffic on v26.10.31 | EIP4: 7/7 PASS (6 xray + hysteria2), main IP: 11/11 PASS |
| Install v26.2.6, then v26.2.4 (oldest listed, pre-release) | both switched, EIP4 7/7 PASS each → `MinCompatible = v26.2.4` (oldest verified) |
| Rollback | v26.2.4 → v26.2.6 (previous) |
| Auto on + round | `updated v26.2.6 -> v26.11.9`; second round `up to date (v26.11.9)` |
| Auto off + round | no node touched |
| Node status after each switch | online, `xray_version` follows, no apply error |

Automatic rollback on a failing smoke test, checksum mismatch, config rejected, lock,
staged stop at the first failed node: unit/integration tests (`TestXrayInstallFailures`,
`TestXrayManagerAPI` with two real agents). Not reproduced on the real node: every listed
official release passed the node's config test.

### V-27 TCP half-close on current Xray (`TestXrayHalfClose`, panel host)

| Xray (official binaries, checksum verified) | Control exchange | Answer after half-close |
|---|---|---|
| v26.11.9 | GOT 16 on VLESS-WS, VMess-WS, SS-2022, SS classic | lost on all four |
| v26.10.31 | same | lost on all four |
| v26.2.6 | same | lost on all four |

Still Xray-core behaviour (known gap 59). On the relay host the control case failed too
(harness only: no netfilter rule there touches local traffic, same test passes on the
panel host), so that run is not counted.

### V-06/V-07 carrier tunnel engines (real relay Vaslid-Tunnel-Test, agents dev.373–375)

New engines `wg-reality` (WireGuard over VLESS+REALITY/TCP) and `wg-hysteria2`
(WireGuard over Hysteria2/QUIC, Salamander, pinned certificate).

- Loopback test with the official binaries (Xray 26.11.9, Hysteria 2 from the
  release bundle): a datagram through the relay side reaches the exit's
  WireGuard port and returns. A relay asking the exit for any other local
  port gets nothing: Xray `blocked`, Hysteria `rejected`.
  - Found: Xray 26.x blocks loopback targets of a freedom outbound by
    default, so the exit sets `finalRules`: allow exactly the WireGuard port.
- Real tunnels on one relay address, next to the existing WG (1) and IPsec (2) tunnels:
  - 3 `wg-reality` → Hetzner FIP2 167.233.177.86
  - 4 `wg-hysteria2` → AWS EIP4 13.56.219.193
  - 5 `wg-reality` → AWS EIP3 13.56.44.151
  - Status active, handshake ages, egress = exit IP.
  - Found: the panel showed "no handshake" because the agent collected
    handshakes for `wireguard` only. Fixed in dev.374.

| Through | Xray (6 configs) | Hysteria2 | WireGuard client | IKEv2 | XAuth | L2TP | Exit |
|---|---|---|---|---|---|---|---|
| wg-reality (3) | 6 PASS | PASS | PASS | PASS | PASS | PASS | 167.233.177.86 |
| wg-hysteria2 (4) | 6 PASS | PASS | PASS (MTU 1220) | PASS | PASS | PASS | 13.56.219.193 |

Each PASS is exit IP + 8 MB upload counted by the receiver + 20 MB download
+ HTTPS POST (ipcheck.sh, tunwg.sh, tunipsec.sh).

**Bug found and fixed (V-09; possible contributor to OWNER REPORTED "IKEv2 tunnel fails").**
When 500/4500 moved from one tunnel to another, the client's IKE retries
kept a relay conntrack entry DNATed to the old exit
(`reply src=167.233.177.86 … mark=0`). The packets went into the new
tunnel and were dropped there: "no answer". `conntrack -D --mark` never
matched, because the relay marks packets, not connections. Since dev.375 the
relay flushes the DNAT entries of every port that leaves or joins a tunnel
(TestTunFlushDNAT). Re-run: IKEv2/XAuth/L2TP pass through tunnel 4; 500/4500
moved back to tunnel 2; carriers show `held_by`.

**Iran-like SIMULATION (not a test from Iran)**
- Setup: tests/real/impair.sh on the relay and the AWS exit, touching only
  traffic between their public addresses; management SSH to the AWS node
  goes through the panel host.
- Client: the panel host, one VLESS-REALITY config per tunnel. Budget:
  120 s for 20 MB down and 8 MB up.

| Profile | WireGuard | wg-reality | wg-hysteria2 |
|---|---|---|---|
| none | 50.7 / 23.6 Mbit/s | 44.0 / 18.4 | 45.6 / 11.2 |
| lossy (80±20 ms, 3 % loss, both ways) | 8.1 / 3.1 | **0.5 / 0.9 (fails)** | 8.8 / 1.6 |
| heavy (150±40 ms, 8 % loss, dup, reorder) | 1.3 / 0.9 (budget missed) | 0.1 / 0.5 | 0.7 / 2.9 |
| udpblock (all UDP relay↔exit dropped) | **dead** | **47.3 / 18.6** | dead |
| wgdpi (WG handshake initiations dropped, both ways, after rekey) | **dead** | 44.4 / 12.8 | 41.1 / 21.3 |

Reading:
- REALITY is the engine for blocked UDP.
- Hysteria2 is the engine for fingerprinted WireGuard and lossy paths;
  under heavy loss it keeps the best upload.
- REALITY must not be used on lossy paths: TCP-over-TCP collapses.

The UI explains this per engine.

### V-08/V-25 several tunnels; backup with 5 tunnels

- 5 tunnels on one relay address, 2 exit nodes, mixed engines. Disabling
  and enabling one tunnel at a time left the others active.
- `vaslid-panel backup` on the test panel, then `backupcheck`:
  - tunnels 5/5, ports 39/39, events 270, all equal;
  - every key decrypts and equals the live keys (WG, IPsec, REALITY and
    Hysteria2 secrets);
  - no key is in the archive in plain text;
  - the archive was deleted afterwards.

### V-36 panel upgrade paths to v1.6.0 (local, scratch data)

The binaries were built from the tags v1.3.0, v1.4.2 and v1.5.0 and from
HEAD (schema 18), and ran on one scratch data directory (TLS off,
127.0.0.1). The data was seeded through the v1.3.0 API: 2 nodes, a group,
Xray core with REALITY / VMess-WS / Trojan-TLS / SS-2022, WireGuard,
Hysteria2, IKEv2, XAuth, L2TP, public and group-only hosts, and 4 users
with quota, expiry, device and speed limits. A snapshot was taken before
and after each upgrade: users, groups, cores, hosts, nodes, and every
user's subscription (items hashed plus the raw body). Each snapshot records
the schema of the binary that served it.

| Path | Result |
|---|---|
| v1.3.0 (13) → HEAD (18) | only the two documented differences: `speed_scope` none → `node` (migration 0014), VMess `scy` (W-51) |
| v1.4.2 (16) → HEAD (18) | identical, subscriptions included |
| v1.5.0 (17) → HEAD (18) | identical, subscriptions included |
| Rollback: v1.5.0 on the migrated data | refuses: "database schema v18 is newer than this binary (v17)" |

The first attempt was invalid: an old panel from the "before" snapshot
outlived the harness's stop, so the "after" snapshot came from the same old
binary. The harness now refuses to start while the port is taken and
records each snapshot's schema.

### V-38 v1.6.0-rc.1 from the official release (tag on 7423aee, PR #17)

The workflow built and published the release (pre-release, 9 assets, build
provenance). The test servers were updated with the published scripts, each
checked against the sha256 in the release notes (`rel_run.sh`):

| Host | Before | After |
|---|---|---|
| test panel | v1.6.0-dev.398 | `update-panel.sh`: pre-update backup, schema v18, "panel v1.6.0-rc.1 is healthy", `vaslid-panel v1.6.0-rc.1 (7423aee)` |
| hetzner-node | dev.404 | `update-node.sh`: `vaslid-agent v1.6.0-rc.1 (7423aee)`, online |
| aws-california | dev.404 | same; the Xray manager's choice was **kept** (drop-in `50-vaslid-xray-version.conf`, xray from `xray-versions/v26.11.9`) |
| relay-tun | dev.403 | same, online |

All five tunnels were `active` after the updates. Vaslid VPN 1.3.0-rc.1 was
built from the same tree (`scripts/android/build.sh`, signer `f9d8b662…`)
and attached to the release.

### V-38 v1.6.0-rc.2 and v1.6.0 (stable) from the official releases (tag 97430ce, PR #18)

- **rc.2** (fix from the rc.1 matrix: Hysteria2 cores follow their IP's domain):
  - `update-panel.sh` and `update-node.sh` (pins from the release notes) on
    the panel and all three nodes, all at `v1.6.0-rc.2 (97430ce)`.
  - At start the panel switched ip3's Hysteria2 core (audit `hysteria2_acme`).
    The client now verifies `sni=ip3.californiatest.vaslid.com` through
    tunnel 5: PASS.
  - Smoke: Xray + Hysteria2 11/12 on each main IP (the missing one is the
    known `vless-ws-none`, gap 61). 32 flows through WireGuard and IKEv2 via
    the relay. L2TP on AWS: upload and HTTPS pass.
- **App in-app update, official asset:**
  1. The test panel downloaded `Vaslid-VPN-1.3.0-rc.1.apk` from the rc.1
     release and checked it against the release's `Vaslid-VPN-SHA256SUMS`.
  2. It was uploaded and activated (release 3).
  3. The emulator ran the official 1.2.0, signed in as ded1. Account tab:
     «نسخه جدید 1.3.0-rc.1 در دسترس است» → update.
  4. The app downloaded the file and checked its signature.
  5. Android asked for "Install unknown apps" and I allowed it. The first
     attempt ended in `install_failed` while the setting was open (as
     documented in session 15).
  6. Android "Update" → Play Protect "App scan recommended" → Scan app →
     "This app looks safe" (~25 s) → Install.
  7. 1.3.0-rc.1, login kept, connected (exit 91.107.255.138). Play Protect
     stayed on.
- **v1.6.0 stable**, tagged on the rc.2 commit:
  - The workflow published it as the latest release, with 9 panel/node
    assets.
  - `gh attestation verify`: OK (SLSA v1, signer
    `release.yml@refs/tags/v1.6.0`). The downloaded bundles match
    `SHA256SUMS`.
  - Panel `v1.6.0 (97430ce) schema v18` healthy. hetzner-node,
    aws-california and relay-tun run `vaslid-agent v1.6.0`, online.
  - All five tunnels are active. The AWS node's Xray manager choice was kept
    (`xray-versions/v26.11.9`).
  - Smoke: 32 flows through the IPsec tunnel (exit 54.193.133.191,
    247 Mbit/s); WireGuard via the relay (exit 50.18.100.223, upload
    receiver-counted, HTTPS 200).
  - Vaslid VPN 1.3.0 was built from the same tree (signer `f9d8b662…`, the
    same as 1.0.0–1.2.0) and attached to the release: APK, Play AAB, SBOM,
    third-party notices, IPsec helper source, `Vaslid-VPN-SHA256SUMS` and
    `Vaslid-VPN-SIGNER.txt`. Large files needed retries over this uplink
    (GitHub HTTP 408).
- **Kept for the owner:** the panel, the three nodes, FIP1/FIP2, the AWS
  instance with 4 EIPs, the five tunnels (private handover). Removed: relay
  test units, the emulator and its app devices. The protected DNS records
  are unchanged (15 records, same hash as before the session).

### V-37 protocol matrix on v1.6.0-rc.1 (official assets; client = test panel host)

Each check covered: verified exit IP, 8 MB upload counted by the receiver,
20 MB download, HTTPS POST, and TLS verified by the client. Through the
relay, the exit is the tunnel's.

| IP kind / path | Xray (VLESS REALITY tcp/grpc, VLESS TLS ws/tcp/grpc, VMess ws-TLS, Trojan tcp/grpc, SS-2022, SS) | Hysteria2 | WireGuard | IKEv2 | XAuth | L2TP |
|---|---|---|---|---|---|---|
| main, public, Hetzner (pub1) | 10/11 | PASS | PASS | PASS | PASS | PASS |
| main, public, AWS (pub1) | 10/11 | PASS | PASS | PASS | PASS | PASS |
| dedicated Hetzner Floating IP 167.233.191.168 (own1) | 3/3 | PASS | PASS | PASS | PASS | PASS |
| tunnel 1 WireGuard → EIP1 50.18.100.223 (shared1) | 3/3 | PASS | PASS | — | — | — |
| tunnel 2 IPsec → EIP2 54.193.133.191 (ded1, dedicated) | 2/2 | PASS | PASS | PASS | PASS | PASS |
| tunnel 3 wg-reality → Hetzner FIP2 167.233.177.86 | 6/6 | PASS | — | — | — | — |
| tunnel 4 wg-hysteria2 → EIP4 13.56.219.193 | 6/6 | PASS | — | — | — | — |
| tunnel 5 wg-reality → EIP3 13.56.44.151 | 6/6 | **self-signed (insecure=1)** | — | — | — | — |

- The missing config on each main IP is `vless-ws-none` (unencrypted).
  Xray ≥ 26.11 clients refuse it towards a public address: known gap 61,
  client behaviour.
- The rows marked FAIL in the raw output of tunnels 3, 4 and 5 come from my
  port lists. Ports 20003, 20004 and 20006 exist as TCP in one tunnel and as
  UDP in another, so those configs were checked against the wrong tunnel's
  exit. Each of them left through its own tunnel's correct exit with full
  transfers.
- IKEv2, XAuth and L2TP via the relay are carried by the tunnel that holds
  UDP 500/4500 (tunnel 2).
- **Found:** the Hysteria2 core of EIP3 was still self-signed for
  `www.bing.com`. The wizard created it before the IP had a domain, which is
  the same cause as the IKEv2 AUTH_FAILED fixed earlier. Fixed for rc.2
  (`TestHysteria2CoreFollowsIPDomain`, fails without the fix).

### V-24 app behaviours on 1.3.0-rc.1 (emulator `vaslid-test`, ded1)

| Behaviour | Result |
|---|---|
| Tabs (Account / Protocol / Connection) | all three, RTL order |
| Protocol tab | servers hetzner-node and aws-california; groups Xray · 10, Hysteria2, WireGuard, IKEv2; 9 and 11 endpoint rows |
| Refresh | "آخرین به‌روزرسانی: همین الان" |
| Group test (Xray, hetzner-node) | 8 of 10 rows with a latency (165–171 ms), measured from the phone outside the VPN |
| Connect | VLESS REALITY gRPC on hetzner-node: connected in 7 s, exit 91.107.255.138 |
| Switch while connected | selecting trojan-gRPC on aws-california: the app reconnected by itself in 3 s, exit 18.145.66.11 (OWNER VERIFIED behaviour, kept) |
| Disconnect | «قطع» |
| Account tab | username, about, legal (licences, source), licences, source, logout |

### V-31 concurrent flows (8 / 32 / 64), before the fix below

Each flow is one 4 MB download plus one 1 MB upload, all at the same time.
Uploads are counted by the receiver (`flows.sh`). The client is the test
panel host.

| Path | 8 | 32 | 64 |
|---|---|---|---|
| Xray direct, Hetzner node | all complete | all complete | all complete |
| Xray direct, AWS node | all complete | all complete | all complete |
| WireGuard via relay (tunnel 1), ICMP passed / filtered | all complete | all complete | all complete |
| IKEv2 direct, AWS node / Hetzner node (32 flows) | — | all complete | — |
| IKEv2 via relay (tunnel 2, IPsec engine), ICMP passed / filtered | all complete | **downloads complete, uploads 0/32** | **downloads complete, uploads 0–2/64** |

16 flows through tunnel 2 passed; 32 stalled every upload at once (client
`ss`: cwnd 1, RTO ~20 s, backoff 5). The tunnel itself stayed up: a 1300-byte
ping went through during the stall. On the exit, `XfrmInStateProtoError`
(ESP integrity failures on the client's SA) rose by about 7,100 in one run,
while the relay's fragment counters and the exit's reassembly counters
stayed clean (34,800 packets → 69,600 fragments, 1 reassembly failure).

Cause: the client's ESP-in-UDP packets leave with DF and **IP ID 0**
(tcpdump: `id 0, offset 0, flags [DF]`). The relay clears DF so it can
fragment them inside the tunnel (V-01/V-02), so every fragment carries
ID 0. With many packets in flight, the exit's reassembly combines
fragments of different packets, and ESP rejects the result.

Two fixes:

- **Relay (dev.403):** the DF-clear rule also sets a fresh IP ID from a
  counter (`ip id set numgen inc mod 65536 << 16`). Without the shift, nft
  writes the first two bytes of the network-order 32-bit value, which are
  always 0.
- **Nodes (dev.404):** client CHILD_SAs get `replay_window = 1024`, against
  strongSwan's default of 32.

`TestRealTunnelDFClear` (real kernel, as root, on the test panel host) now
checks that the datagrams arrive with distinct IDs. Without the fix it fails
(`20 1`); with it, it passes.

After the fixes, IKEv2 via relay (tunnel 2):

| Flows | ICMP passed | ICMP filtered |
|---|---|---|
| 8 | all complete, 90 Mbit/s | all complete, 90 Mbit/s |
| 32 | all complete, 221 Mbit/s | all complete, 178–247 Mbit/s |
| 64 | all complete, 175 Mbit/s | all complete, 92–101 Mbit/s |

On the exit, `XfrmInStateProtoError` stayed at 0 new and
`XfrmInStateSeqError` at 0 new during the last 32+64 run; before the
replay-window change that counter had risen by about 31,000 in one run.
WireGuard via relay (tunnel 1) still completes 8 / 32 / 64.

### V-30 Doze / battery (emulator `vaslid-test`, 1.3.0-rc.1, ded1)

The run went:

1. Connected to trojan-gRPC on aws-california (exit 18.145.66.11).
2. Reset batterystats, simulated unplugging, turned the screen off, and ran
   `dumpsys deviceidle force-idle` (deep state `IDLE`). The app is **not**
   on the idle whitelist.
3. Probed through the VPN from the device shell: exit 18.145.66.11 at
   +5 s and at +180 s, still `IDLE`.
4. Left Doze: the app was still connected (no reconnect) and the exit
   answered.

Battery for the 185 s unplugged with the screen off:

- Foreground service: 3 m 4 s.
- Wakelocks: only the system's own (ActivityManager-Sleep 77 ms,
  WifiSuspend 26 ms).
- Wakeup alarms: one (NETWORK_LINGER_COMPLETE).

The emulator cannot measure real battery drain or radio power. That part
is for a physical phone.

### V-32 upload through the relay tunnels, mobile-like client link (SIMULATION)

The client's access link was impaired with netem in its namespace only
(`NETEM=`, both directions), after the V-31 fixes. Each run had a 30 s
budget for 8 MB up and 20 MB down, and the upload was counted by the
receiver. The base RTT to the AWS exits is about 165 ms. netem's ±20 ms
jitter also reorders packets.

| Client link | Client TCP | WireGuard via relay: up / down | IKEv2 via relay: up / down |
|---|---|---|---|
| +80 ±20 ms, 1 % loss | cubic | up incomplete in 30 s / 20 MB in 19 s | up incomplete / 16.7 of 20 MB |
| +80 ±20 ms, 3 % loss | cubic | up incomplete / 20 MB in 29 s | up incomplete / 16.7 of 20 MB |
| +80 ±20 ms, 1 % loss | bbr | 8 MB complete / 20 MB in 21 s | 8 MB in 14 s / 17.7 of 20 MB |
| +80 ±20 ms, 3 % loss | bbr | 8 MB complete / 20 MB in 28 s | 8 MB in 15 s / 15.4 of 20 MB |

The HTTPS POST (64 kB) answered 200 in every row.

Reading: on a lossy, reordering access link the upload rate is set by the
client's own TCP. With cubic it collapses, and with BBR the same tunnels
deliver the upload. The upload study of v1.4.x (above) measured the same
collapse without a VPN. No server-side setting changes the phone's
sender. The tunnels themselves lose nothing extra: with a clean client link
they carry 8/32/64 flows in full (V-31).

### V-33 black-box checks from outside (test hosts only)

| Check | Result |
|---|---|
| API without a session (`/api/users`, `/nodes`, `/settings`, `/backup`, `/auth/me`, `/app/devices`) | 401 everywhere; POST without a session or CSRF token: 401 |
| Panel root `/` | 404 (the SPA is under its secret path); the SPA sends a strict CSP (`default-src 'self'`, `frame-ancestors 'none'`) |
| Headers | HSTS 1 year, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` |
| Wrong logins (bogus username, 12 tries) | 401 ×10, then 429 |
| Path traversal (`..`, `%2e%2e`, `..%2f` on /, /sub, /static, /api) | 404, or a redirect to the cleaned path; no file content |
| Random subscription tokens | 404 (no oracle) |
| TLS on the panel | TLS 1.0 and 1.1 refused (protocol-version alert); 1.2 and 1.3 accepted |
| Agent API 62050 from the internet | filtered (timeout) on all three nodes |
| Agent API 62050 from the panel host without a client certificate | the TLS 1.3 handshake requests a client certificate, then the connection is dropped (curl 56) |
| UDP 1701 (L2TP) without IPsec | dropped (`--pol none -j DROP`) |
| Listening sockets (all hosts, `ss`) | only the panel, the cores (xray, hysteria, charon, xl2tpd, kernel WireGuard), the carrier engines, sshd, and the agent on 62050. The tunnel probe 51899 is bound to the tunnels' inner addresses. The bench port 51897 opens only during an admin-started benchmark (same-size echo, no amplification). The test tooling (`vt-echo` on the panel host and relay, `vt-sink2` on the relay) is noted for cleanup. |

The code review (subagent, read-only, every change of this release)
reported no finding at or above 80 % confidence. Neither part found a
Critical or High issue.

### V-36 app upgrade paths to 1.3.0-rc.1 (emulator `vaslid-test`)

The official APKs 1.0.0 (v1.3.0 release), 1.1.0 (v1.4.0) and 1.2.0 (v1.5.0)
were each checked against their release `Vaslid-VPN-SHA256SUMS`.
1.3.0-rc.1 was built with `scripts/android/build.sh` and release-signed by
the same signer (`f9d8b662…`).

Each path ran these steps: uninstall, install the old APK, sign in as ded1
(code from the panel, typed by the script and never shown), connect, then
`adb install -r` 1.3.0-rc.1, start it and connect again.

| Path | Before the upgrade | After the upgrade |
|---|---|---|
| 1.0.0 → 1.3.0-rc.1 | connected, exit 91.107.255.138 (11 s) | login kept; connected, exit 91.107.255.138 (8 s) |
| 1.1.0 → 1.3.0-rc.1 | connected, exit 91.107.255.138 (12 s) | login kept; connected, exit 91.107.255.138 (8 s) |
| 1.2.0 → 1.3.0-rc.1 | connected, exit 91.107.255.138 (12 s) | login kept; connected, exit 91.107.255.138 (8 s) |

Two refusals on the way were designed limits, not faults:

- The device limit: the emulator's earlier registrations were still active.
  They were revoked through the API.
- The per-code login limit of 5: it was reset with
  `PUT /users/3/app {"reset_login_count":true}`.

### V-23 / V-25 live backup and restore on the test panel (dev.398)

1. An external device (id 13) was created for pub1; its link answered 200.
2. A backup was downloaded through the API (62 MB, owner only).
3. Device 13 was revoked; its link answered 404.
4. The backup was restored through the API, and the panel was back within
   about 3 s.

| Check after the restore | Result |
|---|---|
| Device 13 (revoked after the backup) | still revoked, link **404** (V-23) |
| Tunnels 1–5 (WG, IPsec, wg-reality ×2, wg-hysteria2) | all `active` |
| WireGuard via relay (tunnel 1), shared1 | exit 50.18.100.223, 8 MB up / 20 MB down, HTTPS 200 |
| IKEv2 via relay (tunnel 2), ded1 | exit 54.193.133.191, 8 MB up / 20 MB down, HTTPS 200 |
| Restore review | "3 nodes compared, 0 users held for review" |

Side effect, as designed: every app session ended (W-55), so app users of
the test panel (the emulator, and the owner's phone for user app1) sign in
again with their login code. The devices stay registered and none was
revoked. The backup file was deleted after the test.

### V-21 accounting across nodes, protocols and relay tunnels (real)

`tests/real/client/acct.sh` and `tunipsec.sh` moved a known payload per path
(upload counted by the receiver, vt-echo on the panel host). The charge was
read from the panel database (`usage_daily` per node/protocol and
`used_bytes`) 12 s after each step.

| Path | User | Payload up/down | Charged (node/protocol) up/down |
|---|---|---|---|
| Xray REALITY → Hetzner | shared1 | 8 MiB / 20 MiB | 1/vless 8.39 / 20.98 MB (= payload) |
| Xray REALITY → AWS | shared1 | 8 MiB / 20 MiB | 2/vless 8.39 / 20.98 MB (= payload) |
| WireGuard via relay (tunnel 1 → AWS ip1) | shared1 | 8 / 20 MB | 2/wireguard 9.11 / 21.65 MB |
| IKEv2 → Hetzner direct | shared1 | 8 / 20 MB | 1/ikev2 8.46 / 21.03 MB |
| IKEv2 via relay (tunnel 2 → AWS ip2) | ded1 | 8 / 20 MB | 2/ikev2 8.67 / 21.17 MB |
| XAuth via relay (tunnel 2) | ded1 | 8 / 20 MB | 2/ipsec 8.66 / 21.16 MB |
| L2TP via relay (tunnel 2) | ded1 | 8 / 20 MB | 2/l2tp 8.66 / 21.55 MB |

Tunnel traffic is charged once, on the exit node; the relay charges
nothing. The VPN protocols count inner IP packets, 3–8 % above the TCP
payload.

**Quota across two nodes** (quota1, 1 GiB, REALITY downloads from both
client hosts at once, `quota-run.sh`): Hetzner received 1068.01 MB and AWS
6.15 MB, total 1074.16 MB. The panel counted 1074.16 MB, the same as the
clients. Overshoot was **+0.40 MiB** over 1024 MiB, both downloads were cut
after 8 s, and new connections were refused on both nodes. The usage was
then reset.

**Found on the way: self-signed IKEv2 on a hot-added IP.** IKEv2 to ip3
(13.56.44.151) failed with AUTH_FAILED: the server sent
`O=Vaslid, CN=13.56.44.151` (self-signed), and the RSA Let's Encrypt
certificate was missing from the node's report. The wizard had provisioned
the IP before it had a domain, and later runs reused the core. Since
dev.396, saving the IP (it has a domain) switched core 59 to Let's Encrypt.
The node reported the RSA certificate 5 s later, and IKEv2 to ip3 passed
(exit 13.56.44.151, 8 MB upload, 20 MB download, HTTPS POST 200).

### V-20 shared (total) speed limit, Hetzner + AWS (real, user speed40, 40 Mbit/s)

`tests/real/client/speedlong.sh` ran a REALITY download from the panel host
to Hetzner (a) and from the relay host to AWS (b), started in the same
second. Rates are per 2 s window (Mbit/s). The panel's stored
`node_user_policy.rate/speed` was sampled every second.

| Build | Scope | Who | a | b |
|---|---|---|---|---|
| dev.390 | node | a+b, 60 s | 38.2 avg | 35.8 avg (each node its own 40) |
| dev.390 | total | a+b, 60 s | 1.9 for 10 s, then 16–18 | 1.9 for 10–20 s, then 17.2 |
| dev.390 | total | a alone | 10.6 first 10 s, then 34.4 | — |
| dev.391 (wake only) | total | a+b | floor 12 s | floor 26 s (woken with stale rates: worse) |
| dev.393 | total | a+b | share log: 19 → **3** → 19 every 5 s (flapping) | same |
| dev.394 | total | a+b (t1) | 11.3 at 6 s, 18.2 from 10 s | 17.6 from 10 s |
| dev.394 | total | a+b (t2) | 19.9 from 12 s | 15.5 at 10 s, 17.8 from 12 s |
| dev.394 | total | a alone (t3) | **33.2 from 6 s**, 34.5 steady | — |

The flapping had a root cause: the panel split the cap by the rate in the
agent's counters. That was the average over the last collection interval
(5 s), read at the next panel poll, so up to ~10 s old. The database showed
Hetzner at 1.9 Mbit/s while it was really running at 34.5. dev.394 reports
the rate measured by the 1 s share check, so the stored rates followed
reality (18.3/18.0). The total never exceeded the cap.

### V-22 device admission window (real, user dev2 with limit 1)

`tests/real/client/devrace.sh`: device A (panel host → Hetzner, REALITY)
and device B (relay host → AWS, REALITY) started xray within the same
50 ms and probed every 100 ms for 15 s. One device must stay and the other
must be refused.

| Build | Run | A (Hetzner) | B (AWS) |
|---|---|---|---|
| dev.374 (before) | 1 | kept | admitted, cut after **9.5 s** |
| dev.374 | 2 | kept | refused from the start |
| agents dev.384 | 1 | kept | cut after 3.0 s |
| agents dev.384 | 2, 3 | kept | refused from the start |
| + panel dev.386 | 2, 4 | kept | refused from the start |
| + panel dev.386 | 3 | kept | cut after 4.9 s |

(dev.386 run 1 overlapped a V-29 disable/enable that restarted the
Hetzner xray: not counted.)

### V-29 first connection after an IP is re-enabled (real, Hetzner node, fip1, user own1)

`tests/real/client/firstconn.sh` (panel host) used the config saved
before the disable, as a phone would. It started a fresh xray client every
second, then made one HTTPS request through it. Between runs fip1 was
disabled for 30 s, then enabled.

| Build | Inbound | Before the enable | First OK after the enable | Fails after the first OK |
|---|---|---|---|---|
| dev.384 | REALITY 11443 | 0/6 | 6.5 s | 0 |
| dev.384 | REALITY 11443 | 0/6 | 10.5 s | 0 |
| dev.384 | Trojan-TLS 10443 | 0/3 | 2.7 s | 0 |
| dev.384 | REALITY 11443 | 0/6 | 10.4 s | 0 |
| dev.388 | REALITY 11443 | 0/6 | **0.61 s** | 0 |
| dev.388 | Trojan-TLS 10443 | 0/3 | **0.77 s** | 0 |
| dev.388 | REALITY 11443 | 0/6 | **0.63 s** | 0 |

Diagnosis on dev.384 (tcpdump on the node plus the xray access log): the TCP
and REALITY handshake were done at once, but xray logged the request
"accepted" exactly 5.0 s later. The enable had restarted xray. A new REALITY
listener probes its target (`DetectPostHandshakeRecordsLens`, 5 s read
deadline), and `Server()` holds authenticated connections in 5 s sleeps
until the probe ends (xtls/reality `tls.go`, `record_detect.go`). On dev.388
there were 0 xray restarts and 0 failed live updates in 4 minutes of
disable/enable.

### V-28 IPsec accounting across rekeys (real, Hetzner node, user app1)

The test client (charon in a netns on the panel host) rekeyed every 15 s.
The payload was 8 MB up + 20 MB down + 60 MB paced at 1 MB/s (57 s); the
panel charge was read before and 25 s after.

| Protocol | Rekeys during the transfer | Moved | Charged |
|---|---|---|---|
| IKEv2 | child SA #5, IKE SA #4 | 88 MB | 91 MB |
| XAuth (IKEv1) | child SA #5, IKE SA #5 | 88 MB | 92 MB |

Neither double counting (a child counted again after a rekey) nor lost
finals (a child deleted between polls). The rest is inner IP/TCP headers.

### V-26 XAuth/L2TP PSK on one IP

A protocol limitation, not a panel choice. In IKEv1 Main Mode the PSK is
selected from the addresses before the peer's ID is known (the ID payload is
encrypted with keys derived from that PSK, RFC 2409 §5.4). XAuth and L2TP
clients (Android, iOS, Windows) use Main Mode, so one address has one PSK.
Aggressive Mode would allow per-identity keys but exposes a crackable PSK
hash, so it is not offered. Separate PSKs: put XAuth and L2TP on different
IPs (per-IP independence verified on charon, known gap 51).

### V-23 revoked device and restore (test)

TestRestoreKeepsLaterRevocations covers this. An external device revoked
after the backup stays revoked after the restore on the same panel: no
link, no VPN credentials. A device active at both times stays active, and a
restore onto another panel matches nothing. Without the fix the test fails
("active again").

### V-17/V-18/V-19 app texts, Legal, exit IP (tests)

- Store, API, app parser and UI tests listed in the plan.
- The panel's defaults equal the app's strings.xml (test).
- Removing an override in the UI removes it from the saved settings. Found
  and fixed: decoding into the saved map would have kept it.

Emulator AVD `vaslid-test` (not a phone): debug build of the dev branch,
test panel dev.382, user app1. The app data was cleared first (it was still
signed in to a retired Virginia panel, which was not contacted).

| Panel setting | App |
|---|---|
| texts connect, state_disconnected, tab_connection (fa/en) | "وصل شو", "آماده", "خانه"; English: "Home" |
| hide_exit_ip on | connected, "connection checked 5 s ago" (verification runs), no exit IP / place lines |
| legal operator, privacy link, notice | Legal section: licenses and the source offer unchanged, then operator, "Privacy policy" link, notice; English "Vaslid Test Co" |
| restored defaults | "Connection" tab; Connected shows "Verified exit IP 91.107.x.x", Nuremberg · Germany |


## Session 18 — v1.5.0 / Vaslid VPN 1.2.0 development (2026-12-12)

Test environment only (California `us-west-1` node, Hetzner test panel,
test node and relay). Builds `v1.5.0-dev.328`–`.333` installed with
`devdeploy.sh`/`agentpush.sh`; app `1.2.0-dev.1` on the emulator (API 35).

**Owner's phone (OWNER REPORTED, not re-run here):** APK installed with Play
Protect on and approved; V2Box works; every protocol the owner tried works
except IKEv2 (XAuth works on the same IP); IKEv2 through the relay doubtful in
the app and with downloaded profiles; Iran performance good, upload could be
better. Phone model and Android version not reported.

**Test path.** The Mac's VPN drops UDP with checksum 0 (raw-socket probe: every
zero-checksum datagram lost, every normal one received). Linux sends
ESP-in-UDP with checksum 0, so earlier "no IPsec data on the emulator"
results were the test path. Clean path: emulator DNS → a Mac DNS override for
the test name only → a user-space UDP forwarder on the test panel host
(500/4500, normal checksums) → node or relay. Small transfers (Mac uplink
0.2–0.4 Mbit/s).

| Test | Result |
|---|---|
| IKEv2 built-in (Android), cert+EAP, CA main direct | **PASS**: 20 MB up + 20 MB down + UDP echo + DNS, sink saw source 18.145.66.11 = exit verified by the app |
| Same with Always-on + "Block connections without VPN" | **PASS** (lockdown is not the cause) |
| `.sswan` / `.mobileconfig` for an ACME core | **FAIL before**: pinned the panel's self-signed placeholder while the node presents Let's Encrypt → every strongSwan import fails authentication. Fixed (no pin for ACME/panel certificates), unit-tested |
| IKEv2 helper cert-eap **through the WireGuard relay** | **FAIL before**: IKE_SA up, no data — decrypted packets inherited the tunnel mark from the shaper's ingress connmark on vt1 (counters: 62 outer, 14 inner marked) → routed back into the tunnel or out un-NATed. Fixed (VASLID-ROUTE clears the mark for `-i vt+ --pol ipsec`); **PASS after**: 1 MB up + 1 MB down + UDP from 50.18.100.223 (EIP1) |
| ESP-in-UDP size through the relay | forwarder got "message too long" (relay: fragmentation needed) for full-size packets: helper TUN 1400 + ESP-in-UDP > vt1 1420. Fixed: inner MTU = tunnel MTU − 88 for IPsec clients behind a relay (app helper, `.sswan`), exit clamps their MSS (VASLID-TUN-MSS, rendered and accepted by the real node: `--set-mss 1292` on vt1) |
| **XAuth through the IPsec tunnel engine** (tunnel 2, strict, EIP2) | **FAIL before** (v1.4: not carried, XfrmInNoPols). Fixed: client children bound to the tunnel's XFRM interface (`if_id_in = 2`, rendered on the node for xauth-51 and l2tp-52). **PASS after**: app connected, exit verified 54.193.133.191; sink: 1 MB up + 1 MB down + UDP echo from 54.193.133.191; CHILD_SA `if_id 0x2` |
| **IKEv2 through the IPsec tunnel engine** (new core 53 `ded1-ikev2` on EIP2, cert + EAP, ACME, tunnel 2 strict) | panel: tunnel 2 "not carried" empty; node: `if_id_in = 2` on the IKEv2 child, SA `u3.d6` (the app's device credential) from the client's own address (relay forwards without SNAT), CHILD_SA in `0x00000002`. App connected, exit verified 54.193.133.191; through the VPN: sink DOWN 1 MB + UP 1 MB from 54.193.133.191, UDP echo from 54.193.133.191, ICMP 8.8.8.8, DNS (www.google.com via 1.1.1.1/8.8.8.8). **PASS** |
| IKEv2 (app, cert + EAP) **direct to the Hetzner test node** over a path with MTU 1436 (Mac → test panel host forwarder; `ping -D`: 1436 passes, 1464 not) | **FAIL before** (agent dev.333): connected, exit 91.107.255.138, UDP echo, ICMP and DNS fine, TCP ≤ 1300 bytes fine, ≥ 3000 bytes stalled: the node sent 1436-byte ESP-in-UDP payloads (1464-byte packets) again and again — helper TUN 1400 + node MSS clamp 1360. Fixed: node clamps IPsec clients to MSS 1320 (inner 1360, ESP-in-UDP ≤ 1424), helper default TUN 1360 (Android's own IKEv2 default; the built-in client passed 20 MB on the same path). **PASS after** (agent dev.337, app still with TUN 1400: the node fix alone): DOWN 3000 + DOWN 1 MB + UP 1 MB from 91.107.255.138 |
| **Downloaded profile in the official strongSwan client** (strongSwan 2.7.0 from download.strongswan.org, signer "strongSwan Project"), `.sswan` of the Hetzner IKEv2 core (ACME) for ded1 | profile: no pinned certificate (system trust for Let's Encrypt), server nodetest.vaslid.com, IKEv2 EAP, user u3; imported, password typed, connected (strongSwan's default MTU 1400); node SA `u3` ESTABLISHED; through the VPN: DOWN 1 MB + UP 1 MB + UDP echo from 91.107.255.138, ICMP, DNS. **PASS** (before the ACME fix every import failed authentication: placeholder certificate pinned) |
| Two tunnels on one relay address | only one can hold udp 500/4500 (IKE cannot tell exits apart): tunnel 2 got them only after tunnel 1 was narrowed to its non-IPsec cores; both stayed active through the change; the panel now names the holder |
| One tunnel changed, the other untouched (§12) | tunnel 1 (WG, EIP1): keys rotated, then disabled → vt1 removed on the CA node; tunnel 2 (IPsec engine, EIP2) stayed active, the app on it stayed connected and moved 300 KB (sink: from 54.193.133.191); tunnel 1 re-enabled |
| Ping (app) | Xray: steady RTT 284–312 ms direct to CA, 333–341 ms through the relay; **first connection 1079–3100 ms** (the old app showed only this: cause of values like 3238 ms). IKE_SA_INIT RTT: 295 ms (CA direct), 329 ms (relay). Mac ICMP to CA ≈ 319 ms |
| Group test UI | progress "3 of 12", cancel, last test time; 12/12 Xray endpoints measured |
| About from the panel | custom title/brand/website/support arrived on refresh; version and source hidden from About (version moved to Legal); whole section hidden → only Legal (licences, official source) remains; settings restored |
| Refresh while connected (ep48) | display change (host remark) → no reconnect (timer continued). Credentials rotated (reset-links, ded1): the node dropped the old UUID first, the app's loss handling reloaded and reconnected on the new credentials, exit 54.193.133.191 re-verified. The reconcile decision itself (connKey: display fields ignored, credentials/port/address change it, key order irrelevant) is covered by `EndpointTest` (JVM) |
| IPsec counters in the app (XAuth helper, ep51 via tunnel 2) | 2,000,000 bytes down → **+2.01 MB** received; 500,000 up → +614 KB sent (incl. the download's ACKs): payload + TCP/IP headers from the helper's TUN, no ESP overhead, nothing counted twice. Sink confirmed DOWN 2000000 / UP 500000 from 54.193.133.191 |
| External devices (§18), ded1 limit 2: app (dev:6, XAuth via tunnel 2) + external device link (V2Box-type client on the test panel host, VLESS REALITY via the relay) + the user's main link as a third device from the **same host** | panel `v1.5.0-dev.332`, agents `dev.328` **FAIL**: the main link was refused, but its address kick also cut the external device (the `ip:` block named every xray email of the user, device emails included). Fixed (agent `v1.5.0-dev.333`: an address kick blocks and cuts only the user's own credential; Hysteria2 likewise; `TestIPKickSparesDeviceCredentialsBehindTheAddress`). **PASS after**: external device 44/44 transfers OK for 75 s, main link refused (4 transfers in the admission window, then 54/54 failed), app stayed connected (dev:6) |
| External device revoke | revoked while in use (a request through the device link every 0.5 s to the relay's exit-IP echo): last answered request t=11.6 s, first failed t=12.1 s (≈1 s after the API call returned), all later requests failed; its subscription link → 404; the app (dev:6) unaffected. A new device's link worked on the first try (1 s after creation) |
| Aggregate upload limit (§16), Hetzner test node, client on the test panel host, receiver = relay sink (its own byte count and duration per connection) | 40 s runs (burst included): **20 Mbit/s** Xray 19.1, Hysteria2 19.2, both at once 18.7; **40** Xray 37.6, both 40.8; **100** Xray 92.7, Hysteria2 96.4, both 98.6 Mbit/s. Steady state (40 s − 10 s run) 15.9–38.9 / 94–96. A 10 s window reads up to +11 % (both paths: 44.4 at 40, 109.2 at 100): the shared 2 s token bucket (excess ≤ rate × 2 s, measured ≤ 4.8 MB over 45 s). The earlier 45.7 at 40 (rc.2) predates the nft kbyte fix 87d96aa and used a 31 s window with the burst. Payload counted; the limit is on IP bytes |
| Quota overshoot (§17), user quota1, VLESS REALITY on the Hetzner test node, one TCP download from the relay sink until the cut (`overshoot5.sh`) | status `limited` every run. Panel count − quota: **100 MiB @ 100 Mbit/s** +0.57 / +0.27; **20 MiB @ 100** +0.16; **300 MiB @ 100** +0.58; **100 MiB unlimited (~1 Gbit/s Hetzner→Hetzner)** +0.31 / +0.51 / +3.26 / +4.42 MiB — within the W-07 bound (in-flight receive queue, `tcp_rmem` max 6 MiB here, + 2 % + 256 KiB), above the ≤ 2 MiB that session 13 measured at 500 Mbit/s towards Stockholm. Client vs panel: the panel counted 1.78 MiB more in every run, independent of the quota (20/100/300 MiB) — hiddify-core's own requests (rule sets, ipapi.co): idle hiddify-core for 25 s = 1.784 MiB on the panel. Net of that, client = panel within 0.01 MiB |
| Panel upgrade paths (§28), local: binaries built from the tags v1.3.0 / v1.4.0 / v1.4.2 and HEAD on one scratch data directory (TLS off, 127.0.0.1, synthetic data seeded through the v1.3.0 API: 2 nodes, a `vip` group, Xray core with VLESS REALITY / VMess WS / Trojan TLS / SS-2022, WireGuard, Hysteria2, IKEv2, XAuth, L2TP, 36 hosts (public and group-only), 4 users with quota/expiry/device/speed limits). Snapshot after each step: users (incl. token hash), groups, cores, hosts (access, groups), nodes, every user's subscription (items hashed + raw body) | chain v1.3.0 (schema 13) → v1.4.0 (16) → v1.4.2 (16) → v1.5.0 (17) and the direct jump v1.3.0 → v1.5.0: users, groups, cores, hosts, nodes identical; links per user unchanged (14/14/18/18). Two expected differences from v1.3.0 only: `speed_scope` none → `node` (migration 0014) and VMess links `scy` auto → aes-128-gcm (W-51); v1.4.0 → v1.4.2 → v1.5.0 byte-identical (subscriptions included). Rollback: v1.4.2 on the migrated data refuses ("database schema v17 is newer than this binary (v16)"). The real test panel itself went v1.4.2 → v1.5.0-dev in place this session (tunnels, IP pool, dedicated IPs, app devices kept; schema 17) |
| Relay reboot with two tunnels (§12) | relay rebooted: up after 28 s, both tunnels `active` again without intervention (vt1 WireGuard, vt2 XFRM); through the relay afterwards: ded1 `tun.vaslid.com:20001` exit 54.193.133.191 (tunnel 2), shared1 `tun.vaslid.com:10443` exit 50.18.100.223 (tunnel 1). (The relay's echo/sink test units were transient and had to be started again: test tooling only) |
| App upgrade paths (§28), emulator, release-signed 1.2.0 (signer f9d8b662…, same as 1.0.0/1.1.0) | **1.0.0 → 1.2.0** (official 1.0.0 APK from the v1.3.0 release, logged in as ded1, connected, exit 91.107.255.138; `adb install -r` 1.2.0): login kept, IKEv2 over tunnel 2 then connected, sink DOWN 1 MB + UP 500 KB from 54.193.133.191. **1.1.0 → 1.2.0 in-app** (official 1.1.0 APK, sha256 = GitHub digest; 1.2.0 uploaded and activated in the test panel): banner "نسخه جدید 1.2.0 در دسترس است" → update → "install unknown apps" allowed (first attempt `install_failed` until allowed, as designed) → Android "Update" → Play Protect "App scan recommended" → Scan app → "This app looks safe" → Install → 1.2.0, login kept. Play Protect stayed on |
| **v1.5.0-rc.1 from the official release** (tag on fc1f133, workflow build + publish, SHA256SUMS OK) | `update-panel.sh` (pin from the release notes): pre-update backup, schema 17, "panel v1.5.0-rc.1 is healthy"; `update-node.sh` on hetzner-node, aws-california and relay-tun (from dev.333/dev.337): all `v1.5.0-rc.1 (fc1f133)`, online. Smoke: tunnels 1 and 2 active; through the relay ded1 → 54.193.133.191, shared1 → 50.18.100.223; direct VLESS REALITY / TLS on the Hetzner node; app 1.2.0: IKEv2 via the IPsec tunnel (exit verified 54.193.133.191, DOWN 1 MB, UP 300 KB, UDP echo) and Xray trojan-gRPC on the Hetzner node (exit 91.107.255.138, DOWN 1 MB). v1.5.0 was tagged on the same commit |
| **v1.5.0 (stable) from the official release** | rc.1 → v1.5.0 with `update-panel.sh` / `update-node.sh` (pins from the release notes): panel `v1.5.0 (fc1f133) schema v17` healthy; hetzner-node, aws-california, relay-tun `vaslid-agent v1.5.0`, online. Build provenance of the bundles verified (`gh attestation verify`, SLSA v1, signer release.yml at the tag). Smoke: tunnels 1/2 active, relay exits 54.193.133.191 / 50.18.100.223; app 1.2.0: IKEv2 via the IPsec tunnel (exit 54.193.133.191) and Xray on the Hetzner node (exit 91.107.255.138), 500 KB down each |
| TCP half-close (`TestXrayHalfClose`, real Xray 26.11.9) | control exchange PASS on all; answer after half-close lost on VLESS-WS, VMess-WS, SS-2022, SS classic (Xray-core behaviour, known gap 59) |

## Session 17 — v1.4.0-rc.2 (2026-12-12): new test environment, upgrade from v1.3.0, W-16, W-11

**Environment (rebuilt).** The owner removed the session-16 Hetzner test servers; AWS us-east-1
(Virginia, incl. the former test node) is now the owner's production and was not contacted in any
way (no API, SSH, DNS change). New, test-only: Hetzner nbg1 cx23 × 3 (Vaslid-Panel-Test
`paneltest`, Vaslid-Node-Test `nodetest` + Floating IP `fip1.hztest`, Vaslid-Tunnel-Test `tun`),
AWS us-west-1 (North California, account checked on every call) one c7i-flex.large with the main
public IP and two Elastic IPs on secondary private IPs of eth0 (main IP kept), DNS
`node/ip1/ip2.californiatest`. SSH host keys verified on first contact (Hetzner: server name;
EC2: fingerprint from the console output). Protected DNS: 15 records, hash unchanged before and
after every change. The Virginia evidence of session 16 stays as a historical environment.

**Realistic v1.3.0 environment from the published release.** `install.sh` / node install
commands of **v1.3.0** (sha256 pinned in the release notes); 2 nodes (Hetzner, California), 5 IPs:
Hetzner main (public), Floating IP (dedicated own1), California main (public), EIP1 (selected
shared1+shared2), EIP2 (dedicated ded1); 52 automatic cores/hosts (all Xray variants,
Shadowsocks, Hysteria2, WireGuard, IKEv2, XAuth, L2TP per IP); 10 synthetic users (quota,
expiry, speed 40/100, device limit 2, app user). Real traffic through each IP kind, egress =
the user's IP every time (v130-traffic): quota1 300 MiB (91.107.255.138), own1 200 MiB
(Floating IP), ded1 150 MiB (EIP2), shared1 100 MiB (EIP1), pub1 100 MiB (California main).
Vaslid VPN **1.0.0** (published APK, sha256 + signer f9d8b662… checked) signed in as app1 on
the emulator (AVD vaslid-test; an adb install, not a Play Protect test) and connected
(egress 91.107.255.138).

**Upgrade v1.3.0 → v1.4.0-rc.2 with the published updaters (W-56, owner's priority).**
`update-panel.sh` (pinned): pre-update backup, schema 13 → 16, healthy. Snapshot before vs after
(panel only, then panel + both nodes updated with `update-node.sh`): cores, hosts, IPs (kind,
access, owner, users, domains), every user's subscription content (sha256) **identical**;
usage, quota, expiry, device and speed limits identical; only difference: the new per-user
`speed_scope` = `node` (migration 0014, documented) and the app user's own traffic in between.
The app 1.0.0 device got its own VPN credentials at the panel's first start (W-16 backfill);
its VPN stayed connected through the panel and node updates. After the upgrade: 50 MiB per IP
kind again, each charged +52.5 MB on top of the old counter, egress = the same IPs.

**W-16 (per-device credentials)**: unit/render/config tests and a real-Xray e2e
(`TestXrayDeviceCredentialsEndToEnd`: VLESS REALITY, VMess WS, Trojan gRPC TLS, SS-2022,
SS AEAD through the device's credentials, bytes charged to the user per protocol; after the
revoke the device's links fail, the user's own links work). Real node test below.

**W-11 (shared upload bucket)**: `TestRealUploadLimitAccepted` and the existing real netfilter,
tc and kernel-quota tests pass on Ubuntu 24.04 (nft 1.0.9) on the relay test host.

**Relay tunnel, Hetzner relay → California (rc.2)**: relay installed with the panel's install
command from the release (T-18). Benchmark relay → EIP1 (RTT 162 ms): direct 476/486, WireGuard
375/499, IPsec 470/501 Mbit/s down/up; recommended WireGuard. Strict WireGuard tunnel active,
links of EIP1 dial `tun.vaslid.com`, egress 50.18.100.223 for VLESS REALITY, VMess WS TLS,
SS-2022, Hysteria2, WireGuard. App 1.0.0 and 1.1.0-rc.3 through the relay: egress
50.18.100.223, "🇺🇸 San Jose · United States" (the exit IP's location, not the relay's), session
on the exit node with the device's own credential. Five disable/enable cycles: disabled →
links dial the exit IP directly, enabled → active in 8–17 s, egress always the exit IP.
Underlay cut (relay → exit node, 3 min): status reconnecting, relayed clients get nothing
(fail-closed, never the relay's IP); active again 12 s after the cut ends.

**Real rc.2 results** (details in the plan rows): W-11 shared upload (Xray 37.4 / Hysteria2 38.5 /
both 45.7 Mbit/s with a 40 Mbit/s limit); W-14 three devices across two nodes (third: 0 bytes);
W-16 revoke → data plane cut 2.2 s (app 1.0.0) and 1.3 s (app 1.1.0, sign-out 41.7 s, blocked in
between); W-49 disabled EIP2 (6 protocols) and FIP (8 protocols): no answer anywhere, restored
after enable; W-50 IPv6-only site unreachable; W-51 Hiddify core: VMess WS TLS failed with
"scy":"auto" → links now name aes-128-gcm; W-52 ownership reassignment; W-54 idle CPU ≤ 3.2 %;
W-58 fresh arm64 panel and node installs; app in-app update 1.0.0 → 1.1.0-rc.3 with Play Protect
on: "App scan recommended" → Scan app → verdict SAFE → result=ALLOW, session kept (emulator).

**Releases and smoke (session 17, after the RCs).** rc.4/rc.5: real backup + `install.sh --restore` on
the test panel — a device revoked after the backup came back registered with new credentials;
rc.4 held the app user in the post-restore review (device credentials in the digest) → fixed,
rc.5: 0 users held, everything identical. v1.4.0: published updaters on panel, two nodes and relay,
smoke = every IP kind with its egress, VMess WS TLS, Hysteria2/WireGuard via the relay, IKEv2/XAuth/
L2TP on the Floating IP. AWS stop/start of the California node: the auto main IP was released and
not re-assigned while the EIPs sat on eth0 (node offline, DNS removed at once) → recovered
(disassociate, stop/start, re-associate: new main IP 18.145.66.11); IP sync kept the released
address → fixed in v1.4.1 (sync follows the main address; real check). App 1.1.0 could not be
uploaded over the active 1.1.0-rc.3 (same version code) → fixed in v1.4.2 (real check: replaced in
place, active); in-app update 1.1.0-rc.3 → 1.1.0 with Play Protect on (ALLOW) and connect (emulator).

**Security**: govulncheck found new Go advisories (GO-2026-7037/7038/7039/7049/7051/7052);
fixed with Go 1.27.5 and x/net v0.64.0 (panel, agent and the app engine → app 1.1.0-rc.3).
Incident: the app1 login code appeared in a UI dump in this session's tool output; rotated at
once (the enrolled device stays signed in).

## Session 16 — v1.4.0 relay tunnels (2026-12-06)

Environment: relay = Hetzner test server 91.107.246.197 (`tun.vaslid.com`,
role relay); exit = AWS **us-east-1** test EC2 (new account; the
eu-north-1 account is retired), exit IP 3.225.79.57 (EIP, pool IP 11,
private 172.31.15.132); tunnel 1, slot 1, UDP 40001. Clients:
- Hetzner test node 91.107.244.174: Xray, Hysteria2, WireGuard in a netns;
- test panel host 91.107.244.251: strongSwan IKEv2/XAuth/L2TP via tests/real/ippool, echo routes only.

Egress is measured by an echo observer on the node. Development builds
dev.223 … dev.237. These are datacentre paths, not Iranian networks.

| # | Check | Result |
|---|---|---|
| 1 | Health (WireGuard engine) | active; RTT 102.8 ms, jitter 0.17 ms, loss 0; exit egress check (`/api/echo-ip` from the exit IP's private address) = 3.225.79.57 |
| 2 | Xray via relay (trojan-tcp-tls, vless-grpc-reality, vless-tcp-reality, vless-ws-tls, vmess-ws, ss2022) | egress 3.225.79.57 for all; 72–86 Mbit/s |
| 3 | Ingress / SNI / REALITY separation | link address tun.vaslid.com; TLS SNI ip1.virginiatest.vaslid.com; REALITY www.apple.com |
| 4 | Accounting | 6 × 20 MB → +120 MB, counted once (exit only) |
| 5 | Strict mode | direct NEW to 3.225.79.57 dropped; relay exposes no other port; exit sees the real client IP (no SNAT) |
| 6 | WireGuard (netns) / Hysteria2 via relay | egress 3.225.79.57; IPv6 none |
| 7 | IKEv2 PSK+EAP, XAuth, L2TP via relay (WireGuard engine) | tunnel up, TCP+UDP egress 3.225.79.57, 20 MB / 10 MB transfers complete |
| 8 | Disable under traffic | subscription direct at once; rules removed on both nodes; a stale relay client fails and never leaves from another IP |
| 9 | Re-enable | active in 23 s; clients direct until active |
| 10 | Interface down on relay | fail-closed; self-repair in 9 s (fix f2273b0) |
| 11 | Underlay cut 72 s | fail-closed, no leak; recovery on restore |
| 12 | Relay reboot | clients back after 29 s |
| 13 | Key rotation under traffic | 4 s outage |
| 14 | IPsec engine | AES-GCM; Xray × 6, WireGuard, Hysteria2 via relay, egress 3.225.79.57; return-path leak counters 0/0 (after fix 9e9e8c5) |
| 15 | IPsec engine + node IPsec clients | IKE up, data dropped by the kernel (`XfrmInNoPols`) → design limitation: not carried, stay direct (1efa3f9); verified direct IKEv2 under strict |
| 16 | Benchmark job | direct 788/735, WireGuard 756/545 (MTU 1420), IPsec 772/581 (MTU 1400) Mbit/s; WireGuard recommended (IPsec-family cores) |
| 17 | Speed limit 20 Mbit/s via relay | 15.8–16.5 Mbit/s goodput (Xray, WireGuard, Hysteria2) |
| 18 | Fallback mode, 3 min underlay cut | subscription direct within 14 s; back to the relay after recovery |
| 19 | Exit agent restart | tunnel, rules, status unchanged |
| 20 | Device limit 1 via relay | finding F-140-03 (also direct) → fixed 8ec1b1b; second device blocked, first unaffected |
| 21 | **Simulation** (tc netem client↔relay) | see docs/tunnel.md; egress correct under 1–8 % loss |

**App through the relay (T-14), emulator AVD vaslid-test (not a phone):**

- The app's endpoints of exit IP 3.225.79.57 point to tun.vaslid.com, and strict mode drops direct connections to the exit IP. A PASS is therefore a connection through the relay.
- **WireGuard: bug found and fixed (bd8745e).** The app's WireGuard through the relay completed its handshake: the exit saw the handshake, and one DNS answer came back. Every HTTPS check then timed out.
  - Cause: on the relay, packets of UDP payload 1452 (client MTU 1420 + 60) exceed vt1 (MTU 1420) and are fragmented. The fragments did not arrive over the client's network.
  - Fix: a relayed WireGuard client gets MTU 1360 (WireGuard engine) or 1340 (IPsec). Afterwards: PASS, exit 3.225.x.x.
- **Shadowsocks 2022: bug found and fixed (9e60619, released versions affected).** In the app, Shadowsocks 2022 connected, but DNS through it failed. Reproduced on Linux (Xray client on the test panel host, dokodemo DNS through the outbound):
  - via relay: UDP 0/8, TCP egress 3.225.79.57 OK;
  - Hetzner main IP directly: UDP 6/6 for all four Shadowsocks ciphers.
  - Cause: the exit's `VASLID-IPIN` (input filter of a pool address) allowed only `8880/tcp`, then dropped everything else to 172.31.15.132. The Xray adapter listed TCP ports only, so Shadowsocks UDP was dropped on every pool IP, directly too.
  - After the fix: UDP 8/8 through the relay.
- **IKEv2 certificate core: gap found and closed (0717a3e).**
  - Problem: behind the relay, the exit's certificate IKEv2 (identity `ip1.virginiatest.vaslid.com`, dialed `tun.vaslid.com`, no PSK) was "not selectable". Android's built-in client needs identity = address.
  - Change: the app's strongSwan helper got an `ikev2-cert-eap` mode, with the system CAs as trust anchors (145 loaded on the emulator).
  - Through the relay:
    - the server authenticated by certificate: chain Let's Encrypt YR1 → Root YR → ISRG Root X1, RSA;
    - EAP-MSCHAPv2 succeeded;
    - the IKE SA and the ESP child SA (AES-GCM-256) were established, with a virtual IP.
  - Data then did not arrive, same as XAuth.
- **IPsec data in the app (XAuth, IKEv2): NOT TESTED on this path.**
  - The exit sends ESP-in-UDP with UDP checksum 0, as Linux does. Counted on the relay: ESP 34/34 zero, IKE 6/6 set.
  - The test Mac's commercial VPN drops such datagrams (session 15 path note). Direct connections are affected the same way, so this is not a relay defect.
  - XAuth, IKEv2 and L2TP through the relay passed from the Linux client (rows 7 and 15 above).
- **Backup and restore with a tunnel (T-17), real test panel:**
  - Command: `go run ./tests/real/backupcheck -archive <vaslid-panel backup>`, restoring with the panel's own restore code into a scratch directory.
  - The restored panel equals the live one: tunnel, 11 ports, relay role, IPs, cores, inbounds, hosts, users, events and benchmarks.
  - Tunnel 1's keys decrypt, equal the live ones, and are not in the archive in plain text.
  - The archive was deleted afterwards.
- **Byte lease v2 near the end of a quota (W-09), real nodes:**
  - Setup: `lease_switch.sh` on the test panel host, test user with 307.2 MiB, echo observer on the relay host (not on node A or B).
  - Hetzner REALITY 60 MiB, then AWS a11-vless-tcp-reality (through the relay) 220 MiB, 1.0 s later: B completed (curl 0, no cut). One 1.5 s pause at 55 MiB for the top-up. Charged 285.3 MiB.
  - Then 5 MiB on A and 100 MiB requested on B with about 22 MiB left: B cut at the quota. Final 307.28 / 307.20 MiB (+0.08 MiB), status `limited`.
- **Kernel quota on IKEv2, XAuth and L2TP (W-05), real node (Hetzner, Floating IP), user with 100 MiB left, 200 MB download:**
  - Harness: `ike_test.sh` / `pppsub.sh` on the test panel host; echo observer on the relay host. Bound for these planes: 2 % of the allowance + 256 KiB (about 2.2 MiB here).
  - Found and fixed on the way. Each value is the overshoot over the quota, on the version where it was found:

    | Version | Finding | Overshoot |
    |---|---|---|
    | dev.250 | IKEv2 login refused on an idle node in the last 256 MiB: zero end-game seed, user held, no session, no ask (v1.3.0 affected) | — |
    | dev.257 | the 1.05 initial ratio stopped a fast first burst | +3.77 MiB |
    | dev.258 | the lease arrived before the SA; the class change was not re-armed | +4.50 MiB |
    | dev.259 | the re-arm anchored at the kernel's current count while the IPsec engine total was uncollected | +38.56 MiB |
    | dev.260 | the ratio was measured against that stale total (1.40) | +40.13 MiB |
    | dev.261 | XAuth kernel/engine ratio 0.98, floored at 1 | +2.72 MiB |

  - Final (dev.261 for IKEv2, dev.263 for all):

    | Protocol | Runs | Overshoot (MiB) |
    |---|---|---|
    | IKEv2 | 4 | +0.05, +0.73, +0.86, +0.21 |
    | XAuth | 2 | +1.25, +0.25 |
    | L2TP | 2 | +0.06, +0.31 |

    Every run ended with status `limited`.
  - One L2TP run did not run (SSH from the test Mac dropped). It is not counted.
  - PPTP: not applicable (removed in v1.2.0; a PPTP core cannot be created).
- **Node switch in the last 256 MiB (W-09 follow-up), real nodes, 100 MiB user:**
  - Setup: Hetzner REALITY 30 MiB, then AWS a11 (through the relay) 100 MiB requested. Echo observer on the relay host.
  - dev.264–266: A was cut after its 2 MiB connection seed in 4 of 7 runs. The soft hold asked the panel before the agent had collected the bytes just spent, so the panel saw an idle node and kept the rest on the node used last. Found with the new panel debug log (`VASLID_LOG_LEVEL=debug`: what a pass sees per node for an asked user).
  - dev.268 (collect before the soft hold asks, with the kernel quota): 5 of 5 runs passed. A got 30 MiB in 0.78–0.82 s. Overshoot +0.49, +1.74, +1.33, +1.21 MiB (one reading lost to the Mac's network). B was cut at the quota each time.
  - Harness observation, not a product result: B's start-up ("gap") was 9–15 s in 4 of 5 runs after a fast 30 MiB on A, and about 1 s when A was cut early. The AWS agent saw no refusal and had a lease during the gap; `hiddify-core` uses a fixed control port and A is stopped just before B starts.
  - Also found: a deleted user's lease stayed on every node (journal, kernel quota object, ask lists). Policy rows are deleted with the user, so nothing removed the lease. Fixed: the panel removes leases of users that no longer exist; seen on all three nodes for user 55.
- **Final app run through the relay:** PASS for trojan-tcp-tls, vless-grpc-reality, vless-tcp-reality, vless-ws-tls, vmess-ws, Shadowsocks 2022, Hysteria2 and WireGuard (8/8, exit 3.225.x.x).
- **Panel update did not reach the node (8103812).** The fix above stayed unapplied: the exit was at its desired revision, and *Sync* only polled it. Now the panel re-renders every node's state when it starts as a new version, and *Sync* pushes. Verified: the dev.248 deploy applied the UDP rule on the exit without any other action.

- **Finding 106 over L2TP (W-46, gap 65), dev.268, Hetzner node, host 102 (L2TP on the FIP), user own1, client = panel host:**
  `ppp_test.sh` with `SELF` + `tests/real/client/selfprobe.py`, all probes sourced from the PPP address 10.71.4.2 (policy table, /32 routes; panel→agent and SSH paths untouched).

  | Target (through the L2TP tunnel) | TCP 22 | TCP 18080 | UDP 18054 | ICMP |
  |---|---|---|---|---|
  | relay 91.107.246.197 (control) | SSH banner | HTTP 200 | answer | reply |
  | node main IP 91.107.244.174 | refused | refused | no answer | reply |
  | node PPP gateway 10.71.4.1 | refused | refused | no answer | reply |
  | node FIP 167.233.177.86 | timeout | timeout | no answer | reply (also timeout from outside: no evidence either way) |

  - From outside the tunnel the node's SSH answers (banner), so the refusal comes from the rule.
  - Node counters across one probe: `VASLID-IN -s 10.71.0.0/16 -j REJECT` +6 packets; ICMP accept +4; DNS accept +2.
  - Result: PASS. Only ICMP and DNS reach the node from the L2TP pool, as for WireGuard and IKEv2.

- **Security regression on dev.268 (W-43): findings 103/106, Hysteria2 ACL, cloud metadata.** User own1; client = panel host; `selfaddr.sh`: raw TCP through each proxy link, with a control.
  - Hetzner node, 27 links: VLESS/Trojan over tcp/ws/gRPC with TLS/REALITY/none, 4× Shadowsocks, 2× Hysteria2, WireGuard; main IP and FIP.
    - BLOCKED on every link: node main IP :22, FIP :22, 127.0.0.1:22, 127.0.0.1:62050 (agent), 169.254.169.254:80 (metadata).
    - Control (a third host's SSH) reachable on every link.
  - Relay links, 7 (exit AWS node; Trojan, VLESS gRPC/tcp REALITY, VLESS ws TLS, SS 2022, Hysteria2, WireGuard):
    - BLOCKED: the exit's own address :22, loopback :22 and :62050, metadata.
    - Hosts open to the whole internet stay reachable, as from any other source.
  - Finding 106 over L2TP: above.
  - SSRF: the host check refuses private targets for non-owner admins (new test `TestHostCheckNonOwnerCannotReachPrivateTargets`, fails without the guard).
  - Other outbound surfaces reviewed:
    - GeoIP URLs: operator config.
    - Agent self-update: GitHub release URL pattern + SHA-256 pin.
    - Node ping and tunnel echo: set by the panel only.

- **Accounting failure matrix (W-12, W-06), dev.268, Hetzner node, VLESS REALITY, user fm1, client = panel host, observer = relay:**
  `tests/real/client/fm.sh`: a paced 150 MB download (5 MB/s); the fault hits about 14 s into the transfer; the charge is read 40 s after it ends.
  - **Correction:** the echo observer capped every paced rate at 3.2 MB/s (one 64 KiB write per 20 ms tick; harness bug fixed in tests/real/echo). The runs in this table ran at about 26 Mbit/s, not 5 MB/s. Their accounting results stand.
  - **Re-run at real high rates after the fix (1000 MiB quota):**
    - About 870 Mbit/s, no fault: overshoot +9.65 and +1.37 MiB.
    - About 320 Mbit/s with a fault mid-transfer: agent kill -9 +0.24, agent restart +3.38, partition +2.06, panel restart +1.47 MiB.
    - Every run ended limited. The charge minus the client's payload was +1.77/+1.78 MiB in every run. All within the bound (2 % + 256 KiB = 20.25 MiB).

  | Fault | Unlimited: client / charged (charged − client) | 100 MiB quota: client / charged, overshoot, status |
  |---|---|---|
  | none (baseline) | 143.05 / 144.84 MiB (+1.78, +1.25 %) | 98.44 / 100.22 MiB, +0.22 MiB, limited |
  | agent `kill -9` (systemd restart after 2 s) | 143.05 / 144.83 (+1.78) | 98.11 / 99.88, −0.12 MiB (stream stopped 0.12 MiB early), active |
  | agent restart | 143.05 / 144.82 (+1.77) | 98.42 / 100.20, +0.20 MiB, limited |
  | panel restart | 143.05 / 144.83 (+1.78) | 98.83 / 100.60, +0.60 MiB, limited |
  | partition panel→agent 30 s (iptables DROP on the agent port) | 143.05 / 144.83 (+1.77) | 98.72 / 100.50, +0.50 MiB, limited |

  - The difference to the client's payload is the same +1.77/+1.78 MiB in every case: the protocol and TLS overhead that the engine counts. No fault lost or double-counted a byte.
  - Under quota, every overshoot stays within the 2 % + 256 KiB bound.
  - The transfer itself survives an agent crash and restart (Xray keeps running).
  - Not injectable on a real node, so covered by tests: duplicate batches and epoch reset (`TestIdempotentBatchesNoDoubleCount`); concurrent duplicate deliveries (`TestConcurrentIngest`); out-of-order and overlapping pulls (`TestOutOfOrderAndOverlappingPulls`, new); journal exactly-once (`TestJournalExactlyOnceAndMerge`); journal not writable (`TestLeaseEnforcedWhenTheJournalCannotBeWritten`); kernel count across an agent restart (`TestKQuotaKeepsKernelCountAcrossAgentRestart`); restore gap (`TestReconcileUsageGap`, `TestJournalRestoreGap`).
  - Disk full and reboot: real in v1.2.0 rc.3–rc.5 (session 7); unchanged code paths.
  - Invalid runs (discarded): three 100 MiB runs while a second hiddify client ran on the same host (fixed control port: the client never connected).

- **Play Protect, protections on (W-38, W-40).** AVD `vaslid-test`, a Google Play image (Android 15, emulator, not a real phone).
  - Setup: package verification at its default (on); nothing was changed. App 1.0.0 (release-signed) signed in as lease2; the test panel's active release is 1.1.0-rc.1 (same signer f9d8b662…).
  - Flow:
    1. The app offers the update; Android asks once for "Install unknown apps" (granted as a user would).
    2. Download, SHA-256 and signer check: 24 s.
    3. System dialog "Do you want to update this app?" → Update.
    4. Finsky: verdict 9 (unknown app), then the dialog "App scan recommended: Play Protect hasn't seen this app before".
    5. **Scan app**: stripped APK bundle uploaded; JIT scan 40 s → `{"verdict":"SAFE"}`, "This app looks safe" → Install.
    6. Finsky `result=ALLOW`; installed 1.1.0-rc.1 (code 1001000; installer com.vaslid.vpn).
  - After the update: session kept (panel shows device 6 on 1.1.0-rc.1), connect → "متصل" in 3 s, traffic flowed.
  - Compare v1.3.0 (session 12): verdict REJECT for the same flow. That session switched package verification off for about 30 s to finish its update test, and restored the default right after (setting deleted; it reads `null` = on today).

- **Upgrade paths to v1.4.0-rc.1 (W-56)**, temporary Hetzner CX23 `Vaslid-Mig-Test` (mig1.migtest.vaslid.com, Ubuntu 24.04).
  - Method:
    - Published installers/updaters only, each checked against the sha256 pinned in its own release notes. They ran as transient systemd units, so an SSH drop could not interrupt them (one did drop).
    - Target: the rc.1 bundle from `scripts/release/build.sh` at ba2b558 (`update-panel.sh --bundle`, pin enforced).
    - Data seeded on v1.0.0: 5 users (limits, groups, device limit), 2 groups, a node, one core per protocol including PPTP, and 8 hosts. Groups were set the v1.0.0 way (`PUT /groups` with `host_ids`); one host was left without a group.
    - Data added on v1.3.0: an IP pool (main + 2 secondary) with IKEv2/L2TP hosts per IP, and the published APK 1.0.0 as the active app release (sha256 = GitHub's asset digest).
    - A snapshot was compared after every step: users with limits, groups and token hashes; groups; cores; hosts with core and groups; IPs; app releases.
  - Chain v1.0.0 → v1.0.1 → v1.0.2 → v1.1.0 → v1.2.0 → v1.3.0 → rc.1: every step healthy, with the schema going 6 → 7 → 9 → 11 → 12 → 13 → 15. The data was unchanged except:
    - the host without a group became Public at v1.0.1 (audit `migration_hosts_public`);
    - PPTP was removed at v1.2.0: 1 core, 1 host (audit `migration_pptp_removed`).
  - At rc.1, the users, groups, cores, hosts, IPs and app release were identical to v1.3.0.
  - Direct jumps to rc.1 from v1.0.0, v1.0.1, v1.0.2, v1.1.0 and v1.2.0: each version was restored first with its own binary and its pre-update backup. All were healthy at schema 15, with only the same two documented changes; from v1.2.0, none.
  - Rollback:
    - The v1.3.0 binary on the rc.1 database refused to run: "database schema v15 is newer than this binary (v13)". Users, hosts and schema were unchanged (5/22/15).
    - `setup --restore` of the automatic pre-update backup with v1.3.0 gave data identical to the v1.3.0 snapshot, and the APK file came back with the same sha256.
    - Earlier in the run, a rollback v1.0.1 → v1.0.0 the same way was also identical.
  - Not covered on this server: a user-owned IP. Assignment needs an enrolled agent, and the node here is not enrolled; ownership is covered on the real nodes.

- **Agent rollback and re-upgrade on a tunnel's exit node (W-56, real nodes).**
  - Setup: tunnel 1 (WireGuard, strict) from relay `relay-tun` (Hetzner, tun.vaslid.com) to exit 3.225.79.57 on `aws-virginia` (AWS us-east-1). Both commands are the published update-node.sh, sha256-pinned from their own release notes.
  - Before: the exit carries `vt1` and 60 tunnel rules; in strict mode all 6 proxy ports of the exit IP are closed to direct connections.
  - Rollback to v1.3.0 (`update-node.sh` of v1.3.0):
    - The rollback guard removed `vt1`, every tunnel rule and the extra routing rules. The exit IP's ports were directly reachable again, as documented.
    - The panel: tunnel `active → failed` with the reason "the relay's or exit's agent does not support tunnels; update the agent". Node online on v1.3.0.
    - Subscriptions kept the relay links (no silent switch to direct).
    - Nothing passed the relay: 0/6 ports completed, the last tunnel handshake was stale, and the relay made no connections to the exit over the internet (fail-closed).
  - **Bug found and fixed (87cbd75).** After the re-upgrade to rc.1 only the exit was rendered again.
    - The relay (it renders a tunnel only while both agents have the feature) never got the tunnel back, and the tunnel sat in `provisioning` with no automatic recovery.
    - It came back 11 minutes later only because an unrelated user change re-rendered every node.
    - Fix: an agent version change renders the tunnel peers too, and a side that does not apply the configuration for 5 minutes makes the tunnel `failed` (automatic recovery). Both are covered by tests (`TestAgentVersionChangeRerendersTunnelPeers`, `TestEvaluateTunnel`), and each test fails without its fix.
  - Repeated on the panel with the fix:
    - The rollback re-rendered the relay at once (tunnel removed, revision 180).
    - After `update-node.sh` of rc.1, the tunnel went `reconnecting → recovering → active` in **15 s**, and the relay got the tunnel back (revision 181).
    - Strict mode again: direct 0/6, via the relay 6/6.
- **Revocation and reconnect latency, app 1.1.0-rc.1 (W-48).** Emulator AVD `vaslid-test` (not a real phone), signed in as lease2, VLESS REALITY on hetzner-node.
  - Method: data plane = an on-device probe every ~0.5 s through the VPN to a public what-is-my-IP service, which answers the source address. Node = the agent's `kick` log entry. UI = the connection state from the UI dump. One clock for all three.
  - **Account disabled** while connected:

    | Time | Event |
    |---|---|
    | +2.3 s | Node kick |
    | ≤ +3.9 s | Data plane cut; every probe fails, none leaves outside the VPN |
    | +34.8 s | UI "reconnecting" |
    | +42.7 s | UI "disconnected: this account is disabled"; VPN ended |

    - After the VPN ended, the device's traffic went direct, as Android does without Always-on/Kill Switch (not configured on this AVD). This is not a leak inside a VPN session.
    - Comparison: v1.3.0 took 53 s to the message.
    - Enabled again: the app does not reconnect by itself (the server ended the session); a manual connect worked in 12 s, through the node.
  - **Network loss** (airplane mode for 10 s): traffic through the VPN again at +13.6 s (3.6 s after the network came back), UI "connected" at +20.2 s, no leak.
  - **Device revoked by the admin:**
    - The VPN kept working until the app's next heartbeat (every 5 min). The app then signed out at **+244 s** with "the panel signed this device out", and the VPN ended.
    - By design, the VPN uses the user's credentials, not per-device ones (W-16). To cut a lost phone at once, reset the user's links as well; the subscription link is visible in the app.
    - **Bug found and fixed in the app:** after signing in again, the connection tab still showed the previous session's error as a raw code (`خطا: device_revoked`). The code is now translated and cleared at a new sign-in (checked in app rc.2, below).
- **App 1.1.0-rc.2 (release build, same signer), emulator AVD `vaslid-test`, not a real phone.**
  - Installed over rc.1 (`adb install -r`; rc.1 cannot offer rc.2 in the app because both have version code 1001000, the bug fixed in rc.2: `VersionsTest`).
  - **Device revoke (W-48):** revoked while connected → signed out at +379 s (one heartbeat after connecting plus check time) with "دسترسی این دستگاه از طرف پنل لغو شد. دوباره وارد شوید."; the VPN ended. After a new login code and sign-in, the connection tab showed "قطع" with no previous error. Fix verified.
  - **Endpoint matrix (W-23)**, user lease2, `app_matrix.py` (connect each endpoint, verified exit IP; IPsec rows skipped: the test Mac's VPN drops ESP-in-UDP; retired Stockholm skipped):
    - 31 PASS: all encrypted VLESS/VMess/Trojan/Shadowsocks variants, REALITY, Hysteria2 and WireGuard on hetzner-node (exit 91.107.x.x), and VLESS/Trojan/VMess/SS through the relay tunnel to AWS (exit 3.225.x.x).
    - 6 N/A: unencrypted VLESS/Trojan (`*-none`), not selectable while "allow insecure configurations" is off (the default, W-24).
    - 1 FAIL then PASS: `m-ss-2022-256` stayed "reconnecting" once (130 s); re-run alone 2/2 PASS (64 s, 55 s). No node log entry; cause not found, recorded as a transient failure.
- **Accounting with two users at once (W-06), dev.268:** fm1 (client: the panel host, VLESS REALITY, 150 MB) and fm2 (client: the AWS test node, Trojan TLS, 90 MB) download at the same time through hetzner-node; fm3 idle (`two_user.sh`).
  - fm1: client 143.05 MiB, charged 144.83 MiB (+1.78, +1.25 %).
  - fm2: client 85.83 MiB, charged 87.61 MiB (+1.78, +2.07 %).
  - fm3: 0.00 MiB.
  - Each user is charged only its own traffic, with the same per-connection overhead as alone. No byte went to the wrong user.
- **Failure matrix, panel restart under a 100 MiB quota (W-12):** client 98.83 MiB, charged 100.60 MiB, overshoot +0.60 MiB (bound 2 % + 256 KiB), status limited.
- **Upload root cause, emulated networks (W-18…W-22). SIMULATION, not Iran networks.**
  - Setup:
    - Client: the panel host (Hetzner nbg1) running hiddify-core per link.
    - Node: hetzner-node. Observer: the relay host's echo.
    - Impairment: netem/tbf applied only between the client and the test servers. Each condition checked by ping before its runs.
    - Client TCP congestion control: cubic (what most phones use) or bbr.
  - **Method correction:**
    - The first runs counted uploads with curl `size_upload` and a 15 s cut-off. That counts bytes handed to the local proxy and socket buffers, not bytes received, and inflated proxied uploads on slow links (VPN "faster than no VPN").
    - Every upload is now a fixed size for ~12 s that the observer must acknowledge in full. All figures below are from the corrected runs; the earlier ones are marked invalid in the raw log.
  - Upload in Mbit/s (download held up in every row):

    | Condition | CC | No VPN | VLESS/Trojan/SS (TCP) | Hysteria2 | WireGuard |
    |---|---|---|---|---|---|
    | RTT 100 ms | cubic | 81 | 58–81 (gRPC 165) | 177 | 68 |
    | RTT 100 ms | bbr | 100 | 76–99 | 199 | 71 |
    | 3 % loss, RTT 100 ms | cubic | 1.2 | 0.9–1.3 | 114 | 7.3 |
    | 3 % loss, RTT 100 ms | bbr | 54 | 36–57 | 124 | 3.0 |
    | mobile: RTT 160 ± 20 ms, 1 % loss, 8/40 Mbit/s | cubic | 1.8 | 0.8–3.0 | 6.8 | 2.6 |
    | mobile | bbr | 6.3 | 5.6–6.5 | 7.1 | 3.6 |
    | uplink 5 Mbit/s, RTT 60 ms, 0.5 % loss | cubic | 3.4 | 2.9–4.5 | 4.6 | 4.4 |
    | uplink 5 Mbit/s | bbr | 4.6 | 4.5–4.6 | 4.6 | 4.4 |

  - **Root cause:** upload is sent by the client, so the client's TCP congestion control on the impaired path sets the rate. The same collapse happens without a VPN. The TCP-based protocols add little on top of it, and no server-side setting changes the client's sender.
  - Downloads are sent by the node (bbr, 16 MiB buffers) and keep 100+ Mbit/s at 3 % loss.
  - Hysteria2 (QUIC, congestion control in user space) is the one protocol that escapes the client's cubic: about 100× under loss.
  - WireGuard carries the client's own inner TCP and suffers like it.
  - No server tuning was applied, because none measured better. The only measured profile is "prefer Hysteria2 on lossy or mobile uplinks".
  - **IKEv2 / XAuth / L2TP (kernel IPsec)**, same conditions, a separate run (`tests/real/client/ipsecstudy.sh`, user own1, the panel host's strongSwan/xl2tpd test clients, IKEv2 and L2TP on the Floating IP, XAuth on the main IP). Each cell is one 60 MB download and one 12 MB upload acknowledged by the observer's sink, with a baseline without VPN in the same run. The transfers are short, so slow start weighs more than in the table above: compare only within this table.

    | Condition | CC | No VPN (down / up) | XAuth | L2TP | IKEv2 |
    |---|---|---|---|---|---|
    | RTT 100 ms | cubic | 164 / 59 | 80 / 33 | 97 / 42 | 76 / 35 |
    | RTT 100 ms | bbr | 162 / 67 | 71 / 38 | 94 / 57 | 76 / 38 |
    | 3 % loss, RTT 100 ms | cubic | 98 / 1.1 | 32 / 0.41 | 57 / 0.57 | 14 / 0.39 |
    | 3 % loss, RTT 100 ms | bbr | 94 / 41 | 40 / 25 | 53 / 15 | 41 / 18 |
    | mobile | cubic | 31 / 1.2 | 15 / 0.53 | 26 / 0.68 | 14 / 0.47 |
    | mobile | bbr | 30 / 6.4 | 14 / 5.7 | 25 / 6.1 | 11 / 5.9 |
    | uplink 5 Mbit/s | cubic | 44 / 3.6 | 21 / 1.8 | 41 / 2.5 | 22 / 2.0 |
    | uplink 5 Mbit/s | bbr | 44 / 4.7 | 22 / 4.3 | 41 / 4.3 | 22 / 4.4 |

    - Same root cause: with the client on cubic, the upload collapses without a VPN too. With bbr, the IPsec-family uploads reach 37–93 % of the direct figure (5.7–6.1 of 6.4 Mbit/s on the mobile profile).
    - Under cubic and loss, IPsec loses more than the direct path (0.4–0.6 vs 1.1 Mbit/s). A plausible cause is the smaller inner MSS (ESP/UDP/L2TP headers), since cubic's rate scales with the segment size. This was not isolated.
    - The node drops nothing: on the node, `XfrmInStateSeqError` (ESP replay window) and every other xfrm error counter were 0 after the run. So the ESP replay window is not a factor and was left as it is.
    - The built-in IKEv2/L2TP clients of phones use the phone's TCP stack, and no server-side setting changes it. No profile was added; the guidance stays "Hysteria2 on lossy or mobile uplinks".
    - XAuth and IKEv2 downloads are lower than L2TP's in every condition. All are single short runs and the cause is not isolated (L2TP here is on a different address of the same node).
  - Not covered by these matrices:
    - MTU variation;
    - many parallel flows.

- **Internal black-box check of the test hosts (W-44).** This is NOT an independent penetration test: it was run by the same team, from the AWS test node as an outside observer, against the Hetzner test hosts only (production excluded by address).
  - TCP, all ports:
    - panel: 22, 80 (redirects to https), 443;
    - node: 22, 443, the proxy ports, and 26 ports 20001–20026 = the `m-*` protocol-matrix test cores (deliberate test configuration);
    - FIP: 443, 2083;
    - relay: 22, its tunnel ingress ports, and 18080 (the test echo, to be removed at cleanup).
  - The agent API (62050) is closed from outside on every node.
  - The UDP scan could not tell open from filtered, so it is not conclusive.
  - Panel:
    - TLS 1.2 and 1.3 only (nmap grade A);
    - root path 404 (the panel path is secret), `/api/*` 401 without a session, a random subscription token 404;
    - HSTS, nosniff, X-Frame-Options DENY, Referrer-Policy, Permissions-Policy and COOP present;
    - 10 wrong logins from one address, then 429.
  - Observation: SSH to the node from the test Mac was refused for under a minute during the full port scan from AWS, then normal again.

Incidents during the session:
- The IPsec tunnel daemon with every plugin (`farp`) made the exit lose its addresses (F-140-04). Recovered by an EC2 reboot; fixed.
- `speed.cloudflare.com` rate-limited the exit IP (HTTP 429). Those runs were discarded and re-measured with a self-hosted file.
- The echo observer reached its 2 h limit. The affected runs were discarded.
- Secret exposure (session 16, 2026-12-06 00:23 UTC): a `grep` on the local handover file printed the subscription links of six test-panel users (lease2, scA, scB, scC, shared1, own1) into the session output. Within a minute all six were rotated with `POST /users/{id}/reset-links`, which rotates the token and every protocol credential; the old links return 404. Test panel only, no customer data. The local handover still lists the old (dead) links until it is rewritten at the end of the session (W-60).
- Secret exposure (session 16, 2026-12-06 ~14:00 UTC): a UI dump of the release app's Account tab printed own1's subscription link (the tab shows it as plain text; the dump tool masked only input fields). own1 rotated at once (`reset-links`). The tool now masks every URL and token-like text in all output.
- Secret exposure (session 15, 2026-12-05 19:54 UTC): an emulator UI dump printed the app login code of test user app140. A new code was issued at once (one code per user, so the old one is invalid; checked). The UI-dump driver now masks editable fields.

## Session 15 — v1.4.0 / Android v1.1.0 development (2026-12-05): IPsec in the app, app matrix

Emulator only: AVD `vaslid-test` (Android 15, arm64-v8a, not a real phone),
app `com.vaslid.vpn.debug` from `dev/v1.4.0`. Panel paneltest.vaslid.com
`v1.4.0-dev.210`, node hetzner-node `v1.4.0-dev.195`. The test Mac reaches
the Internet through a commercial VPN (OpenVPN client); see the path note
below.

**App endpoint matrix (W-23)**, `app_matrix.py`, user `app140`, 39
endpoints, every one connected in the app and checked with the exit IP:

| Result | hetzner-node | AWS-Stockholm |
|---|---|---|
| PASS (connected, exit IP = node) | 24 | 0 |
| FAIL | 0 | 7 (node offline: agent unreachable from the panel and from here; not an app result) |
| N/A (not offered in the app) | 7 (6 × plain VLESS/Trojan without TLS: `insecure_not_allowed`, setting off; 1 × XAuth before the helper existed) | 1 (XAuth, same) |

PASS on Hetzner: VLESS/VMess/Trojan × TCP/WS/gRPC with TLS, VMess without
TLS (protocol encryption), VLESS/Trojan REALITY (TCP, gRPC, Vision),
Shadowsocks 2022 (blake3-aes-128-gcm, 2022-256) and AEAD (chacha20,
aes-256-gcm), Hysteria2, WireGuard. The AWS rows must be repeated when the
AWS node is back (blocked: AWS session of the test profile expired).

**IPsec XAuth and IKEv2 PSK + EAP in the app (W-25/W-26)**, strongSwan
6.1.0 helper (`android/charon`):

| Check | Result |
|---|---|
| XAuth to hetzner-node, direct | IKE main mode + NAT-T, XAuth `u54` successful, virtual IP 10.72.0.2, ESP AES-CBC-256/SHA-256 up, exit IP verified once; then no inbound ESP (see path note) |
| first attempt | **bug found and fixed**: the PSK had no owner in charon's credential set, never found ("no shared key found"); now owner `%any` |
| disconnect | IKE DELETE sent, 0 SAs left on the node, helper process gone |
| XAuth via test relay, user own1 (dedicated FIP) | connected, exit IP 167.233.x.x verified, ping 0 % loss, DNS, 1372-byte packets, stable 60 s, one helper start |
| IKEv2 PSK + EAP via test relay | server authenticated with PSK (`fip1.hztest.vaslid.com`), EAP-MSCHAPv2 `u2` successful, virtual IP 10.73.0.1, ESP AES-GCM-256; exit IP verified, ping, DNS, 1372 bytes; first attempt lost the server's answers on the client path, the app's retry connected |
| Wi-Fi + mobile data both up | **bug found and fixed** (also for Xray): the network watcher took every matching network as "the" network and restarted the engine; now the system's best network (Android 12+) — stable 90 s, one helper start |
| Wi-Fi off → mobile → Wi-Fi on | follows each change (IKE from 10.0.2.15 on mobile), connected, ping 0 % loss after each |
| Xray after the watcher change | REALITY connected, no reconnects in 65 s |
| panel accounting | sessions `ipsec` and `ikev2` on node 1 for the user, usage counted |
| cert core, server ID ≠ address dialed (core 59 switched to cert/self with its PSK, then restored) | app uses the core's PSK + EAP connection: server authenticated as `psk.fip1.hztest.vaslid.com`, SA on `vaslid-ikev2psk-59`, exit IP verified, ping 0 % loss |
| PSK rotated while connected | running connection kept (SA stays, ping 0 % loss); disconnect + connect without a manual refresh: the app had the new config, connected with the new key |
| CI | Android job builds the helper on Linux (pinned archives) and checks it is in the APK: green |

**W-24 in the app**: test host with TLS and `allow_insecure` (no pin) next
to plain VLESS (`m-vless-tcp-none`). Setting `app_allow_insecure` = 0
(default): TLS host shown as "not allowed (insecure)", plain VLESS as
"unencrypted, refused". Setting 1 + refresh: TLS host "the app's Xray
engine does not accept TLS without a verifiable certificate or pin", plain
VLESS still refused (Xray 26.11 rule). Setting back to 0, test host
deleted, app list without it.

**W-36 app UI** (emulator screenshots, fa and en): protocol tab grouped by
node with flag and "Nuremberg · Germany" from the IP geo, count per
group, REALITY/TLS/IPsec/protocol-encryption badges, remarks without the
repeated node name, servers the app cannot use collapsed ("show servers
this app cannot use (6)") with their reasons; connection tab: amber
turning ring while connecting, green when connected, exit IP + flag +
place, IPsec upload/download rates and totals (with the overhead note),
"connection checked 5 s ago". Matrix harness (`app_matrix.py`) moved to the
`epN` row tags: relay XAuth and IKEv2 PSK+EAP rows PASS through it.

Path note: the node sends ESP-in-UDP (IPv4) with UDP checksum 0, as Linux
always does (RFC 3948 allows it). On this test Mac's VPN path those
datagrams never arrived (tcpdump on the node: `[no cksum]` ESP out, the
emulator's UDP counters unchanged), while IKE packets (with checksum)
arrived. A user-space UDP relay on the test panel host (`vt-ikerelay`,
ports 500/4500 → node, test-only, removed afterwards) re-sends with
checksums; through it both modes work. Real phones on mobile/Wi-Fi networks
were not tested here; the owner's real-phone test is still needed.

## Session 14 — v1.4.0 / Android v1.1.0 development (2026-12-05): app on the emulator

Emulator only: AVD `vaslid-test` (Android 15, Play image, not a real phone).
App: `com.vaslid.vpn.debug` built from `dev/v1.4.0` (debug variant, used for
emulator tests only; release signing and package name unchanged). Panel:
paneltest.vaslid.com `v1.4.0-dev.206`/`dev.208`; nodes hetzner-node
(`v1.4.0-dev.195`) and AWS-Stockholm (`v1.3.0`). Test user `app140` (id 54,
created for this; new users get speed scope `total`, confirmed). Driver:
`~/.vaslid-test/ui.sh` (masks input fields) and `app_matrix.py`.

| Check | Result |
|---|---|
| W-35 Vazirmatn | Persian UI renders in the bundled font (screenshot) — PASS |
| W-27 L2TP | test panel has 7 L2TP hosts; the app's Protocol tab lists none (IPsec XAuth still listed with its reason) — PASS |
| W-31 opt-in | option off by default; turning it on while connected applies at once — PASS |
| W-31 not allowed | app-op `MOCK_LOCATION` deny → "not allowed" + "Open Developer options" button — PASS |
| W-30 exit IP location | allowed → gps/network/fused report 49.4521, 11.0767, hAcc 20 km = the panel's location of exit IP 91.107.244.174 (Nuremberg, manual entry); all fixes flagged `mock` — PASS |
| W-30 another exit | AWS endpoint (exit 51.20.x.x) → 59.3293, 18.0686 (Stockholm, provider data) — PASS |
| W-31 cleanup | switched off while connected → `[mock]` removed from gps/network at once, VPN stays up; on + disconnect → removed — PASS |
| Clock skew (new) | emulator clock 125 s behind → Shadowsocks 2022 failed silently ("failed to read complete server response", retry loop). After the fix: the app stops with "clock 124 s off, limit 30 s"; clock corrected → SS2022 connects — FIXED AND VERIFIED (emulator) |

Finding: Shadowsocks 2022 (30 s) and VMess (120 s) need a correct phone
clock; before 891858d the app only retried. Standalone Xray 26.11.9 (the
app's engine version) with the same links passed all four Shadowsocks
variants from the Mac, which isolated the cause. The app's mock-location
app-op was reset to `default` after the test.

## Session 13 — v1.4.0 development (2026-12-05): kernel quota, WireGuard billing, soft hold

Real servers: test panel paneltest.vaslid.com (91.107.244.251) and test node
nodetest.vaslid.com (91.107.244.174, Ubuntu 24.04, kernel 6.8, nft 1.0.9),
dev builds `v1.4.0-dev.186`…`dev.195` built on the hosts from branch
`dev/v1.4.0`. Observer: AWS EC2 in eu-north-1 (echo on 18080). Client:
hiddify-core on the test panel host as a local SOCKS proxy (no system
route; the management SSH path is untouched). Test user `lease2` only. One
TCP stream per operation. These are Hetzner (Germany) → AWS (Stockholm)
numbers, not Iranian network conditions. Raw lines:
`~/.vaslid-test/overshoot-v140-dev19*.txt` (outside the repo).

Overshoot = panel count − quota (the client's count agrees with the panel's
within 0.02 MiB on Xray; see WireGuard below).

| Build | Transport | Quota | Speed limit | Runs: overshoot (MiB) | Early cut |
|---|---|---|---|---|---|
| rc.8 (before) | REALITY | 1300 | 500 / none | +8.80 +13.50 / +12.25 +30.04 | — |
| dev.186 (kernel quota, 10 % margin) | REALITY | 1300 | 500 / none | +9.44 +10.37 +6.33 / +15.43 +15.78 | none |
| dev.192 (measured ratio, 2 % margin) | REALITY | 1300 | 500 / none | +6.31 +4.21 / +11.84 +8.90 | none |
| dev.192 | REALITY | 100 | 500 / none | +0.70 / +0.60 | none |
| dev.192 | REALITY | 20 | 500 / none | +1.86 / +0.25 | none |
| dev.192 | REALITY | 40 | 20 | +0.06 | none |
| dev.192 | REALITY, upload | 1300 | 500 / none | +4.97 / +13.28 | none |
| dev.192 | REALITY, upload | 100 | none | +2.68 | none |
| dev.192 | REALITY, 100 MiB down then upload | 200 | none | +3.19 | none |
| dev.192 | REALITY, 95 MiB, pause 8 s, continue | 100 | none | +0.61 (full quota reached) | none |
| dev.192 | Hysteria2 | 300 | none | +0.30 | none |
| dev.192 | Shadowsocks 2022 | 300 | none | +0.62 | none |
| dev.192 | trojan-ws-tls | 300 | none | −2.92 | **cut at 297 MiB** (lease) |
| dev.192 | WireGuard | 300 | none | **client 1024 MiB, charged 44 MiB** | — |
| dev.193 (WG capture) | WireGuard | 300 / 1300 | none | +0.38 / +1.86 | none |
| dev.194 (soft hold) | trojan-ws-tls ×2, vless-grpc-reality | 300 | none | −4.36 (cut), +4.44, +6.21 | 1 of 3 |
| dev.194 | REALITY | 1300 | none | +5.22 | none |
| dev.195 (soft hold reported held) | trojan-ws-tls ×3, vless-grpc-reality | 300 | none | +0.34 +5.63 +1.06 +1.03 | none |

Findings and fixes:

- **WireGuard bytes of removed peers were never charged (billing; released
  versions affected).** A lease hold, kick or apply removed the peer with up
  to 5 s of traffic uncollected; its counters left with it and the re-added
  peer's new counters overtook the old baseline. 1 GiB downloaded with a
  300 MiB quota was charged 44 MiB. Fixed in `53f795c` (capture before any
  peer leaves the interface); verified on the real node (table above) and
  by `TestWGCaptureBeforePeerRemoval`.
- **Kernel quota thresholds** (dev.186): a fixed 10 % margin and rare moves
  meant the kernel never tripped before the engine. Now the per-user ratio of
  kernel to engine bytes is measured (real: 1.004–1.015 on REALITY), 2 %
  margin, moves at every collection and watch read once the allowance fell
  below 3/4 of the last move (`502b49a`, `5a9bf83`, `c764e95`). A consistency
  bug (journal snapshot outside the collection lock counted bytes twice) was
  fixed in `6a1ef8a`.
- **Residual overshoot** after the kernel drop is data already accepted into
  the destination socket's receive buffer (download) or read from the client
  into Xray's send buffer (upload): ~4–6 MiB at 500 Mbit/s and ~9–13 MiB at
  ~1 Gbit/s for 1300 MiB. A netfilter drop cannot recall it; subtracting an
  estimate would cut early when a connection closes with unread data, so it
  is the documented bound (engineering-decisions, "Kernel quota").
- **Lease exhaustion before the quota** (trojan, 300 MiB in 3 s): idle seeds
  on the other nodes were not reclaimed in time; the hold cut the
  connection 3 MiB before the quota and the rest was granted 1.9 s later.
  Soft hold (`b422c96`, `c62f958`): with the kernel quota in front of the
  user, an exhausted lease first stalls the user (packets dropped,
  connections kept, the panel sees the user as held and raises at once);
  held as before only after 3 s without a raise. After the fix 4 of 4 runs
  reached the quota.
- **Agent down mid-transfer** (dev.195, REALITY, 600 MiB at 200 Mbit/s,
  `systemctl stop` 5 s into the transfer for 49 s): Xray kept serving; the
  kernel stopped the user exactly at the node's lease threshold
  (`used == over`, 530 MB) — before the kernel quota the user could transfer
  without limit while the agent was down. The client stalled at 501 MiB:
  the rest of the quota was leased to the other nodes (idle seeds) and only
  the agent can take a raise, so the node stays within its own lease
  (fail-closed). Accounting exact after the restart (panel = client).
- **Agent crash mid-transfer** (`kill -9`, systemd restart after 2 s; 1300
  MiB at 500 Mbit/s): quota reached, +0.50 MiB (and +4.88 MiB in a second
  run where the kill reported an error for auxiliary processes); the
  restarted agent kept the kernel's count (lower of old and new threshold).
- **WireGuard counts tunnel bytes**: the panel charges ~9 % more than the
  payload the client received (275 MiB payload for a 300 MiB charge): the
  WireGuard counters include the encrypted packet (outer and inner headers,
  ACKs). Unchanged by design (engineering-decisions, "What is counted").

## Session 12 — v1.3.0 / Vaslid VPN 1.0.0 (2026-12-04): Android app on the emulator

**Emulator, not a real phone**: Android Emulator AVD `vaslid-test`
(Google APIs, arm64, API 37), network through the Mac (egress
13.40.26.201). Test panel paneltest.vaslid.com on v1.3.0-dev.1/dev.2,
Hetzner node (91.107.244.174) and AWS node (13.63.243.249, 51.20.221.254)
on v1.3.0-dev.1. Test user `scC` only. Release-signed APK (direct flavor)
unless noted; the debug build only for engine logs.

| Check | Result |
|---|---|
| Delay test of every endpoint ("Test all") | 41 Xray endpoints answered (VLESS/VMess/Trojan × TCP/WS/gRPC × TLS/none/REALITY, SS AEAD + 2022, Hysteria2, WireGuard; Hetzner and both AWS IPs); one transient failure (vless-grpc-reality, 1760 ms on retry). IKEv2 PSK, XAuth, L2TP listed as "not supported in this app" with the reason |
| Real traffic, exit IP = chosen IP | Reality, WireGuard, Hysteria2, VMess-gRPC-TLS, SS-2022 on Hetzner → 91.107.244.174; AWS ip4 Reality/Hysteria2 → 51.20.221.254; AWS ip3 WireGuard/VMess → 13.63.243.249 |
| Switching server while connected | **Bug found and fixed** (a667a13): traffic stayed on the old server; now follows the choice (8/8 switches) |
| Network loss (wifi+data off 3–6 s, on) | **Bugs found and fixed** (51b8354: stale gVisor TUN readers after engine restarts, server-domain DNS loop, unprotected sockets after Stop): 5/5 cycles restored in ~4 s, steady state 10/10 |
| Leak during in-app reconnect (no lockdown) | 24 probes during 3 cycles: 22 via 91.107.244.174, 2 blocked, **0 leaks** |
| Kill switch: Always-on + "Block connections without VPN" | VPN started by Android; app force-stopped → 0/3 probes passed; network loss under lockdown → only node IP |
| User disconnect is final (button, notification action, Quick Settings tile) | VPN stays down after a network change (3/3); tile toggles 4/4 with the right label |
| Concurrent session limit 1 | second device refused with "concurrent connection limit" message; revoking the other device frees the slot |
| Device revoked in the panel | app signs out with "access revoked", panel address kept |
| "Reset links" while connected | **Bug found and fixed** (2b8f40f): retried the old credentials forever; now restored in 48 s with the new ones (config fetched outside the dead tunnel through the engine's protected sockets) |
| Account disabled while connected | VPN ended after 53 s with "this account is disabled", no leak; enabled again afterwards |
| Mock location | Android location = Nuremberg (Hetzner IP's panel location), Stockholm after switching to the AWS IP, providers removed on disconnect; "no location" shown when the panel has none |
| In-app update 1.0.0 → 1.0.1 | **Bug found and fixed** (455a83a: update served the stamped APK, hash_mismatch). With dev.2: download 24.6 MB < 16 s, sha256 + signer checked, "install unknown apps" prompt, **Play Protect rejected the install** (`INSTALL_FAILED_VERIFICATION_FAILURE`, verdict REJECT for an app of an unregistered developer); with package verification switched off on the emulator the update installed, session kept, panel shows 1.0.1. See known gaps |
| English / Persian UI | all three tabs in English (no Persian left), Persian restored; sizes like "792.55 MiB" were shown reversed in Persian (fixed with LTR isolates) |
| Unit tests | Format (bytes, rates, durations, code normalisation) and Jalali (leap years) 7/7 |

### Real servers (v1.3.0-dev.3/dev.4 on the test panel)

| Check | Result |
|---|---|
| **IKEv2 PSK + EAP** (§17, gap 54): new core `vt-ikev2-psk-fip1` in PSK mode on the Hetzner Floating IP 167.233.177.86, next to that IP's XAuth and L2TP connections on the same charon; strongSwan client on the test panel, observer (`tests/real/echo`) on the AWS node, reachable only from the Hetzner node and its FIP (security group) | by name and by IP: IKE SA + child SA up, virtual IP 10.73.0.1, TCP and UDP to the observer leave as **167.233.177.86** (2/2) |
| IKEv2 PSK, wrong PSK | refused: `AUTH_FAILED`, no child SA, no traffic |
| IKEv2 PSK after the FIP was moved away and back (below) | up again, egress 167.233.177.86 |
| **Hetzner FIP discovery through the API** (§19): token stored through `PUT /api/settings/hetzner` (sealed; `GET /api/settings` does not contain it) | discovery reads only `/servers/178582253` (the node's own server, id from the metadata service) and its Floating IPs: 167.233.177.86, location nbg1. **Bug found and fixed** (86e0c30): the real API returns `home_location` as an object; the fake test API had a string |
| FIP unassigned (hcloud, test FIP only) | sync: "Hetzner does not report this Floating IP as assigned to this server"; discovery lists nothing |
| FIP assigned to the test panel server | same note on the node; nothing else changed |
| FIP back on the node | note gone, discovery lists it again, traffic restored |
| New temporary FIP `vt-fip2` (167.233.191.168) assigned to the node | discovery shows it as "(not configured)" with location nbg1; added to the pool as kind floating → the agent configured it on eth0 (`os_state ok`) → TCP and UDP from that address reach the AWS observer as 167.233.191.168. Removed from the pool → the agent removed it from the OS; FIP and its temporary security-group rule deleted |

The token used was the test project's CLI token (read and write): Hetzner
creates tokens only in the Cloud Console, so a read-only token is an owner
action (documented in the admin guide). The panel only sends GET requests
(tests check every path and method). The token was removed from the test
panel after the test.


### §20 Disabled IP, live and stale configurations (v1.3.0-dev.4/dev.5)

`tests/real/ippool/disabled_ip_test.sh`: every link of a test user through
the IP, then the IP disabled in the pool; "live" = the subscription after
the disable, "stale" = the configuration fetched before (replayed from a
local copy, `subsnap.py`); then enabled again. Observer on the AWS
instance 13.63.157.39 (Hetzner node, AWS ip3) or on the Hetzner node (AWS
main IP); a probe passes only if the observer sees it.

| IP | Before | Live (subscription) | Stale configuration | Enabled again |
|---|---|---|---|---|
| Hetzner FIP 167.233.177.86 (dedicated `own1`): Hysteria2, REALITY, Trojan-TLS, XAuth, L2TP, IKEv2 | 6/6 TCP+UDP from the FIP | hosts and profiles gone | **0 leaks**: Xray/Hy2 TCP fail, XAuth and L2TP refused, IKEv2 SA up without traffic | 6/6, same owner and mode |
| AWS ip3 13.63.243.249 (selected users): 8 Xray/Hy2, XAuth, WireGuard, IKEv2, L2TP | 12/12 (REALITY UDP n/a on that host) | gone; WireGuard with the live config: no traffic | **0 leaks** (12/12 fail; XAuth/IKEv2 authenticate, no traffic) | 11/12 at once; ip3-trojan-tls failed once, 3/3 afterwards (known gap 62) |
| AWS main 13.63.157.39 (dedicated `scA`): 9 Xray/Hy2, 2 WireGuard, XAuth, IKEv2, L2TP | 14/14 | gone | **0 leaks** (14/14 fail) | 14/14, same owner |

IKEv2 EAP and XAuth authenticated on a disabled IP with a stale profile
(charon's shared EAP/XAuth secret type) but carried nothing and were
terminated by the agent in the same second (security review finding 101).
The cloud metadata address stayed unreachable through WireGuard (IMDS=000).

### App engine on Xray 26.11.9 (v1.3.0-dev.5/dev.6, emulator `vaslid-test`)

| Check | Result |
|---|---|
| "Test all" after the engine update | **Bug found and fixed** (7022267): every WireGuard endpoint with a domain timed out on Android (passed on macOS): Xray 26.x resolves the peer through its DNS module, whose `localhost` server reads the missing `/etc/resolv.conf`, and the fallback DNS is routed into the tunnel being built. Engine test binary run on the emulator showed the error; the engine now resolves peers with the bootstrap resolver. Afterwards **41/41** Xray endpoints answered in the app (IKEv2 not probeable) |
| WireGuard connection in the app | AWS ip4 WireGuard → exit 51.20.221.254 (2/2); live switch to Hetzner `wg-fresh` → 91.107.244.174 (2/2) |
| Hetzner node after the node binaries update (Xray 26.3.27 + patched deps, Hysteria app/v2.14.0) | 23/23 Xray/Hysteria2 links TCP+UDP, Linux client |
| Plain VLESS/Trojan over the internet | listed as unsupported with reason `plain_unencrypted` (Xray ≥ 26.11 refuses them; known gap 61) |

### Byte lease v2: moving to another node (Z-05, real nodes)

`tests/real/client/lease_switch.sh`, test user `lease2` (5 GiB quota),
Hetzner REALITY ⇄ AWS ip4 REALITY: A downloads first (A becomes the active
node), then B within ~0.7 s; result: does B's first connection run through,
and how long a new connection needs after a cut. The speed limit is set on
the user (enforced by the node) and the target is a public speed-test URL:
an echo on a node itself is not realistic (finding 103) and `curl
--limit-rate` does not slow the node (buffers fill at line rate).

| Version | Idle seed / agent request | 5 Mbit/s | 20 Mbit/s | 100 Mbit/s | unlimited |
|---|---|---|---|---|---|
| dev.5 | 1 MiB / at half of the lease | (cut after 1.4–2.5 MiB with curl's rate limit, recovered in 0.4–3.1 s) | — | — | cut after 1.6–2.4 MiB, recovered in 3.1 s |
| dev.6 | 16 MiB / at half | 2/2 no cut | 2/2 no cut | 0/2: cut after ~16 MiB, recovered in 2.4–3.5 s | 1/2 |
| rc.2 (rc.1 code) | 32 MiB / at half or < 3 s left at the rate | 4/4 no cut | 4/4 no cut | 2/4 no cut; 2 cut after ~33 MiB, recovered in 1.0–2.3 s | 1/4 no cut; 3 cut after 18–38 MiB, recovered in 1.9–5.1 s |
| rc.4 (total scope) | 128 MiB / same | 4/4 no cut | 4/4 no cut | 4/4 no cut | 4/4 no cut |
| rc.5 (node scope) | same | — | — | 4/4 no cut | 4/4 no cut |
| rc.8 (node scope) | same, re-ask when more urgent | — | 4/4 no cut | 4/4 no cut | 4/4 no cut |

Panel rows sampled every 0.2 s during a switch show the cause: a top-up
(agent request, collection of that node, both policy phases) took 0.6–1.8 s,
longer than the second half of the seed lasts at 100 Mbit/s. The sum of the
leases never exceeded the remaining quota in any sample.

rc.3 sample (unlimited, A = Hetzner, B = AWS ip4): B took its 32 MiB seed in
about 0.5 s (≈ 550 Mbit/s to the public target); the panel saw it exhausted,
lowered A 0.2 s later and raised B (to 4.3 GiB) 0.8 s after that, but the
connection had been cut at the seed's end; the client was back after 4 s.
The reaction is in time for 100 Mbit/s at the asked moment; the seed was too
small for the first burst. rc.4: seed 128 MiB (Σ leases ≤ remaining
unchanged). With it every switch ran through: rc.4 in total scope 16/16
(8 MiB on A, then 40 MiB on B, Cloudflare target, two rounds of 0/100/20/5
Mbit/s), rc.5 in node scope 8/8 at 100 Mbit/s and unlimited; no new
connection was needed in any run (recover_s 0). The rate-limited rows take
longer only because of the limit (5 Mbit/s: 94–96 s for 40 MiB).

### Quota overshoot and early cut, rc.5 → rc.8 (Z-04, Z-05)

`overshoot3.sh`/`overshoot4.sh`: user `lease2`, one stream through REALITY on
the Hetzner node to the observer on the AWS node (13.63.157.39), quota and
speed set and usage reset before each run; the client asks for 3 × the
quota. Bound set before the test (engineering-decisions, byte leases):
overshoot ≈ rate × (0.25–0.5 s + ~0.05 s) per node at the final cut, i.e.
≤ ~1 MiB at 20 Mbit/s, ≤ ~7 MiB at 100, ≤ ~33 MiB at 500 and at this
path's unlimited rate. The Hetzner → AWS path carried 53–55 MiB/s (≈ 450
Mbit/s, panel rows), so the "500" and unlimited rows run at the path's
rate; a 1000 Mbit/s path is not available (known gap 55). Quotas of 1500
and 2000 MiB were not measurable: the observer serves at most 4 GiB per
request (test tool limit), so 1300 MiB was used for 500/unlimited.

| Version | 20 Mbit/s, 100 MiB | 100 Mbit/s, 400 MiB | 500 Mbit/s, 1300 MiB | unlimited, 1300 MiB |
|---|---|---|---|---|
| rc.5 | +0.05 (first run); −0.42 (user still active) | +0.88 | **−113.3 (cut early, user still active)** | +17.8 |
| rc.6 (no idle seeds in the last 256 MiB) | +0.06 | +2.89 | **−114.6, −118.7** | **−102.3** |
| rc.7 (raise when < 6 s left) | — | +0.30 | **−121.0, −115.6** | **−112.3, −111.8** |
| rc.8 (every top-up request answered, re-ask when more urgent) | +0.41, +0.06 | +0.51, +1.47 | **+8.80, +13.50** | **+12.25, +30.04** |

Client − panel ≤ 0.07 MiB in every run (rc.7 one run −2.7 MiB, the client
was killed mid-transfer at the cut).

**Real finding (fixed, rc.8): fast users cut ~115 MiB before the quota.**
Panel rows sampled every 0.25 s (rc.6, rc.7): the node in use held a 1172
MiB lease at ~53 MiB/s, the idle node's 128 MiB seed was given back within
seconds, but the node in use was never raised before it was held. The
agent asked for a top-up once per ceiling (at half of the lease); the
panel's raise hysteresis declined that request (700 MiB left), the ceiling
did not change, and the agent never asked again, neither at 3 s left nor
when held; the regular cycle raised it ~2 s after the connection had been
closed. rc.6 and rc.7 changed other parts of the lease rule and did not
fix it (shown above; kept: they do no harm and are covered by tests).
rc.8 (c49fcab): a request is always answered with a raise when more is
available (`TestAskedUserIsRaised`), and the agent repeats an unanswered
request when it gets more urgent (`TestLeaseWantAsksAgainWhenMoreUrgent`).

Lease switches on rc.8 (node scope, Hetzner ⇄ AWS ip4, two rounds): 12/12
without a cut at 100 Mbit/s, unlimited and 20 Mbit/s (recover_s 0).

### Idle nodes on rc.8 (Z-42)

60 s of /proc/stat and the agent's own CPU time, nodes idle (no client
traffic; test users hold leases), then `strace -e execve` on the agent for
10 s:

| Node | Host busy (all CPUs) | Agent (one CPU) | v1.2.0 (rc.4+dev1 fix) |
|---|---|---|---|
| Hetzner nodetest (2 vCPU, amd64) | 4.0 % | 2.2 % | 10–11.5 % host, agent 2.2 % |
| AWS t4g.small (2 vCPU, arm64) | 2.7 % | 1.6 % | — |

Processes the idle agent started in 10 s (Hetzner): 2 regular collections
(each `xray api statsquery -reset`, `statsgetallonlineusers`, `ufw status`,
`iptables -L ufw-user-input`, `iptables -V`, `sysctl ip_forward`) and 20
`wg` reads (the 500 ms WireGuard lease watch). No collection storm.

### Regression smoke on rc.8 (Z-40, v1.2.0 IP architecture)

- Xray/Hysteria2, every link of the test users with egress seen by an
  observer on the **other** node: AWS links scA 23, scB 12, scC 14 (A: main,
  ip3, ip4; B: ip2, ip4; C: ip3, ip4); Hetzner links scA/scB/scC 23 each,
  own1 26 (3 through the Floating IP 167.233.177.86), shared1 23: **167/167**
  TCP and UDP from the expected IP. (First pass: the 69 Hetzner links of
  scA/scB/scC were pointed at the observer on the Hetzner node itself and
  refused — finding 103's guard, expected.)
- Tamper (`v120_tamper.sh`): 9/9 cross-IP and foreign-UUID attempts
  REFUSED; baselines A main 13.63.157.39 and B ip4 51.20.221.254 up (one
  baseline failed while a second test job shared the client host; alone it
  was up).
- Tunnels: IKEv2 scA → ip3 (13.63.243.249), XAuth scB → ip2 (13.61.70.13),
  L2TP scC → ip4 (51.20.221.254), WireGuard scC → ip3 and own1 → Hetzner main
  (91.107.244.174): all up, TCP and UDP egress from that IP; metadata
  service unreachable from WireGuard (IMDS=000).

### App API and APK download load on rc.8 (Z-39)

`tests/real/client/appload.py 50 2000 20`, run on the Hetzner node against
the test panel (2 vCPU), user lease2's subscription URL on stdin:

| Phase | Requests | Result |
|---|---|---|
| subscription page (HTML), concurrency 50 | 500 | 120 × 200, 380 × 429 = the page's per-IP limit (120/min, `internal/api/sub.go`); p50 290 ms, p95 1017 ms |
| `GET /api/app/v1/info`, concurrency 50 | 2000 | 2000 × 200, 170 req/s, p50 264 ms, p95 495 ms, p99 596 ms |
| APK full GET, one ticket, 20 at once | 20 | 8 × 200 (= `download_concurrent` 8, panel-wide default), 12 × 503 with `Retry-After: 30`; the 8 files identical (one sha256), 188 MiB at ≈ 1.1 Gbit/s |
| APK ranged GET (resume), 20 at once | 20 | 18 × 206, 2 × 503 (slots still held) |
| APK HEAD | 20 | 20 × 200 |

No 5xx other than the designed 503; the panel stayed healthy. The script
waits for the page's rate window before it reads the download form (first
run: the form request itself got 429).

### Finding 103: proxy traffic to the node's own address

During the lease test a proxy link reached a test echo on the Hetzner node's
own public address (91.107.244.174:18080) at loopback speed, past the
shaper. The agent API stayed closed (its guard admits only the panel). Fixed
in da7a194 (marked traffic to any local address rejected; Hysteria2 ACL).

### Pre-releases rc.1 – rc.3

- **rc.1** (7a73d1d): CI green, but the release job's `gh release create
  --target` was refused (HTTP 403 "Resource not accessible by integration",
  twice; no ruleset involved). No release; fixed in a7ef70b (`--verify-tag`,
  then upload).
- **rc.2** (a7ef70b): published by the workflow, 9 assets, every SHA256SUMS
  line OK, provenance verified (`gh attestation verify`) for the panel and
  node bundles and install.sh. Test panel and both nodes (Hetzner amd64, AWS
  arm64) updated with the release's own updaters (checksum checked): panel
  healthy with a pre-update backup, both nodes online on agent rc.2 with the
  desired revision applied.
- **rc.3** (cb9c5f8): finding 106 fix, published the same way.

### Finding 103 on real nodes (rc.2): proxy to the node's own addresses

`selfaddr.sh` (each link of a test user's subscription: control request to
1.1.1.1, then a raw TCP read through the proxy to each target): Hetzner node,
user shared1, **24 links** (VLESS ws/grpc/REALITY, VMess ×6, Trojan
tcp/ws/grpc/REALITY, Shadowsocks ×4): main IP :22 and :18080, Floating IP
:22 and :18080, 127.0.0.1:22 all **refused**; control OK on every link; the
test panel's sshd (another host) reachable. Hysteria2 (main IP and the FIP
link, users scA/own1): own addresses refused, other host reachable.
Two first-pass "refused" for the other host were 6 s timeouts and passed on
the recheck.

### Finding 106 (new, rc.2): tunnel clients reached the node itself

Same test through **WireGuard** (wg-fresh, users scA and own1): the node's
main IP :22 answered with the SSH banner and the echo on :18080 answered
with the client's tunnel address (`10.66.0.x`). **IKEv2** (own1, PSK on the
Floating IP; `ike_test.sh` with the observer on the node itself): TCP and UDP
reached the node's echo (`10.73.0.1`); with the AWS observer the egress was
the FIP as configured. Cause: kernel tunnels enter through INPUT; finding
103's rule covers proxy sockets (OUTPUT) only. Fix cb9c5f8 (rc.3): from the
client pools only ICMP and DNS reach the node. The harness itself had used
the node as its default observer (earlier tunnel tests passed through this
gap); `ECHO` is now required. After-fix results: below.

### Aggregate speed limit (Z-06, rc.3, user lease2, 40 Mbit/s)

`speedshare.sh` (two downloads at once through two paths, 45 s; observers on
the other node, never on the node under test):

| Scope | Paths | Result |
|---|---|---|
| node (default) | REALITY Hetzner alone | 36.9 Mbit/s |
| node | REALITY Hetzner + REALITY AWS ip4 | 36.8 + 37.3 = 74.1 (each node its own 40) |
| node | WireGuard Hetzner + REALITY AWS ip4 | 37.4 + 37.2 = 74.6 |
| **total** | REALITY Hetzner alone | 30.5 Mbit/s |
| total | REALITY Hetzner + REALITY AWS ip4 | 16.2 + 14.1 = **30.4** |
| total | WireGuard Hetzner + REALITY AWS ip4 | 16.3 + 15.4 = **31.8** |
| total | Hysteria2 AWS ip4 + REALITY AWS ip4 (one node, two protocols) | 32.8 + 33.0 = **65.9 — FAIL** |
| total | Hysteria2 AWS ip4 alone | **67.6 — FAIL** |

Hysteria2 cause (timeline of the node's tc and a 20 s packet capture per
run): in steady state the user's class carried ≈ 32–38 Mbit/s in every run;
the bad runs differ in the first seconds: Hysteria2 is shaped by the
client's address, learnt at login, and the shaper was re-applied only at
the agent's 5 s tick; Hysteria2 sent 150–200 MB at 200+ Mbit/s before.
4 of 9 single runs averaged 55–72 Mbit/s. Fixed in e58f801 (a new client
address of a limited user triggers the reshape at once,
`TestHysteriaNewClientReshapesAtOnce`); re-test on rc.4 below.

### v1.3.0 release (2026-12-05) and final checks

PR #9 (dev/v1.3.0 → main, CI green: test, ui, android; squash a799adc,
tree identical to the tested branch head) → annotated tag `v1.3.0` (admin
bypass of the creation ruleset) → release workflow: build, tests, e2e,
publish ("Latest", not a pre-release). From a clean download: SHA256SUMS
8/8 OK, build provenance (`gh attestation verify`) 8/8 OK. Tags v1.0.0 …
v1.2.0 unchanged; repository public; secret scanning: 0 alerts.

App (Vaslid VPN 1.0.0): built from the tagged commit in a clean worktree
(`scripts/android/build.sh 1.0.0`: engine tests, gomobile, Gradle release
build) and attached to the same release: APK, Play AAB, CycloneDX SBOM (162
components), third-party notices, `Vaslid-VPN-SIGNER.txt`,
`Vaslid-VPN-SHA256SUMS` (5/5 OK). No private key block, signing property or
test address in the APK or AAB (only Go's own PEM error strings and the
public module path); AAB signature verified with jarsigner. The app files
carry no GitHub attestation (built outside CI, docs/app.md).

Test environment on v1.3.0 (published updaters, checksum checked): panel
healthy with a pre-update backup, both nodes online on agent v1.3.0
(a799adc). Test panel app releases: the two test builds deleted (the
active one only after the final build was activated — the panel refuses to
delete an active release), final 1.0.0 uploaded (accepted: same signer),
active.

Final emulator pass (AVD `vaslid-test`, **not a physical phone**): the
release APK installed over the test build (same signer, session kept),
Persian UI, connect through hetzner-node · REALITY, exit IP verified by the
app 91.107.244.174, traffic counters in the page format, panel shows the
device connected (vless, host 1), disconnect → no VPN on the device, panel
"disconnected".

Stable smoke: scB AWS links 12/12 from ip2/ip4, shared1 Hetzner links
23/23 from 91.107.244.174 (observer on the other node), WireGuard scC → ip3
13.63.243.249, metadata service unreachable.

Cleanup: egress observers stopped and their units removed on the panel
host and both nodes (nothing listens on 18080/18054); the panel host's
IKEv2/XAuth/L2TP test client (strongSwan, xl2tpd) disabled; temporary
scripts, client run directories and old dev bundles removed; the deleted
migration server's address (91.107.243.97) removed from the Hetzner
node's learnt panel addresses (it would have expired on ~2026-12-10);
lease2 back to 20 GiB, no speed limit; speed scope "node". Cloudflare:
records outside the test namespaces unchanged (12, hash c6afdbc1…); test
records: paneltest, nodetest, node/ip1–ip4.awstest, fip1.hztest. Hetzner
test project: the two test servers and fip1 only. **Open:** the AWS
security-group rules TCP 18080 / UDP 18054 are still present — the AWS
session expired and needs the owner's `aws login --profile vaslid-test`.

The panel also lists a device "samsung SM-A505F" (Android 11, software key
attestation) of test user scB with the test build 1.0.1, enrolled
2026-12-04 22:52 UTC and last seen 23:03 UTC, not by these tests; nothing
about what was run on it is known here, and no result is derived from it.

### Aggregate speed limit on rc.4 and rc.5 (Z-06, lease2, 40 Mbit/s)

rc.4 (e58f801, Hysteria2 reshaped at once) fixed the burst: Hysteria2 on
AWS ip4 alone, total scope, 5 × 30 s: 30.1 / 27.7 / 26.7 / 24.6 / 24.7
Mbit/s (≤ 40, PASS). Two protocols on **one** node still had one limit
each: Hysteria2 + REALITY on ip4, total scope: 50.8 / 55.4 / 54.8 Mbit/s
(**FAIL**: the shaper had one class per protocol).

rc.5 (f350ffd, f6faa17): one HTB class per user on the node's IFB for all
download paths (Xray by mark; Hysteria2, VIP, WireGuard, PPP redirected
with `skbedit priority 2:<minor>`), one shared hashlimit per user for tunnel
upload. Node scope, 30 s each:

| Paths (one node, AWS) | Runs (Mbit/s, sum) |
|---|---|
| Hysteria2 + REALITY on ip4 | 37.1 / 37.2 / 36.9 (≈ 18 + 19 each) |
| Hysteria2 alone | 36.9 / 36.5 / 36.7 |
| WireGuard + REALITY on ip4 | 37.1 / 37.2 |
| IKEv2 (app on the emulator, path-limited ~3.5 Mbit/s) + REALITY | 2.2 + 35.3 = 37.5 |

Node state during the runs: one IFB class for lease2, VIP redirects on ens5
and ens6, a single hashlimit table `vu34r28` with two rules. The rendered tc
and iptables were accepted by the kernel tools in a throwaway namespace on
the test panel host (tc rc=0, iptables-restore OK) and by CI `TestReal*`
as root. Upload of Xray and Hysteria2 keep separate limits (known gap 1).

### Upgrade v1.2.0 → v1.3.0-rc.2 and backup/restore with the app (Z-41)

Temporary Hetzner server `Vaslid-Mig-Test` (mig1.hztest.vaslid.com),
installed with **v1.2.0** from its release; test users mig_a/b/c (3 GiB, 20
Mbit/s, 2 devices, expiry 2027-12-28); fingerprint per user: id, name,
limits, expiry, status, sha256 of the subscription token.
- `update-panel.sh` of rc.2 (checksum checked): pre-update backup, healthy,
  `v1.3.0-rc.2 schema v13`. Users **identical** to the v1.2.0 fingerprint.
- App: APK 1.0.0 uploaded (signer f9d8b662…, stored as
  `app/releases/<sha256>.apk`); panel backup (owner download) contains
  `vaslid.db`, `master.key`, `manifest.json` and the APK.
- Restore: panel stopped, the APK file **deleted**, `vaslid-panel setup
  --restore`: APK back (same size and sha256), release listed with its file,
  users identical again. Download through mig_a's subscription page
  (ticket → 303 → stamped APK): valid APK (25 900 325 bytes, classes.dex).

### In-app IKEv2 (Vaslid VPN, emulator `vaslid-test`, rc.3 → rc.4)

Emulator, not a real phone. Test users `scC` and `lease2`.

| Step | Result |
|---|---|
| rc.3 app, AWS ip3 IKEv2 (core identifies as paneltest.vaslid.com) | **Bug**: AUTH_FAILED; charon "no matching peer config": the app sent the server's identity as its own |
| Android 13 full IKE parameters (`IkeTunnelConnectionParams`), 9 variants (proposals, identities, CA, EAP identity, MOBIKE) | refused by Android itself: `provisionVpnProfile` → "PersistableBundle was null"; dropped |
| EAP user as the local identity, core identifying as its own host address (ip4 acme core), ECDSA Let's Encrypt certificate | **Bug**: IKE_AUTH response rejected by the phone: "Unrecognized ASN.1 objects for Signature algorithm and Hash" (Android's IKE verifies RSA signatures only) |
| rc.4: agent obtains a second, RSA Let's Encrypt certificate for IKEv2 acme cores | issued for ip2 and ip4 within 9 s of the update (issuer YR1, `rsaEncryption`); TLS inbounds keep ECDSA |
| rc.4 app → ip4 IKEv2 (`lease2`, host made public for the test) | connected in 2 s; charon: ESTABLISHED, ESP AES_GCM_16-256; exit 51.20.221.254 seen by the Hetzner observer 3/3; disconnect → direct again |
| Bulk download 20 MiB (public mirror) | 20,971,804 bytes received; panel counted 22,418,617 bytes (1.07×: headers + background traffic) |
| Quota | with 12 MB left the download stopped at 8.7 MB; usage 5,368,557,621 of 5,368,709,120 bytes (no overshoot) |
| Endpoint whose core identifies by another name (ip3) / ECDSA certificate | listed as unavailable with the reason (`ikev2_server_id`, `ikev2_cert_ecdsa`), no failing connect |
| Traffic counters | the app showed "0 B" for IKEv2 (Android gives apps no counts) — now a note instead |

## Session 11 — v1.2.0 (2026-12-03): every IP independent, per-IP cores, PPTP removed

Environment: test panel paneltest.vaslid.com (Hetzner, also the test
client), Hetzner node nodetest (Floating IP 167.233.177.86), AWS eu-north-1
node t4g.small (main 13.63.157.39, ip1 86.112.0.33, ip2 13.61.70.13, ip3
13.63.243.249, ip4 51.20.221.254). Observer (`tests/real/echo`) on the
Hetzner node. Build: **v1.2.0-rc.2** (published pre-release from the
workflow; SHA256SUMS and provenance verified; rc.1's build had failed on a
test data race and was not published). Production server and DNS untouched.

### Upgrade v1.1.0 → rc.2 (real panel and both nodes, official commands)
- Panel: pre-update backup, schema 12, healthy. Every one of the 8 test
  users' subscriptions **byte-identical** before/after (sha256 of the sorted
  link list; 41–49 links each).
- Migration on real data: the shared IKEv2/XAuth/L2TP cores were split into
  14 per-IP cores (`xauth-hz · ip3.awstest…`, `l2tp-hz · fip1.hztest…`, …;
  same port/PSK/identity); PPTP core and its 7 hosts removed; both nodes
  kept the v1.1.0 egress model (`owner_egress`, they had dedicated owners).
- Nodes: updater removed pptpd ("removing pptpd …"), agent rc.2; charon
  shows one connection per IP (`vaslid-l2tp-37..40`, `vaslid-xauth-28..31`,
  `vaslid-ikev2-32..34`). All 40 core activations `running` after the node
  update. Finding: while a node still ran agent v1.1.0 the split cores were
  shown `pending` (the old agent serves them through one union connection);
  fixed after rc.2 (`TestLegacyAgentSharesIPsecCoreStatus`).
- Kept v1.1.0 model after the upgrade: ded3 main/ip3/ip4 as before, ded2
  (dedicated ip2) leaves from 13.61.70.13 on every AWS core, own1 from its
  Floating IP on every Hetzner core.

### §13 combined access (AWS node switched to the endpoint model)
`tests/real/ippool/v120_scenario.sh`: users scA/scB/scC; main → A
(released, confirmed by the node, dedicated), ip2 → B, ip3 → {A, C}, ip4
public, ip1 available; IP wizard on main, ip2, ip3, ip4 (REALITY, Trojan-TLS
with the IP's domain, Hysteria2, WireGuard, IKEv2, XAuth, L2TP). The agent
API and SSH on the main address kept working while it was dedicated. The
wizard created only the selected IP's cores and hosts, reused the split
per-IP IPsec cores, and ended with the ports and `aws ec2
authorize-security-group-ingress` commands; 2053/udp (Hysteria2) was the
one port the test security group lacked and was opened from that output.
The agent's pool: main owner A, ip2 owner B, ip3 selected [A, C], ip4
public, ip1 inactive.

**Xray + Hysteria2, TCP and UDP egress seen by the observer** (139
configs, no failure):

| User | main 13.63.157.39 | ip2 13.61.70.13 | ip3 13.63.243.249 | ip4 51.20.221.254 | ip1 (available) |
|---|---|---|---|---|---|
| A | 10 configs | not in subscription | 9 | 6 | never |
| B | not in subscription | 6 | not in subscription | 6 | never |
| C | not in subscription | not in subscription | 9 | 6 | never |

**IKEv2** (EAP, certificate; client trusts the ISRG roots like a phone's
system store): A main/ip3/ip4, B ip2/ip4, C ip3/ip4 — each up with TCP and
UDP egress from that IP; every other combination has no profile in the
user's subscription.

**Tamper** (`v120_tamper.sh`, own credentials): C's and B's UUID on the main
core, B's on ip3's core, C's on ip2's core, A's main link dialled at ip2 and
at ip1, B's ip4 link at ip3 and at main, A's ip3 link at ip1 — all
**REFUSED**; baselines A main 13.63.157.39, B ip4 51.20.221.254. IKEv2 with
an own profile dialled at another IP (A→ip2, B→ip3, C→main, A→ip1,
B→main): A→ip2 and B→main refused at authentication; the others complete
EAP (charon's EAP secrets are global) and the agent terminates the SA
20–60 ms after establishment ("IPsec session refused: terminating … not
authorized on this core"); no traffic in any case.

**XAuth and L2TP** (credentials read from each user's own subscription
page, `pppsub.sh`): A main/ip3/ip4, B ip2/ip4, C ip3/ip4 — every tunnel up
with TCP and UDP egress from that IP (one TCP probe of B XAuth→ip4 failed
once, two reruns passed); every other combination has no item in the
user's page. **WireGuard**: A main/ip3/ip4, B ip2/ip4, C ip3/ip4 with
egress from that IP; instance metadata unreachable (IMDS=000); no config
for the other combinations.

### Hetzner node (nodetest) in the endpoint model; Floating IP (§18)
`POST /nodes/1/egress-mode {owner_egress:false}` on rc.2; observer on the
AWS node. The Floating IP 167.233.177.86 is dedicated to own1; the agent
adds it (`ippool-addrs.json`), it is in no netplan/networkd file.

| Check | own1 via the FIP cores (REALITY, Hysteria2) | own1 / shared1 via the main cores |
|---|---|---|
| endpoint model, before reboot | egress 167.233.177.86 | egress 91.107.244.174 |
| reboot (up 19:35:48, agent 19:36:02) | FIP back on eth0; egress FIP | main |
| `systemctl restart systemd-networkd` | agent log "ip pool rules or addresses changed outside the agent; re-applying"; FIP back after 5 s; egress FIP | — |
| agent stopped | REALITY egress FIP; Hysteria2 new login refused (known: auth needs the agent) | — |
| NAT + mangle tables flushed | egress FIP (no main fallback) | — |
| agent stopped and FIP deleted from eth0 | both refused (no leak via main) | — |
| agent started again | FIP re-added in 2 s; egress FIP | — |

At boot the FIP Hysteria2 process failed once with "bind: cannot assign
requested address" (it started before the agent added the address) and
was running 2 s later (agent apply); no user-visible effect after boot.

### §24–25, §27 Accounting, quota overshoot and speed limits (rc.3)
Client: the test panel host (hiddify-core, one stream, VLESS-REALITY on the
Hetzner node's main IP); observer on the AWS node (an observer on the node
itself goes over loopback and bypasses the shaper: not a valid setup).
`overshoot3.sh` (subscription URL over stdin only).

| Speed limit | Quota | Rate reached (separate 30 s run) | Client got vs quota | Panel vs quota | Client − panel |
|---|---|---|---|---|---|
| 20 Mbit/s | 50 MiB | — (shaper: 37.1/40 Mbit/s below) | −0.35 MiB (idle node's ≤ 1 MiB slice; user active, reconnect gets it) | −0.34 MiB | −0.011 MiB |
| 100 Mbit/s | 200 MiB | — | +0.42 MiB | +0.44 MiB | −0.018 MiB |
| 500 Mbit/s | 500 MiB | 448 Mbit/s | +10.84 MiB (2.2 %) | +10.86 MiB | −0.020 MiB |
| 1000 Mbit/s | 1000 MiB | **~620 Mbit/s: the path's maximum** (unlimited: 614) — the limit did not bind | +25.44 MiB (2.5 %) | +25.46 MiB | −0.020 MiB |

Client and panel agree within 0.02 MiB in every case (nothing lost or
double counted). A real 1000 Mbit/s rate was not reached on this path
(EXTERNAL LIMITATION; load instances on AWS need the expired AWS session).
Note: the first runs were split about half/half between the two nodes:
12,682 bytes charged on the AWS node at its agent update made it "recently
active" for 15 min (lease design: a node used in the last 15 min keeps a
proportional share); the table was measured after that window.

**Real finding (fixed, rc.4): speed limits on an IP of a second network
interface.** own1 with 40 Mbit/s, per-node scope, two downloads at once:
Hetzner main IP 37.1 Mbit/s, AWS ip4 (second ENI, ens6) **533 Mbit/s** — the
shaper existed only on the main interface. With the fixed agent (dev build
of the branch): 37.1 + 37.4 Mbit/s. Security review 97.

**§27 shared limit across nodes** (scope "total", own1 40 Mbit/s, both
nodes at once, 60 s averages including the ramp from the floor share):
Hetzner 17.6 + AWS 15.7 = **33.3 Mbit/s** in total (per-node scope: 74.4);
one node alone 33.7 Mbit/s.

### §28 Device limit across IPs; §25 accounting through a strongSwan restart
`device_test.sh` (client: test panel host; device A = its IPv4 on the
Floating IP core `fip-reality`, device B = its IPv6 on a main-IP core
`m-vless-tcp-reality` of the same node; observer paced at 2 MB/s):

| own1 device limit | Device A (60 s) | Device B (starts after 10 s) |
|---|---|---|
| 1 | 117 MB, undisturbed | cut after **0.7 s** (1.3 MB), refused |
| removed right after the kick, rc.3 agent | 116 MB | **0 bytes** — still blocked (10 min block) |
| removed right after the kick, fixed agent (rc.3+dev2) | 117 MB | **50 s, 97 MB** — at once |

Real finding (fixed): a device-limit block (10 min on the node) outlived the
admin's change of the limit. The agent now ends the blocks of a user whose
limit was removed or raised when the panel's device leases arrive
(`TestDeviceKicksLiftedWhenLimitLoosened`).

IKEv2 accounting (scA, AWS node): 400,000,000 bytes downloaded → 416,445,205
charged (104.11 %: inner IP packets incl. TCP/IP headers). A 3 GB download
cut by `systemctl restart strongswan` after 1,484,645,024 bytes → 1,545,970,773
charged (104.13 %): the restart neither lost nor double counted bytes.

### v1.2.0 release (2026-12-04) and final smoke test
PR #7 (dev/v1.2.0 → main, CI green, squash) → tag `v1.2.0` (admin bypass
of the creation ruleset) → release workflow: build, tests, e2e, publish
(9 assets, "Latest"). Verified from a clean download: SHA256SUMS 8/8 OK,
build provenance (`gh attestation verify`) 8/8 OK. Tags v1.0.0, v1.0.1,
v1.0.2, v1.1.0 unchanged; repository public; secret scanning: 0 alerts;
the release diff contains no keys, tokens, subscription links or the test
PSKs.

Test panel and both nodes updated rc.5 → v1.2.0 with the published,
checksum-verified updaters (panel backup taken by the updater; nodes
applied). Smoke test on v1.2.0:
- Xray/Hysteria2: scA 23, scB 12, scC 14 links on AWS; own1 26 and shared1
  23 on Hetzner (incl. own1's Floating IP): every link TCP and UDP from the
  expected IP (98/98).
- Tamper script: 9/9 refused, baselines up.
- IKEv2 (scA, ip3), XAuth (scB, ip2), L2TP (scC, ip4) up from the right
  IP; L2TP on ip3 with ip4's PSK refused; WireGuard scC (ip3) and own1
  (Hetzner main) with egress from their IP, metadata service unreachable.

Cleanup: API key `vt-session11-revoke` deleted and its file removed;
egress observers stopped on both nodes; dev agent builds and rollback
copies removed; load users deleted. Cloudflare: records outside the test
namespaces unchanged (11, hash 72d4020a…), test records: paneltest,
nodetest, node/ip1–ip4.awstest, fip1.hztest. Open (AWS session expired):
the observer ports (TCP 18080, UDP 18054) in the AWS test security group
— nothing listens on them now.

### §37 Load on the v1.2.0 model (rc.5)
Client: test panel host (Hetzner); users ld1…ld20, one Xray client each,
300 MB download per user at once; REALITY on the Hetzner node's main IP
(observer on AWS) and on the AWS node's ip4 (second ENI, observer on
Hetzner); 55 cores on the AWS node, all v1.2.0 per-IP cores active. CPU =
average and maximum of the busy seconds (mpstat), both nodes 2 vCPU.

| Node | Users | Complete | Aggregate | CPU avg / max | RAM used | Panel counted |
|---|---|---|---|---|---|---|
| Hetzner (2 vCPU) | 1 | 1/1 | 800 Mbit/s | 27 % / 56 % | 451 MiB | payload + 459 B |
| Hetzner | 10 | 10/10 | 3.48 Gbit/s | 67 % / 99 % | 465 MiB | payload + 459 B/user |
| Hetzner | 20 | 20/20 | 3.24 Gbit/s | 77 % / 100 % | 467 MiB | payload + 459 B/user |
| AWS t4g.small (arm64) | 1 | 1/1 | 706 Mbit/s | 26 % / 45 % | 464 MiB | payload + 462 B |
| AWS t4g.small | 10 | 10/10 | 2.73 Gbit/s | 66 % / 99 % | 492 MiB | payload + 462 B/user |
| AWS t4g.small | 20 | 20/20 | 0.99 Gbit/s (48 s) | 59 % / 99 % | 473 MiB | payload + 462 B/user |

Every user left from the expected address (Hetzner main, AWS ip4). The
AWS 20-user run took 48 s (burstable CPU credits and the cross-region path;
earlier same-region figures in session 10). Idle nodes on rc.5: Hetzner
10.0 %, AWS 8.6 % CPU busy, 4 collections in 20 s each (rc.4: 28 %, 23
collections in 5 s). Not a capacity guarantee for other paths or sizes.

### rc.4 on the test servers; idle-node CPU (real finding)
rc.4 published (build, tests, SHA256SUMS, provenance; checksum and
attestation verified), test panel and both nodes updated with the published
updaters (checksum checked). Regression on rc.4:
- §13 scenario: 49/49 Xray/Hysteria2 links of scA, scB, scC with the
  expected egress (A: main, ip3, ip4; B: ip2, ip4; C: ip3, ip4); tamper
  script 9/9 refused, baselines up; IKEv2, XAuth, L2TP, WireGuard of B and
  C up from their IPs (metadata service unreachable).
- PSK matrix 10/10; rotation of ip4's PSK through its L2TP core only: the
  XAuth core followed, ip3 unchanged; on the node the new key works on ip4
  (XAuth, L2TP), the old one is refused, the main IP keeps its key.
- Second ENI shaped: own1 40 Mbit/s → 36.9 (Hetzner) + 37.4 (AWS ip4).
- Full subscriptions: own1 40/40, shared1 37/37 (32/29 through
  hiddify-core, 6 VMess, 2 WireGuard each) with the right egress.
- Device limit 1: second device cut after 3.2 s; admitted at once after the
  limit was removed.

**Real finding (fixed, rc.5): an idle node collected 4–5 times per
second.** Idle Hetzner node (2 vCPU): 28.3–28.9 % CPU busy; `strace`: 23
full collections (`xray api statsquery -reset`, `wg show`, …) in 5 s
instead of one per 5 s. Cause: every idle user with a quota holds the
panel's 1 MiB idle lease, below the agent's 2 MiB "near the ceiling"
margin, so the node counted as near the limit forever and collected on
every 100 ms tick. Fix: only transferring users can be near (a user
starting from idle is caught by the 100 ms lease watch). With the fixed
agent (rc.4+dev1): 11.5 % idle CPU (agent 2.2 %), 2 collections in 10 s;
quota cut from idle unchanged: 20 Mbit/s −0.49 MiB, 100 Mbit/s +0.71 MiB,
500 Mbit/s +6.74 MiB (client − panel ≤ 0.03 MiB). A 20 Mbit/s run 840 s
after the user's last use of the other node stopped 9.8 MiB early (the
15-minute recent-use lease split, known-gaps 56), the rerun after the
window −0.49 MiB.

### §17 Independent PSKs per IP on the real charon (AWS node)
ip3's XAuth and L2TP cores got a new PSK through the API (generated
locally, never printed); ip4 and the main IP kept theirs. Client: scA, the
credentials of each host as its own subscription page shows them;
`PSKHID` = take the PSK of another host of the page.

| Agent | Own key: ip3 XAuth / L2TP | Own key: ip4 XAuth / L2TP, main XAuth | Other IP's key (ip3↔ip4 XAuth and L2TP, ip3's on main) |
|---|---|---|---|
| rc.3 | **refused / refused** (charon: "decryption failed") | up / up, — | **ip3 accepted ip4's key** (XAuth and L2TP); ip4 refused ip3's |
| fixed (rc.3+dev3) | up (13.63.243.249) / up | up (51.20.221.254) / up, up (13.63.157.39) | **refused in all 5 cases** |

Cause: charon's IKEv1 responder ranks shared keys by the client-side match
first; the main IP's key was loaded for `%any` and beat the key owned only
by ip3's address. Fixed keys: `loaded IKE shared key ... for:
'172.31.19.50', '%any'` (one per address, main included). IKEv2 (cert
mode) unchanged: scA on ip3, main, ip4 and scB on ip2 up with the right
egress. IKEv2 in PSK mode: render test only (no PSK-mode IKEv2 core on the
test nodes). The API first saved the refused XAuth PSK change (finding
99); now the PSK of an IP is changed for both IKEv1 cores in one request.

### rc.3 on the test servers
Panel and both nodes updated with the published rc.3 scripts (checksums
checked; provenance attestation verified). Before the AWS agent update, the
rc.3 panel with the **v1.1.0 agent** (finding 96 fix): node-wide main cores
serve only A; ip2 B; ip3 A, C; ip4 everyone but B (v1.1.0 owner rule);
merged IPsec connection A, B. Traffic: A main→13.63.157.39, ip3, ip4; B
ip2; C ip3, ip4; tamper script: every cross-IP attempt REFUSED; C IKEv2 on
ip3 refused (not in the merged connection; the link is hidden from C since
the next build). After the agent update to rc.3: endpoint model back (B
again on ip4), all 55 cores running; the v1.1.0 updater's `pptpd` package
stayed installed and disabled (default config, not Vaslid-marked) and was
purged by hand.

**Full subscription in the Hiddify engine (§30)**: own1 has 40 links (12
VLESS, 12 Trojan, 6 VMess, 4 Shadowsocks, 4 Hysteria2, 2 WireGuard) over
both nodes: **38/38** through hiddify-core with TCP and UDP egress (23 from
the Hetzner main IP, 3 from own1's Floating IP, 6 from AWS ip4, 6 VMess from
the Hetzner main IP) and the 2 WireGuard links through WireGuard tools in a
namespace (Hetzner main IP, AWS ip4; metadata service unreachable): 40/40.
Not run in the Hiddify app on a phone.

### §34 Upgrade paths to rc.3 (temporary Hetzner CX23 `Vaslid-Mig-Test`, mig1.hztest.vaslid.com)
Published installers/updaters only (SHA256SUMS checked each time); installer
output kept in a root-only log (credentials never printed). Data seeded on
v1.0.0 (5 users with limits/groups/device limit, 2 groups, a node, one core
per protocol incl. PPTP, hosts) and on v1.0.1 (main + 2 pool IPs, IKEv2/
XAuth/PPTP hosts per IP created by v1.0.1, IKEv2/L2TP hosts on pool IPs
with groups). A snapshot (users with limits, groups and token hashes;
groups; cores; hosts with core and groups) compared after every step.

| Path | Result |
|---|---|
| v1.0.0 → v1.0.1 → v1.0.2 → v1.1.0 (chain) | every step healthy; snapshot unchanged at each step |
| v1.1.0 → rc.3 (end of chain) | healthy, schema 12; users/groups unchanged; PPTP core + 5 hosts removed; IKEv2/XAuth/L2TP split into 5 per-IP cores; every IPsec host kept (remark, groups) on its IP's core; main-IP hosts on the original cores; audit `migration_pptp_removed`, `migration_ip_cores` |
| v1.0.0 → rc.3 (direct, from v1.0.0's pre-update backup) | healthy; only PPTP removed (1 core, 1 host); `migration_hosts_public` (v1.0.0 hosts without a group made public, as in v1.0.1) |
| v1.0.1 → rc.3 (direct) | same result as the chain |
| v1.0.2 → rc.3 (direct) | same result as the chain |

Going back to each older version used its own binary and `setup --restore`
of its pre-update backup; the restored data equalled that version's
snapshot every time. Not covered here: dedicated-IP ownership (needs an
enrolled agent; covered on the real nodes, v1.1.0 → rc.2 above).

### §34 Rollback (test panel and AWS node)
Panel (rc.2, schema 12): backup of the current state kept outside the
backup directory; published v1.1.0 binary (SHA256SUMS checked) started on
the schema-12 database: **refused** ("database schema v12 is newer than
this binary (v11)"), database unchanged (users 11, cores 51 before/after).
`setup --restore` of the automatic pre-update backup with v1.1.0: healthy,
v1.1.0 data back (shared IPsec cores, the PPTP core, 8 users); both nodes
online with rc.2 agents under the v1.1.0 panel, all cores running; Xray and
Hysteria2 egress checked (own1 from its FIP on every core, v1.1.0 model;
shared1 from the main IP). Forward again: rc.2 binary + restore of the
schema-12 backup: healthy, 11 users, per-IP cores and AWS IP modes intact.
Observed and documented (upgrade-1.2.0.md §2): the nodes refused the
restored panel until **take over nodes** (split-brain guard), and the
post-restore review then disabled every user and the dedicated IPs whose
state had changed on the nodes meanwhile (re-enabled by hand).

Node (AWS) rolled back to agent v1.1.0 with the v1.2.0 panel while the
main IP was dedicated to A: **finding 96** — the panel's compatible state
refused A on the whole node and served every other user on the node-wide
cores (A's main address). No traffic left that way in the test (the users
were held by the review at the time), but the state was wrong. Fixed in
rc.3 (main IP mode kept on node-wide cores and on the merged IPsec
connection; `TestLegacyAgentKeepsMainIPMode`).

### §26 Targeted revocation (C removed from ip3 while connected to ip3 and ip4)
`v120_revoke.sh`: two downloads at once through the same node's Xray (ip3
REALITY via hiddify-core, ip4 REALITY via the Xray client), observer
paced at 2 MB/s (`/bytes?rate=`), then `POST …/ips/{ip3}/access {selected:
[A]}`:

| Run | ip3 transfer cut after the API call | ip4 transfer |
|---|---|---|
| 1 | 0.30 s | completed (60 MB) |
| 2 | 0.31 s | completed (60 MB) |
| 3 | 0.30 s | completed (60 MB) |

Agent log: "xray: closing connections on an inbound the users may no
longer use" for each ip3 inbound at the apply (0.75 s after the call in
the panel log; the API returns after the push). IKEv2 C→ip3 held with a
probe every 2 s: last egress 19:32:09, API call 19:32:09.97, no egress from
19:32:11. **Measurement note**: with the client-side rate limit used until
v1.1.0 (`curl --limit-rate`), the server's socket had ~3.4 MB queued
(`ss` Send-Q) and the client kept reading that backlog for 6–7 s after the
cut; the v1.1.0 figure (6.5 s, known gap 43) measured the backlog, not the
revocation. Server-paced sending removes the artefact.

## Session 10 — v1.1.0 (2026-12-03): IP access modes, IP sync, wizard, devices, overshoot

Environment: test panel paneltest.vaslid.com (Hetzner, 91.107.244.251; also
the test client), Hetzner node nodetest (91.107.244.174, Floating IP
167.233.177.86 = own1), AWS eu-north-1 node t4g.small (main 13.63.157.39 +
Elastic IPs ip1–ip4, ip4 on a second ENI). Observer (`tests/real/echo`) on
the Hetzner node for AWS tests (a third host: client = panel host). Builds:
v1.1.0-rc.1 (published pre-release, workflow) and rc.2 (workflow build
artifact, installed with `--bundle`; same SHA256SUMS), rc.2+dev1 (panel
only: idle-node lease cap). Production server and DNS untouched.

### Owner's manual test (reported by the owner, v1.0.2)

After v1.0.2 was released the owner tested two test users on real phones:
every protocol tested connected and was usable for both users. Device
models, OS versions and client apps were not reported and are not assumed;
this is a manual result, not part of the automated tests.

### IP sync (rc.1, real nodes)

| Node | Result | Second run |
|---|---|---|
| Hetzner | main 91.107.244.174 added as `primary`/public (source sync); Floating IP row (manual) kept, region `eu-central` and interface filled from the metadata service | unchanged 2 |
| AWS | main 13.63.157.39 added (IMDSv2); ip1–ip4 kept (manual rows, owners untouched), `elastic`, ENI ids, `ens5`/`ens6` filled | unchanged |

The main IP never reached the agents (VASLID-IPIN on the Hetzner node lists
only the Floating IP).

### Access modes on AWS (rc.1): ip1 dedicated ded1, ip2 dedicated ded2,
ip3 selected {ded3, ded4}, ip4 selected {ded3} (later public)

Xray (REALITY, TLS), Hysteria2 through Hiddify core; TCP and UDP egress seen
by the observer:

| User | main-IP cores | ip3 cores | ip4 cores |
|---|---|---|---|
| ded3 (member of ip3 and ip4) | 13.63.157.39 | 13.63.243.249 | 51.20.221.254 |
| ded4 (member of ip3) | 13.63.157.39 | 13.63.243.249 | not in its subscription |
| shared1 | 13.63.157.39 | not listed | not listed |
| ded1 (dedicated ip1) | 86.112.0.33 (own IP) | not listed | not listed |

Tamper (own credentials on configs of an address the user may not use):
shared1 and ded4 on ip4 REALITY, ded1 on ip3 REALITY, shared1/ded4 on ip3/ip4
Hysteria2, shared1's main-core config dialled at the ip3/ip4 address — all
REFUSED; control (ded3 on ip4) 51.20.221.254.

Tunnels: IKEv2 ded3→ip3 13.63.243.249, ded3→ip4 51.20.221.254, ded4→ip3
13.63.243.249; ded4→ip4 and ded1→ip3 authenticate but get no address and no
traffic. XAuth ded3→ip3 13.63.243.249; ded4→ip4 gets an address, no traffic.
L2TP (per-address xl2tpd, also for shared addresses) ded3→ip4 51.20.221.254,
ded4→ip3 13.63.243.249; ded4→ip4 refused.

Public ip4: shared1 and ded4 leave from 51.20.221.254 on REALITY, Trojan
and Hysteria2; ded1 (owner of a dedicated IP) gets no ip4 host and is
refused with its own UUID.

Live member removal: ded4 removed from ip3 during a 2 MB/s download — the
transfer stopped 6.5 s after the API call returned, no egress afterwards.

Fail-closed: agent stopped — Xray on ip3 still 13.63.243.249 (running
config), Hysteria2 refused (auth needs the agent), a new IKEv2 session gets
no traffic; never the main IP. `iptables -t nat -F VASLID-EGRESS` under a
live IKEv2 session on ip3: traffic dropped at once (no egress, never the
main IP), the agent logged "ip pool rules changed outside the agent;
re-applying" and restored the rules 60 s later. Reboot of the EC2 node:
ded3 ip3/ip4/main, shared1 main/ip4, ded1 ip1 and IKEv2 ded3→ip3 identical
to before.

### Wizard (rc.1, ip3)

Job output: IP and node checks, DNS ip3.awstest → 13.63.243.249, access
kept (selected), cores trojan-tcp-reality (8443), vless-ws-tls (9443),
vmess-grpc-tls (10443), WireGuard created bound to ip3, 1 host each,
Ungrouped, node applied revision 218, every core `running`. The TCP checks
reported the new ports unreachable: the AWS security group does not open
them (rc.2 reports such items as `warn` with that reason; UDP hosts are no
longer probed with TCP). Ungrouped hosts in no subscription; after
`POST /api/hosts/bulk-access {mode: public}` they are listed for ded3 and
ded4 only (not shared1, not ded1).

### Bug found and fixed (rc.1 → rc.2)

A user with a speed limit could not use a core bound to a shared address:
the live xray update added the routing rule for the user's
`ipout-<address>-u<id>` outbound but not the outbound ("non existing
outTag" in xray's log). Fixed in the per-user outbound set
(`isUserOutbound`), regression test; rc.2 verified on the node.

### Upgrade paths to v1.1.0 (local, same binaries' API; macOS builds of the tags)

Each old panel (built from its tag) was seeded through its own API: two
nodes, all protocols, public hosts, a "vip" group, and the v1.0.0 way of
giving a user a dedicated server — a second node whose host belongs only to
the group `g_dedi` with one user. Every user's subscription was recorded,
the v1.1.0 binary started on the same data directory (migrations
0008–0011 / 0010–0011), and the subscriptions recorded again:

| From | Links before / after | Result |
|---|---|---|
| v1.0.0 (schema 6) | 31 / 31 | identical except `fp=chrome` on TLS links (the v1.0.1 default, as in the v1.0.2 upgrade) |
| v1.0.1 (schema 7) | 7 / 7 | byte-identical |
| v1.0.2 (schema 9) | 7 / 7 | byte-identical |

The dedicated-node host stays visible only to `u_dedi` after every upgrade
(group-based isolation kept; nothing becomes public). The real test panel
went v1.0.2 → rc.1 → rc.2 with the updater's automatic backups.

### Post-restore review with access modes (rc.2+dev1, real test panel)

Backup taken; then ip3 lost a member (selected {ded3, ded4} → {ded3}) and
ip4 changed public → selected {ded3}; the node applied both. Restoring the
backup: the restored panel compared the node's digest (new `pool_access`)
and disabled both IPs with audit entries `restore_review_ip` ("access
"selected:[7 8]" in the backup, "selected:[7]" on node …" and "access
"public" in the backup, "selected:[7]" …"); the usage collected after the
backup was charged once (`usage_reconciled`, 592 bytes).

### v1.1.0 release (2026-12-03)

PR #5 squash-merged (63704f5), main CI green, tag `v1.1.0` (admin bypass of
the creation ruleset on push) → release workflow → published (not a
pre-release), 9 assets. `SHA256SUMS` OK for all 8 files; `gh attestation
verify` OK for all 8 (`refs/tags/v1.1.0`). Tags v1.0.0/v1.0.1/v1.0.2
unchanged. Test panel and both nodes updated with the official update
commands. Final smoke (v1.1.0): own1 167.233.177.86, shared1
91.107.244.174 (Hetzner); ded1 86.112.0.33 and ded2 13.61.70.13 on every
config (dedicated); ded3 main/ip3/ip4, ded4 main/ip3/ip4, shared1 main/ip4
(selected and public); IKEv2 ded3 → ip3 13.63.243.249. Temporary AWS
instances, DNS record and observer rules removed; the 11 DNS records outside
the test namespace unchanged (hash 72d4020a…).

### Regression on rc.2/rc.3, Hetzner node (observer on the EC2 node)

own1 (Floating IP 167.233.177.86, dedicated): 25/25 Xray/SS/Hysteria2
configs, TCP and UDP from 167.233.177.86; shared1: 23/23 from
91.107.244.174. Tunnels: IKEv2, WireGuard, XAuth, L2TP (per-address
daemon) of own1 from 167.233.177.86, of shared1 from 91.107.244.174;
shared1 dialling the Floating IP: IKEv2 no traffic, L2TP refused; metadata
service unreachable through WireGuard (HTTP 000). PPTP stays off by
default (not re-run).

Wizard cores on ip3 after opening the AWS security group (TCP 8000–12999):
trojan-tcp-reality and vless-ws-tls (certificate verified by the client)
from 13.63.243.249 for ded3; the wizard's WireGuard core bound to ip3:
ded3 and ded4 from 13.63.243.249, metadata unreachable, shared1 has no
config.

### Release workflow without a reviewer (owner's decision), rc.3

`v1.1.0-rc.3` tag (admin bypass of the creation ruleset shown on push) →
build, tests, SHA256SUMS, provenance → published automatically (9 assets).
Test panel and both nodes updated with the official update commands.

### Clean installs from the public rc.3 release (temporary AWS instances)

- Node: panel's install command (enrolment token via environment) on a
  fresh Ubuntu 24.04 c7i-flex.large → enrolled, IP sync found the main IP
  (instance type from IMDSv2), wizard created REALITY 443 + SS-2022 8080 on
  the main IP in a group, applied, `running`.
- Panel: official install command + `--domain p1.migtest.vaslid.com` on a
  fresh m7i-flex.large → healthy, valid Let's Encrypt certificate (checked
  without `-k`), HSTS, panel only under its secret path.
- Installer failure paths: wrong pinned sha256 → "install.sh checksum
  mismatch - not running it" (exit 1); missing release file (404) → "could
  not download install.sh" (exit 1); truncated panel bundle (`--bundle`,
  first 3 MB) → "checksum mismatch for the panel bundle - aborting"; nothing
  installed, temp files removed in every case.
- Rollback: fresh v1.0.2 → official update to rc.3 (backup
  `pre-update-v1.0.2-…`) → v1.0.2 installer with `--restore` that backup →
  v1.0.2 healthy. **Found**: the v1.0.2 installer run *without* `--restore`
  over a schema-11 database replaced the binary before refusing the
  database (panel left unable to start until re-updated). v1.1.0's setup
  now checks the database before touching the binary or the service
  (`TestCheckNotNewer`); released v1.0.x installers cannot be changed
  (docs/upgrade-1.1.0.md §2).

### Load and capacity (rc.3; client m7i-flex.large in the same region; VLESS+REALITY; 300 MB per user unless noted)

| Node | Users | Aggregate | Node CPU (avg/max of busy seconds) | RAM used |
|---|---|---|---|---|
| c7i-flex.large (2 vCPU, 4 GiB, x86) | 1 | 4.0 Gbit/s | 15 % / 25 % | 511 MiB |
| c7i-flex.large | 5 | 4.0 Gbit/s | 52 % / 83 % | 524 MiB |
| c7i-flex.large | 10 | 4.0 Gbit/s | 59 % / 79 % | 525 MiB |
| c7i-flex.large | 20 | 3.9 Gbit/s | 61 % / 88 % | 627 MiB |
| c7i-flex.large | 20 × 1 GB (40 s) | 4.0 Gbit/s | 71 % / 93 % | 568 MiB |
| t4g.small (2 vCPU burstable, 2 GiB, arm64) | 1 | 2.2 Gbit/s | 33 % / 49 % | 418 MiB |
| t4g.small | 5 | 2.3 Gbit/s | 67 % / 94 % | 425 MiB |
| t4g.small | 10 | 2.0 Gbit/s | 75 % / 98 % | 438 MiB |
| t4g.small | 20 | 2.6 Gbit/s | 78 % / 100 % | 446 MiB |

Every transfer completed; every user left from the node's address.
Accounting under these loads (cumulative over all runs, three nodes):
ld10 3,600,000,000 bytes transferred → 3,600,004,085 counted (+0.0001 %),
ld1 5,700,000,000 → 5,700,007,262. Within one region the c7i-flex node was
limited by the network (~4 Gbit/s) before its CPU; the t4g.small reached
its CPU limit (and burstable credits limit sustained use). These are
single-protocol figures inside AWS, not a guarantee for other paths.

### Quota overshoot (rc.2 / rc.2+dev1, AWS node, single stream, Hiddify core)

| Quota | Speed limit | Measured | Client got | Panel | Note |
|---|---|---|---|---|---|
| 100 MiB | 20 Mbit/s | 18.6 | −1.32 MiB | −1.30 MiB | rc.2: cut before the end (idle node's slice), user active |
| 100 MiB | 100 Mbit/s | 92.5 | −0.86 MiB | −0.84 MiB | rc.2, same |
| 100 MiB | 20 Mbit/s | 18.8 | −1.01 MiB | −0.99 MiB | dev1: idle node keeps ≤ 1 MiB; reconnect gets the rest |
| 100 MiB | 100 Mbit/s | 92.6 | +2.27 MiB | +2.28 MiB | dev1, limited |
| 300 MiB | 500 Mbit/s | 394 | +4.85 MiB | +4.87 MiB | dev1, limited |
| 300 MiB | unlimited | 869 | +16.10 MiB | +16.12 MiB | dev1, limited |

Client and panel agree within 0.04 MiB (no lost or double-counted bytes).
The overshoot is the transfer during detection (agent log: 9.9 MB past the
ceiling at detection at 869 Mbit/s, cut 12 ms): ≈ rate × 0.1–0.15 s. Two
nodes at once (Xray clients, 2000 MiB): the stream on the node holding only
the idle slice was cut after 40 MB at 190 MB/s and the panel moved the quota
there afterwards (one reconnect); the other stream completed, nothing lost.

## Session 9 — v1.0.2 (2026-12-02/03): L2TP per IP, second ENI, rollback guard, fencing, restore, accounting, security

Environment (test only; the production panel 91.107.182.86 and its nodes
were never accessed): panel `paneltest.vaslid.com` and node
`nodetest.vaslid.com` (Hetzner CX23, Ubuntu 24.04) with one Hetzner
**floating IPv4** 167.233.177.86 (`fip1.hztest`); AWS node in eu-north-1,
**t4g.small (arm64)**, main address = automatic public IPv4
13.63.157.39 on ens5, 4 Elastic IPs: ip1-3 on ens5 secondaries, **ip4 on a
second ENI (ens6)**; a temporary Hetzner CX23 (`Vaslid-Test-Temp`) as
independent egress observer (`tests/real/echo`, with `/bytes` and `/sink`)
and as migration / v1.0.0 upgrade target. Client: the panel host (Hiddify
core 5.9.15, Xray 26.3.27, strongSwan, xl2tpd, pptp-linux, WireGuard in a
namespace) and the **official Hiddify Android app 5.9.15** in an Android 15
emulator. Builds: v1.0.2-rc.1 … rc.6 from the release workflow.

**Protocol matrix (TCP and UDP egress seen by the observer on a third host):**

| Environment | Xray (VLESS/VMess/Trojan × TCP/WS/gRPC × TLS/REALITY/none, 22 combinations) + SS (4 ciphers) + Hysteria2 | WireGuard | IKEv2 | XAuth | L2TP | PPTP |
|---|---|---|---|---|---|---|
| Hetzner, shared (shared1) | 29/29 from 91.107.244.174 | ✔ | ✔ (cert mode) | ✔ | ✔ | ✔ |
| Hetzner, dedicated floating IP (own1) | 31/31 from 167.233.177.86 (bound and shared cores) | ✔ | ✔ dialed on fip1 | ✔ fip1 | ✔ **fip1 (slot 1)** | ✔ fip1 |
| AWS, 1 dedicated IP (ded1) | 10/10 from 86.112.0.33 | ✔ | ✔ ip1 | ✔ ip1 | ✔ ip1 | ✔ ip1 |
| AWS, mixed 4 dedicated + shared | ded1..ded4 10/10 each from own EIP; shared1 8/8 from 13.63.157.39 | ✔ | ded4: ✔ ip4 (2nd ENI) | ✔ ip4 | ✔ **ip4 (slot 4)** | ✔ ip4 |

Tamper (Hetzner): the shared user on the owner's address with valid own
credentials: IKEv2 SA terminated (no traffic), L2TP refused (per-IP
instance), XAuth no traffic, PPTP refused, shared UUID on the bound Xray
inbound refused. WireGuard tunnels cannot reach the metadata service.

**Same port** (rc.2): shared and bound Xray on 443 and Hysteria2 on 8444
on both addresses: owner from the dedicated IP, shared user from the main.

**Rollback with an active pool** (Hetzner, with traffic at every step):
rc.1 → v1.0.1 (per-IP L2TP stopped, isolation kept, L2TP on the dedicated
IP refused, L2TP via the main address from the owner's IP) → v1.0.0 (guard:
pool chains removed, every pool SNAT to the main address, dedicated address
closed, owner held off by the panel, shared users from the main) → reboot on
v1.0.0 (guard re-applied before the agent) → rc.1 (guard removed, pool and
owner's L2TP on its IP restored).

**Hiddify Android app** (official APK 5.9.15, sha256 = GitHub digest): import
by `hiddify://import/` deep link, connect: shared1 exit 91.\*.\*.174, all 30
configs working; own1 exit 167.\*.\*.86 (dedicated), 31/33 working (failing:
a stale link of the deleted AWS node and one not identified; WireGuard
verified through the Hiddify core); TLS configs not marked insecure, plain
configs marked "Not secure" (screenshots `docs/screenshots/hiddify-android-*`).
Not tested: a physical phone, iOS.

**Accounting** (payload = bytes the observer sent/received; Hiddify core's
own start traffic, 1.785 MiB, measured and subtracted):

| Case | Error |
|---|---|
| Xray REALITY/WS-TLS/gRPC-TLS, SS-2022, Hysteria2 (bound), Trojan-TLS (bound), 60 MiB | −7.5 KB … +6.5 KB (≤ 0.013 %) |
| REALITY 200 MiB | −394 B |
| 5 users concurrently, 220 MiB each (plain Xray clients) | +792 … +794 B per user (0.0003 %) |
| agent restarted during 400 MiB | −1.3 KB |
| panel stopped 45 s during 300 MiB | +5,031 B |
| WireGuard / IKEv2 / XAuth / L2TP / PPTP 60 MiB (IP-level bytes vs payload) | +7.06 % / +4.28 % / +4.26 % / +4.79 % / +5.25 % |
| quota 200 MiB near the end, 2 nodes (rc.4) | one cut at ~half (user idle > 15 min), then to the quota; overshoot +1.99 MB; further attempts 0 B |

Bugs found by these tests and fixed: near-quota downloads cut at half on
every reconnect (rc.1 … rc.3, three iterations: idle rebalance, recency,
held-idle boost); reverse usage reconciliation double-charged 300 MiB
(reference changed to the counter through charged batches).

**Revocation** (disable while downloading): node kick ~2–3 s after the
admin's action (node log); clients notice after 4.6–8.0 s (Xray, Hysteria2,
WireGuard, IKEv2).

**Load** (AWS t4g.small): 5 concurrent users, 200 MiB down + 20 MiB up each,
19 s wall, 11.5–40.5 MB/s per user, both vCPUs at 100 %; every egress correct.

**Backup / migration / fencing** (rc.5): built-in migration to the temporary
server, same domain; usage generated on the old panel after the backup;
DNS switched: both nodes accepted generation 2 (old panel shows them as
managed by another instance); every user's usage identical on both panels
(gap charged once, *usage_reconciled*); traffic through the new panel
(Hetzner, AWS ip4 on the second ENI, WireGuard); DNS back + *Take over
nodes* on the original → generation 3. Restore of a tampered archive
(checksum) and of a truncated one refused, files unchanged; a v1.0.1-era
backup restored and migrated to schema 8.

**Upgrade / rollback of the panel** (temporary server): fresh v1.0.0 with
seeded data (7 users, 11 hosts, a group) → v1.0.2-rc.5: links identical
apart from `fp=chrome` on TLS links (v1.0.1 default) → back to v1.0.0 with
the pre-update backup: byte-identical subscriptions. Hetzner and AWS:
v1.0.1 → rc.1 with byte-identical subscriptions; nodes updated by script,
by *Update via agent* (AWS) and installed through the panel's SSH install
(AWS, arm64).

**Private repository path** (node): invalid token → "GitHub rejected the
token", nothing changed; token file mode 644 → refused. A full install from
a private repository was not tested (no fine-grained token; see known-gaps 38).

**Final release v1.0.2** (installed with the four official commands:
install.sh and install-node.sh on a clean server, update-panel.sh on the test
panel, update-node.sh on both nodes): smoke test of every test user: shared1
Hetzner and AWS main (REALITY, Hysteria2), own1 on the floating IP (REALITY,
Hysteria2), ded1…ded4 each from its own Elastic IP (REALITY, Trojan-TLS),
ded2 WireGuard, IKEv2, XAuth and L2TP (slot 2) from 13.61.70.13. SHA256SUMS
and build provenance (release.yml at refs/tags/v1.0.2) verified for all 8
assets.

Harness defects found and fixed while testing (not product bugs): a client
xl2tpd left by an interrupted run kept its tunnel to another dedicated IP
(the new L2TP session was refused there; the node dropped the plaintext
packets correctly); IKEv2
test assumed PSK mode; XAuth test used two traffic selectors; observer on
the client host; 30 s client lifetime; subscription fetched while the panel
was down; a shell `read` without `-r` changed host remarks; re-enable with
an empty status; tunnels timed by `curl` exit instead of stall.

## Session 8 — v1.0.1 (2026-12-01/02): upgrade, IP Pool, TLS, XFF, UI

Environment (test only; the production panel was never accessed): panel
`paneltest.vaslid.com` and node `nodetest.vaslid.com` (Hetzner CX23, both
rebuilt from the provider's Ubuntu 26.04 image to **Ubuntu 24.04.5**), and an
AWS EC2 node in eu-north-1 (c7i-flex.large, IMDSv2 required, hop limit 1)
with **4 Elastic IPs** on 4 secondary private IPs (`ip1…ip4.awstest`, DNS
only). Client: the panel host (Hiddify core 5.9.15 CLI, Xray 26.3.27,
strongSwan 5.9.13, xl2tpd, pptp-linux, WireGuard in a network namespace).
Egress observer: `tests/real/echo` on the Hetzner node (TCP echo, plain UDP
echo); only the observer's test ports are routed through a tunnel.
Builds: official pre-releases v1.0.1-rc.1 and rc.2 from the release workflow
(sha256-pinned commands), dev agents only for intermediate fixes.

### Upgrade from v1.0.0 (real data)
| Check | Result |
|---|---|
| Fresh v1.0.0 panel + v1.0.0 node with synthetic data (7 cores incl. all 7 protocol families, 11 hosts: 5 without group, 6 in group `vip`; 7 users: limits, expiry, speed, device, on-hold, disabled, expired) | installed with the published v1.0.0 commands |
| Panel update v1.0.0 → rc.1 (official command) | automatic pre-update backup; schema 6 → 7; 5 group-less hosts → `public=1`, 6 grouped unchanged, audit entry *"v1.0.0 hosts without a group made explicitly Public: 5"* |
| Subscriptions of all 7 users before/after | **identical** (diff empty); admin session kept |
| v1.0.0 node with the rc.1 panel | online (contract v1); then node update → rc.1 (conntrack installed), all 7 cores running |
| Data plane on the migrated node (rc.2), Hiddify engine | every config of `u_vip` connects; `u_basic`'s own valid secret on the vip-only Trojan inbound **refused** |
| Rollback: official v1.0.0 `install.sh --restore <pre-update backup>` | v1.0.0, schema 6, 7 users, subscriptions == baseline, rc.2 node online with the v1.0.0 panel |
| v1.0.0 restoring an rc.2 backup | refused (*schema v7 is newer*) — but v1.0.0 had stopped the panel first → **fixed in rc.3** (backup checked before anything changes) |
| Roll forward: rc.2 `install.sh --restore` of the rc.2 backup | schema 7, 12 users, 4 IP owners restored; isolation verified again |

### IP Pool on EC2 (4 Elastic IPs; TCP via the echo service, UDP via the plain UDP echo)
| Check | Result (rc.2 unless noted) |
|---|---|
| Discovery from the panel (agent, IMDSv2, no credentials) | 5 addresses with their Elastic IPs, ENI, region, primary flagged — matches AWS |
| Xray VLESS-REALITY (bound core per IP, same port 443 on 4 IPs), Trojan-TLS (Let's Encrypt per IP domain), Hysteria2 (bound per IP), shared Xray core | every owner TCP+UDP from **its own IP** on all four; the shared user from the main IP (22/22 checks via the Hiddify engine) |
| WireGuard (shared core, per-peer SNAT) | 4 owners from their IPs, shared user from the main IP, TCP+UDP |
| IKEv2 (PSK+EAP), XAuth, PPTP | owners from their IPs whether they dial their own address or the main one; shared users from the main IP |
| L2TP/IPsec | owners from their IPs when dialing the main address; on a dedicated address the session does not come up (xl2tpd) → documented, no per-IP L2TP hosts |
| Tampering | own link re-pointed to another owner's address: refused; shared link to an owner's address: refused; another user's UUID on a bound core (via the IP or the main address): refused; IKEv2/XAuth/PPTP with valid credentials on another owner's address: refused (no traffic) |
| Disable IP / agent without the feature | owner gets nothing on the node, others unaffected; re-enable restores |
| Release → reassign | `releasing` until the node applied the revision, then reassignable; old owner's dedicated config refused, its shared traffic from the main IP; new owner from the IP |
| SNAT rule deleted out of band | owner's traffic stops (never the shared IP); restored by the agent in 52 s |
| Reboot of the node; panel stopped | isolation back after boot without intervention; with the panel stopped the node keeps enforcing |
| Metadata service / node loopback | no answer through WireGuard or Xray (IMDSv2 token and v1 path, agent hook) |
| Concurrent load (5 users × 100 MB via Xray) | 51–61 MB/s per user (~2.3 Gbit/s total, 2 vCPU saturated); egress still per user; usage +100.14 MB each (0.14 % protocol overhead) |
| Agent downgraded to v1.0.0 | owners held off (fail-closed); a shared WireGuard user left from a dedicated IP (old MASQUERADE) → documented: never run a pool node below v1.0.1; after re-upgrade the state is re-rendered (**fixed in rc.3**, found here) |

### Fresh install (rc.3) on rebuilt servers
| Check | Result |
|---|---|
| Both Hetzner servers rebuilt (Ubuntu 24.04.5), panel installed with the published rc.3 command | ✅ Let's Encrypt, secret path, admin printed on the terminal only |
| Node installed **from the panel over SSH** with the panel's own key (`from="<panel IP>"`) and the pinned host-key fingerprint; live job output | ✅ enrolled, online |
| Cores activated → automatic hosts (SNI = node domain for Let's Encrypt), states pending → ready after background certificates | ✅ |
| Hiddify engine: VLESS-REALITY, Trojan-TLS (verified), Hysteria2; WireGuard | ✅ egress from the node, TCP+UDP |
| EC2 node re-enrolled by the install command; pool discovered, 2 IPs registered and assigned, Xray cores bound (443 on both) | ✅ owners from their own IPs (TCP+UDP); another owner's UUID refused; an unbound core on 443 next to bound ones refused (port conflict) |
| Agent v1.0.0 → rc.3 after a downgrade | ✅ owners served again automatically (state re-rendered) |
| rc.3 Xray/Hysteria2 matrix on EC2 (17 checks) | ✅ 17/17 |

### Bugs found by these real tests and fixed
1. Shared users MASQUERADEd through a dedicated secondary IP (cloud-init lists it first) → SNAT to the main source on pool nodes.
2. Pool ingress filter dropped TCP 80 → Let's Encrypt failed for the IPs' domains.
3. Synchronous ACME for 8 domains exceeded the panel's state timeout → background issuance.
4. TLS-ALPN-01 against a REALITY port 443 failed and looped into the rate limit (one domain without a certificate for 3 h) → HTTP-01 only: issued at the first attempt.
5. Certificate problems failed the whole apply → IP releases never completed; Hysteria2 skipped its config.
6. A missing dedicated SNAT rule fell back to the shared NAT → RETURN + drift check.
7. PPTP sessions on another owner's address were not refused (REMOTE_NUMBER not set) → dialed address from pptpctrl's socket.
8. After an agent version change the node state was not re-rendered (rc.3).
9. v1.0.0's restore stopped the panel before refusing a newer backup (rc.3).

### TLS / Hiddify ("Not Secure")
- With a DNS-only domain and a Let's Encrypt certificate, v1.0.0 and v1.0.1
  links parse in Hiddify core as TLS enabled, `insecure` false, correct SNI,
  and connect (8443 WS, 2053 Trojan, 2083 VMess: `openssl s_client
  -verify_return_error`: Verification OK, TLS 1.3).
- Insecure display/failures reproduced in their real causes: verification
  disabled in the link (self/pinned modes, host switch), the node serving a
  self-signed fallback after a failed order, SNI of another node, Cloudflare
  proxy; each is now detected by Hosts → *Check connection* (unit test with
  a self-signed server) and labelled honestly on the subscription page.

### X-Forwarded-For (Xray WebSocket, Hetzner node, rc.2)
| Case | Address the node attributed to the session |
|---|---|
| A: direct, forged `X-Forwarded-For: 198.51.100.50` | 91.107.244.251 (real client) |
| B: trusted proxy with the secret header (setting) | 198.51.100.50 (forwarded client) |
| C: proxy without the secret header | 91.107.244.251 (forged value ignored) |

### Automated
| Suite | Result |
|---|---|
| Go (race), real-Xray e2e, rendered iptables/tc via real tools (root) incl. the pool chains | CI green |
| Playwright functional UI (53 tests, CI job `ui`): users, groups, hosts, nodes, cores, settings, dashboard, access/automatic hosts, IP pool, reload/new tab session, language persistence, subscription page (mobile/desktop × fa/en × light/dark, no horizontal scroll, no external resources, CSP/Referrer/Cache headers) | 53/53 |
| Web unit tests incl. the translation check (every Persian string has English, no raw Persian in templates) | 10/10 |
| Private repository download through the GitHub API (token in a 600 header file) | asset downloaded, sha256 == SHA256SUMS, missing asset fails cleanly, no temp files left |


## Session 1 — 2026-11-22 (container: Ubuntu 24.04.5, Go 1.26, Node 22, no systemd)

| Suite | Command | Result |
|---|---|---|
| Go unit + integration, race detector | `CGO_ENABLED=1 go test -race -count=1 ./...` | 10 packages ok, 48 tests passed, 0 failed |
| Real Xray end-to-end | `XRAY_BIN=… go test -v ./internal/e2e/` (Xray 26.3.27 built from `github.com/xtls/xray-core@v1.260327.0`) | PASS — VLESS REALITY/TCP, VLESS WS, VMess WS, Trojan gRPC TLS (pinned self-signed), VLESS REALITY/gRPC, SS 2022, SS classic each carried 256 KiB through a real tunnel built from the panel-generated link; stats counted ≥ transferred bytes; reset-on-read verified; ingest exactly once; shared quota cut-off removed the user from every inbound |
| Web unit tests | `cd web && npm test` | 4 passed (Jalali conversions, 60-year round trip, parsing, formatting) |
| Web build | `npm run build` | ~280 KB JS/CSS, lazy-loaded pages |
| UI smoke (Playwright, real panel binary, embedded UI) | `node tests/ui/smoke.js` | Full flow passed: login, node, WireGuard core + node activation, Xray core + REALITY inbound with key generation, host, group, user, bulk users, user popup, links popup, settings, fa→en switch (LTR). Only console error: the expected 401 of `/auth/me` before login |
| UI mobile (iPhone 13 emulation) | `node tests/ui/mobile.js` | 0 px horizontal overflow on dashboard, users, nodes, cores, hosts, settings; no page errors |
| GitHub Actions CI (ubuntu-24.04) | `.github/workflows/ci.yml` | run #1 success: https://github.com/amindarwishorg/Vaslid-Panel/actions/runs/45046297861 (web build+tests, gofmt/vet, race tests, real Xray e2e, shellcheck, build) |
| Installer one-liner | release notes generator simulated locally | generated command passes `bash -n`, verifies sha256 and runs the script |

### Key integration tests (internal/api/api_test.go)
- `TestEnrollAndSyncWithRealAgent`: real agent process logic over mutual TLS;
  one-time token reuse rejected; state push applied; WireGuard counters
  ingested exactly once across retries; a client without the panel
  certificate is refused by the agent.
- `TestAuthCSRFAndRBAC`, `TestTwoFactorLogin`, `TestLoginRateLimit`,
  `TestSubscriptionAndDeviceLimit`, `TestPortConflictOnActivation`, `TestSettingsValidation`.

### Bugs found by tests and fixed in this session
1. Xray 26 rejects `allowInsecure` → self-signed TLS now uses certificate pinning (`pcs`).
2. Xray editor crashed for a core with zero inbounds (`omitempty`) — found by the Playwright smoke test.

## Session 2 — 2026-11-22 (real servers, Hetzner Cloud, Ubuntu 24.04.4, x86_64)

Infrastructure: panel `p.vaslid.com` (65.109.212.75, 2 vCPU / 4 GB),
node `n.vaslid.com` (91.107.245.100, 2 vCPU / 4 GB). SSH host keys were
checked against the Hetzner console before use. Builds: local test releases
`v0.1.0-dev.N` produced by `scripts/release/build.sh` (the same script the
release workflow runs) and installed with the real installers
(`--bundle`, sha256 pin enforced). Clients ran on the panel host (a second
machine relative to the node): Xray 26.3.27 and Hysteria v2.14.0 built from
the pinned sources, kernel WireGuard in a network namespace, strongSwan
5.9.13, xl2tpd 1.3.18, pptp-linux. Only test endpoints were routed through
the tunnels so the management SSH session was never affected.

### Installation and updates
| Check | Result |
|---|---|
| `install.sh --domain p.vaslid.com --yes` on a clean server | PASS: DNS check, service, admin created, Let's Encrypt certificate issued (issuer YE2) |
| Node: panel install command (one-time token) + `install-node.sh` | PASS after fixes 2-3 below; enrolled, online, Hetzner/Germany detected |
| `update-panel.sh` (backup → migrate → health) | PASS, 10 consecutive updates (dev.1 → dev.10) |
| `update-node.sh` | PASS, 9 consecutive updates |

### Data planes (client → node → internet; egress must be the node IP)
| Protocol | Egress | Throughput | Accounting (panel vs client) |
|---|---|---|---|
| VLESS REALITY TCP (vision) | 91.107.245.100 | 24 Mbit/s | counted |
| VLESS WS + TLS (Let's Encrypt on node) | 91.107.245.100 | 310 Mbit/s | counted |
| VMess WS | 91.107.245.100 | 283 Mbit/s | counted |
| Trojan gRPC + TLS | 91.107.245.100 | 218 Mbit/s | counted |
| Shadowsocks 2022 | 91.107.245.100 | 302 Mbit/s | 5 × 20 MB → 100,189,536 B |
| WireGuard | 91.107.245.100 | 208 Mbit/s | 21,280,284 B vs 21,279,784 B on the client |
| Hysteria2 (salamander, pinned cert) | 91.107.245.100 | 243 Mbit/s | 20 MB counted (direction fixed, bug 7) |
| IKEv2 cert + EAP-MSCHAPv2 | 91.107.245.100 | 30 Mbit/s | 20,798,345 B vs SA 20,798,293 B |
| IPsec IKEv1 PSK + XAuth | 91.107.245.100 | 18 → 245 Mbit/s after MSS fix | 20,813,149 B |
| L2TP/IPsec PSK | 91.107.245.100 | 151 Mbit/s | 10,450,787 B vs ppp0 10,450,735 B |
| PPTP MS-CHAPv2 + MPPE-128 (**insecure; test only**) | 91.107.245.100 | 30-66 Mbit/s | 12,462,623 B (after bug 11) |

### Enforcement
| Check | Result |
|---|---|
| Quota 30 MB on a user downloading over VLESS WS TLS | cut at ~45 MB (10 s collection + 5 s poll at 2 MB/s), status `limited`, new connections refused, **xray not restarted** |
| Device limit 1: device A (IPv4) then device B (IPv6) | B cut after 7.7 s and blocked, A undisturbed for 70 s, xray not restarted |
| Speed limit 5 Mbit/s | Xray 4.9 · WireGuard 4.6 down / 5.0 up · IKEv2 4.5 · PPTP 4.8 Mbit/s · **Hysteria2 357 Mbit/s (not enforced per user, see known gaps)** |
| Shared quota across protocols | one user's usage summed over 6 protocols on the node |

### Published release v0.1.0-alpha.1 (GitHub release workflow) on the real servers
| Check | Result |
|---|---|
| Release workflow (tag push) | PASS: tests + real Xray e2e, amd64/arm64 bundles, 4 pinned installers, SHA256SUMS, notes |
| Published **update-node** one-liner (dev.10 → alpha.1) | PASS |
| Published **update-panel** one-liner (dev.5 → alpha.1) | PASS (backup + migrate + health) |
| Published **install** one-liner on a cleaned server, domain typed at the prompt | PASS: only question was the domain; new Let's Encrypt certificate; `Version v0.1.0-alpha.1 installed` |
| Backup → restore on the fresh install (migration) | PASS: users, usage, cores, hosts restored; node reconnected by itself (PKI restored); old subscription links keep working |
| Panel **install command** (published install-node.sh + one-time token) on a cleaned node | PASS: packages, bundled pptpd, enrolment, every core re-applied, 6 services running, no manual step |
| Panel **SSH auto install** on a cleaned node (dedicated key, from= restricted) | PASS: live job log, node online; finding: ECDSA host key pinned instead of the verified ED25519 (fixed, see 18) |
| Data-plane smoke after migration + reinstall | PASS: 5 Xray inbounds, WireGuard, Hysteria2 egress via the node |

### Hysteria2 through the agent (dev.11)
| Check | Result |
|---|---|
| Hysteria `auth: type: http` → agent | PASS |
| Speed limit 5 Mbit/s | down 4.65 Mbit/s, up 5.90 Mbit/s; unlimited user 352 Mbit/s |
| Sessions | real client IP recorded (`hy2ip:65.109.212.75`) |

### Multi-node (session 3) — panel + node 1 `n.vaslid.com` + node 2 `n2.vaslid.com` (91.107.240.43)
Node 2's ED25519 host key was matched with the fingerprint taken from the
server by the owner before any operational connection. Node 2 was installed
with the panel's install command (published v0.1.0-alpha.2), all 7 cores
activated on both nodes, one host per inbound/core per node.

| Check | Result |
|---|---|
| Every link protocol on both nodes (10 Xray configs, 2 × Hysteria2, 2 × WireGuard) | PASS: egress 91.107.245.100 for node-1 hosts, 91.107.240.43 for node-2 hosts |
| TLS inbound on node 2 | first FAIL (self-signed: ACME for node 1's domain) → fixed (20) → Let's Encrypt `CN=n2.vaslid.com` |
| Shared accounting, usage ratio 2 on node 2 | 20 MB VMess n1 → 20,000,206 B; 20 MB SS2022 n2 → 40,000,412 B; 10 MB WireGuard n2 → 21,230,936 B; user total = sum (81,951,576 B); node traffic stored raw |
| Quota 53.7 MB across nodes (20 MB on node 1, then node 2) | user `limited` at 61.7 MB, node-2 download cut, new connections refused on **both** nodes, WireGuard peer removed on both, **no xray restart** (after fixes 21-22) |
| Device limit 1 across nodes | device on node 1 (IPv4) kept running 70 s; device on node 2 (IPv6) cut after 5.8 s and blocked |
| Speed limit 5 Mbit/s with downloads on both nodes at once | 4.9 Mbit/s **per node** (≈ 9.8 Mbit/s total): limits are enforced per node |
| Admin disables the user during downloads on both nodes | traffic stopped on both within ~1.5 s (after fix 23), new connections refused, no xray restart |

### Bugs found on the real servers and fixed (with regression tests)
1. install.sh / install-node.sh sourced `/etc/os-release`; its `VERSION` overwrote the release version (download URL would have been `…/download/24.04.4 LTS…`).
2. Release workflow could not build Xray (`go get xray-core` instead of `xray-core/main`) — the release had never run.
3. Ubuntu 24.04 has no `pptpd`: node bundle now carries Debian 12 pptpd/bcrelay (sha256 pinned).
4. L2TP: `l2tp_ppp` lives in `linux-modules-extra` (absent on cloud images) — installer/updater install it; agent reports a clear error.
5. Xray never started: candidate config `config.json.new` (xray infers the format from the extension).
6. strongSwan rejected the L2TP connection (`remote_ts = dynamic[udp/%any]`).
7. Hysteria2 upload/download swapped.
8. Xray usage attributed to one protocol; now one email per protocol.
9. Xray restarted for every user change / kick (all users dropped); now live API updates. Then: `adu` silently added nothing (needs the full inbound, exits 0) → counts verified + drift self-heal.
10. IPv6 device kicks: xray reports `[addr]`, ss needs `[addr]` in filters.
11. PPTP sessions invisible to accounting, shaping and kicks (pptpd overrides `ipparam`).
12. IKEv2/XAuth shaping: hashlimit burst rejected by the nft backend — whole firewall update failed. CI now validates rules with the real `iptables-restore --test`.
13. Sessions starting after the last apply were never shaped (PPTP ran at 42 Mbit/s).
14. IPsec throughput 18 Mbit/s: TCP MSS clamping added (→ 245 Mbit/s).
15. REALITY default cover site www.microsoft.com fails from Hetzner; default is now www.apple.com.
16. Data race (`setService` vs `Status`) found by CI.
17. Hysteria2 per-user speed limit not enforced (no client address in hysteria's API) → auth through the agent.
18. SSH: Go negotiated the ECDSA host key while admins verify ED25519; first connection was TOFU only → fingerprint field + ED25519 preference + algorithm pinning.
19. tc: IPv4 and IPv6 u32 filters cannot share a priority (found by the new real-tc CI test).
20. Multi-node: ACME inbounds requested node 1's domain on every node → certificate domain per node from that node's host SNI.
21. Multi-node: cut-off kicked before pushing the state without the user → clients reconnected and kept the session; now state on every node first, then the kick.
22. Cutting off a speed-limited user restarted xray on every node (shaped outbound removed) → limits stay rendered while the user has access.
23. Admin disable/delete/link reset/bulk status: kick ran with the HTTP request context (cancelled after the response) and before the new state; bulk status never kicked → Manager.Revoke.

## Session 4 (2026-11-23): owner's real-client findings, 2 nodes, test builds v0.1.0-alpha.4.devN

Panel `p.vaslid.com`, nodes `n.vaslid.com` and `n2.vaslid.com` (Ubuntu
24.04.4), updated through each dev build with the real `update-panel.sh` /
`update-node.sh --bundle` (sha256 pin enforced). Test clients run on the panel
host (strongSwan initiator, Xray-core 26.3.27 and official hysteria clients),
traffic only to /32 test endpoints (Hetzner speed servers).

### IKEv2 accounting (owner: "IKEv2 connects but usage is not charged")
Root cause: the owner's phone used `u2` as IKE identity, equal to the EAP
identity, so `swanctl` printed no `EAP:` field and the session was ignored.
Reproduced with a strongSwan client using `id = u2`: 5 MB → 0 B charged.

| Scenario (tuser2, each node) | Downloaded | Charged (ikev2) |
|---|---|---|
| 20 MB, disconnect immediately (no poll during the session) | 20,000,000 B | node 2: 20,893,138 B · node 1: 20,882,459 B (IP/TCP headers ≈ 4 %) |
| 30 MB with a child rekey and an IKE rekey in between | 30,000,000 B | node 2: 31,366,990 B · node 1: 31,350,999 B (no double count) |
| 2 concurrent IKE SAs of one user (IPv4 + IPv6 source) | 2 × 15,000,000 B | 31,339,723 B |
| agent restart during a 20 MB download | 20,000,000 B | 20,841,221 B |
| strongSwan restart during a 20 MB download (client reconnected) | 20,000,000 B | 20,882,072 B |
| quota: limit = used + 45 MiB; 30 MB on node 1, then node 2 | 74 MB | user `limited`; SAs on **both** nodes terminated 13 s after node 2 started (≈ 8 s after crossing the limit, at 24 Mbit/s → overrun 30 MB; collection now every 5 s) |
| limited user reconnects | — | refused on node 1 and node 2 |
| device limit 1: device A on node 1 downloading, device B connects to node 2 | — | B disconnected within 2–4 s; A finished 40 MB |

Intermediate failure kept for the record: the first fix read final counters
from `swanctl --monitor-sa`, which is block-buffered on a pipe; `stdbuf` has no
`libstdbuf.so` on Ubuntu 24.04. Final fix: the agent reads charon's VICI events.

### Hysteria2 in V2Box (owner: "connects in Hiddify, not in V2Box")
- V2Box 10.2.0 / iOS 26.5.2 (from the subscription log) uses Xray-core 26,
  which rejects `allowInsecure` ("removed and migrated to
  pinnedPeerCertSha256"); the panel's links relied on `insecure=1` + `pinSHA256`.
- At 01:17 the core's SNI had been changed (www.bing.com → www.apple.com); the
  self-signed certificate kept the old name and hysteria's sniGuard refused
  every client ("tls: internal error") — also Hiddify.
- After the fixes, with the core in *Let's Encrypt per node* mode:

| Client | Node 1 link (`sni=n.vaslid.com`) | Node 2 link (`sni=n2.vaslid.com`) |
|---|---|---|
| Xray-core 26.3.27, strict TLS (no insecure, no pin), salamander via finalmask, secret-only auth | PASS (egress 91.107.245.100) | PASS (egress 91.107.240.43) |
| official hysteria v2.14.0 client | PASS | PASS |
| Xray-core with pin, self-signed mode (before switching) | PASS | PASS |
| **V2Box on the owner's iPhone** | **not tested by us — needs the owner** | |

### Other checks
| Check | Result |
|---|---|
| Agent port 62050 reachable from the internet | before: open · after: dropped except from the panel (IPv4 + IPv6), panel keeps nodes online |
| Node update with a crash-looping agent bundle | rolled back automatically, node stayed on the previous version, all services active |
| Node update with a broken Xray binary | rolled back automatically |
| Shared speed limit 8 Mbit/s (scope total) | node 1 alone 7.0 Mbit/s; node 1 while also on node 2 3.5 Mbit/s; node 2 40 s average 5.2 Mbit/s (4 while both active, 8 after); no xray restart on re-split |
| Node certificates | Let's Encrypt `n.vaslid.com` / `n2.vaslid.com`, valid to 2027-02-20, renewed 20 days before expiry |

### Bugs found and fixed in session 4 (with regression tests)
24. IKEv2/XAuth sessions whose IKE identity equals the EAP/XAuth identity were invisible (no usage, no device limit, no kick).
25. IKEv2 bytes after the last poll were lost when an SA was deleted or rekeyed; IKE rekey re-counted children; transient SA states lost the baseline.
26. Hysteria2 links unusable in clients without insecure/pinSHA256 (V2Box) → per-node Let's Encrypt mode.
27. Hysteria2 SNI change kept the old self-signed certificate → sniGuard refused all clients.
28. Hysteria2 hosts lost their SNI on save.
29. Node update accepted a crash-looping agent and never checked Xray.
30. Agent API port reachable from the whole internet.
31. UI: selected node unreadable; version label `vv…`; admin CLI usage text.
32. Agent log filled with the panel's TCP latency probes.

## Session 5 (2026-11-23): fresh install of the published release on a new server

Server `p2.vaslid.com` (91.107.174.89, Hetzner, 2 vCPU / 4 GB). Host key
verified against the console before connecting (StrictHostKeyChecking=yes,
ED25519 only). The three main servers were not touched; builds and tests ran
on the Mac.

| # | Check | Result |
|---|---|---|
| 0 | Published install command on the provider's first image (Ubuntu **26.04.1**) | refused before changing anything: "Ubuntu Server 24.04 is required (found Ubuntu 26.04.1 LTS)" — server rebuilt with 24.04.4 by the owner |
| 1 | Published v0.1.0-alpha.4 install command, interactive, domain typed at the prompt | PASS in 24 s, exit 0 (cosmetic: needrestart progress bars → fixed) |
| 2 | Prerequisites | curl/ca-certificates/tar/iproute2 installed; DNS and ports 80/443 checked; ufw inactive (opened automatically when active) |
| 3 | Let's Encrypt for p2.vaslid.com | valid certificate immediately (issuer YE1, to 2027-02-21); renewal by autocert 30 days before expiry (not observable in the test window) |
| 4 | Credentials | URL with random secret path, `admin`, generated password printed once on the terminal only |
| 5 | Real login and API | wrong password 401; login + CSRF session; dashboard, settings, meta 200; unauthenticated API 401; SPA only under the secret path (root 404); HTTP → HTTPS; service active+enabled; files 600/700 |
| 6a | Backup via API and CLI | archive: manifest, DB, master key, PKI |
| 6b | In-panel restore after deleting a user and changing a setting | data fingerprint (users incl. tokens, groups, hosts, cores, nodes, settings, admins) identical to before |
| 6c | Disaster: panel removed (moved aside), published command + `--restore` | PASS: same data fingerprint, same secret path, original admin password works, CA and master key identical (nodes keep trusting) — but a **new** LE certificate was issued → fixed: backups include the ACME cache |
| 7a | Published update command | backup created, data identical, healthy |
| 7b | Forced failures: broken migration, panel that does not start | both rolled back automatically (binary + database), data identical, panel healthy |
| 7c | Modified bundle | "checksum mismatch - aborting", nothing changed |
| 8 | Installer re-run on the existing installation | "Existing admin accounts were kept", data identical, same certificate (serial unchanged) |
| 9 | alpha.5 backup | contains the ACME cache — and showed `pki/*.pre-restore-*` copies (old CA keys) left by the earlier restores/rollbacks, nested → fixed in alpha.6 |
| 10 | Published alpha.6: update, backup, panel removed, **published restore command** with the domain typed at the prompt | PASS: no needrestart output, data fingerprint identical, original admin password works, **same certificate (serial unchanged)**, `pki/` clean (previous state in `/var/lib/vaslid/pre-restore-<time>/`), service active+enabled |
| — | Not covered | browser login on p2 (API login used; the UI was checked with Playwright on the main panel); certificate renewal itself (autocert, 30 days before expiry); node install against p2 (p2 is a panel-only test server) |

Bugs of session 5 (fixed, with regression tests / CI checks):
33. Backups lacked the Let's Encrypt cache → every restore/migration issued a new certificate.
34. needrestart progress-bar flood (and possible prompt) during installs on Ubuntu.
35. The pinned one-liner could not take `--restore`; release notes now carry a restore command.
36. Restores left `pki/*.pre-restore-*` copies that backups carried and multiplied.

Test copies of secrets made during the session (terminal logs, extra backups, moved-aside installs) were deleted from p2 and the Mac afterwards.


## Owner's real-client confirmations (previous environment: p.vaslid.com + n/n2)
Reported by the owner after alpha.4, on their own phone — not re-run by us on n3:
- IKEv2 connects and its traffic is deducted correctly from the quota.
- Hysteria2 connects and works in V2Box (core in Let's Encrypt-per-node mode).

## Session 6 (2026-11-23): node from the published command on a clean server (n3) → fresh panel p2

Node `n3.vaslid.com` (91.107.254.118, Ubuntu 24.04.4, host key verified against
the console, strict SSH), panel `p2.vaslid.com` (fresh install of session 5,
own CA/admin). Test owner `claudetest` on p2 (approved; password only in a
root-only file on p2). p2 also served as the test client (client tools from
the published node bundle, sha256 checked). Main servers untouched except the
approved removal of the old `claudetest` account on p.vaslid.com (backup first).

| Check | Result |
|---|---|
| Node created in p2, install command from the panel | command points to the published alpha.6 release, installer sha256 pinned and equal to the release `SHA256SUMS` |
| Install on clean Ubuntu 24.04 (root, pasted as-is) | PASS in 133 s: packages, `linux-modules-extra` (l2tp), panel reachability, bundle sha256, enrolment (one-time token, mTLS cert), services started; node **online** in p2 (country/provider detected, revision applied, no error) |
| Kernel/network | `ip_forward=1`, `l2tp_ppp` + `wireguard` loaded; agent port 62050 admitted only from p2 (IPv4) and dropped on IPv6; `agent.json` points only to p2 |
| TLS | Let's Encrypt `CN=n3.vaslid.com` issued automatically when the TLS cores were activated; Hysteria2 links `sni=n3.vaslid.com`, no insecure |
| Protocols (all cores created from the panel API) | PASS with egress from n3: VLESS-REALITY, VLESS-WS-TLS, VMess-WS, Trojan-gRPC-TLS, SS2022, Hysteria2, WireGuard; IKEv2 (username as IKE id), IPsec XAuth, L2TP/IPsec, PPTP (test only) |
| Accounting per protocol (20 MB each) | IKEv2 20.85 MB, XAuth 20.90 MB, L2TP 21.56 MB, PPTP 21.16 MB charged (PPP/IP overhead) |
| Quota (VLESS-REALITY Vision, limit +30 MiB) | **FAIL on alpha.6**: 80 MB passed, charged only when the connection closed (xray splice) → fixed in alpha.7: cut at 50.4 MB, connection dropped, new connections refused |
| Device limit 1 (A: VMess IPv4, B: VLESS-WS-TLS over IPv6) | B cut after ~20 s and refused; A finished 30 MB |
| Speed limit 5 Mbit/s | VLESS-REALITY 4.59, WireGuard 4.80, Hysteria2 4.71 Mbit/s; IKEv2 **FAIL on alpha.6** (40 MB in 0.5 s before the session was shaped) → fixed in alpha.7: 4.5 Mbit/s from the first second |
| Reboot of n3 | all services back (agent starts xl2tpd/pptpd for active cores), enrolment kept, node online, all link protocols pass again |
| Published update alpha.6 → alpha.7 (p2 + n3) | PASS; xray runs with `XRAY_BUF_SPLICE=disable` from the official unit; enrolment kept |
| Forced node-update failures on n3 (crash-looping agent, broken xray) | both rolled back automatically; agent/xray/hysteria active; enrolment kept |

Bugs of session 6 (fixed, with regression tests / CI checks):
37. VLESS Vision traffic was charged only when the connection closed (kernel splice) → quota bypass for long connections.
38. New IKEv2/XAuth sessions ran unshaped until the next collection.
39. No way to remove an extra owner account (API/UI refuse owners, no CLI) → `vaslid-panel admin delete` (see below).

### Session 6, part 2: node install from the panel UI over SSH (n3 rebuilt by the owner)

New host key verified against the console; only that IP's `known_hosts` entry
replaced. The panel got a dedicated temporary SSH key (removed afterwards
from the panel, n3 and every disk). The whole flow ran in a real browser
(Playwright on p2) against the p2 UI; the SSH connections were made by the
panel's backend.

| Check | Result |
|---|---|
| Add node in the UI (name + domain) | PASS |
| SSH with a wrong host-key fingerprint | refused before any command ran: "fingerprint does not match … connection closed (possible man-in-the-middle)" |
| SSH install with the verified fingerprint | PASS in 2 min 15 s (published alpha.7 bundle); fingerprint stored; node **online** in the UI |
| Live output | **FAIL**: output stopped at curl's progress meter (enrolment and "connected" lines missing) → fixed in alpha.8; update from the UI then showed every line up to "node updated to … alpha.8" and "node online and synced" |
| Update from the UI (alpha.7 → alpha.8) | PASS, enrolment kept, node online |
| Terminal from the UI | PASS (service status, agent version; output after a progress meter shown) |
| Node function after the panel install | Let's Encrypt `n3.vaslid.com`; all services active; 5 Xray + Hysteria2 + WireGuard egress from n3; IKEv2 10 MB → 10.4 MB charged |
| Agent log during core activation | `adu ss2022: proxy is not a UserManager` → SS-2022 inbound without users is single-user with the server key → fixed in alpha.8 |
| SS-2022 after the fix (only user disabled) | inbound keeps 1 reserved user; the user's link **and the server key alone** are refused; re-enabled user connects live (no xray restart, no live-update error) |
| Test client note | p2 (client) lost strongSwan's table-220 policy rule after a networkd reconfigure → IKEv2 traffic bypassed the tunnel on the client; client-side only, fixed by restarting the client's strongSwan |

Bugs of session 6 part 2 (fixed, with regression tests):
40. SS-2022 inbound with no users accepted the server key alone (quota/disable bypass) and refused live user additions.
41. SSH job output stopped after a progress meter; raw CR broke SSE events.

## Session 7 (2026-11-23): three test servers, Hetzner rebuilds via hcloud

Servers (all test-only): 177074415 `65.109.212.75` p.vaslid.com — panel;
177246014 `91.107.240.43` n2.vaslid.com — node 1; 177263580
`91.107.174.89` p2.vaslid.com — node 2. hcloud context `vaslid-test`; official
image `ubuntu-24.04` (x86, id 161547269); rebuild only, one server at a time.

Host-key verification after a rebuild (no `StrictHostKeyChecking` bypass):
the ED25519 key is read from three independent network paths — the Mac and
two already-verified servers (over their pinned SSH) in other datacenters —
and must be identical; only then is that IP's known_hosts entry replaced;
after login Hetzner's metadata service must report the expected server id.

| Time (UTC) | Server | Operation | Result |
|---|---|---|---|
| 17:08 | 177263580 | backup of the test panel (DB, master key, pre-update backups) and Playwright scripts to the Mac, sha256 verified | `6fa935e9…` |
| 17:09:29–17:09:47 | 177263580 | `hcloud server rebuild --image 161547269` (ID/IP/arch/context re-checked first) | done |
| 17:11 | 177263580 | new key `SHA256:1pDOSVhu7S2LK0wE+O4GMonVF64mSDFVzxp0rpd2tY4` identical from Mac, 65.109.212.75 and 91.107.240.43; metadata instance-id 177263580; Ubuntu 24.04.4 x86_64 | verified |

### Session 7: real 2-node byte-lease (shared quota) test

Setup: panel h-n1 (dev builds of this branch, panel updated alpha.4 → dev.7
with migrations 0002–0004 by the official updater), node `n2` (h-n3,
updated alpha.4 → dev builds) and node `n4` (h-n4, rebuilt, installed by the
official `install-node.sh` with a one-time token). User `tuser2` downloads
through vmess-ws on **both nodes at once** (4 parallel streams per node,
`tests/real/panel-host/lease_test.sh`); the allowance is `used + N MiB`.
Overshoot = charged − allowance (everything the panel charged after the
start, both directions, both nodes).

Xray live API on the real Xray 26.3.27 (loopback test instance): `ado` adds
and `rmo` removes an outbound; `adrules` without `-append` **replaces** the
rules (a block rule disappears after a replace: HTTP 000 → 200).

| Build | Speed / node | Allowance | Charged | Overshoot | Notes |
|---|---|---|---|---|---|
| dev.7 | unlimited | 500 MiB | 1199 MB | **+674 MB** | FAIL: a user going from idle to line rate was seen only by the 5 s collection |
| dev.8 (lease watch 500 ms) | unlimited | 500 MiB | 903 MiB | +403 MiB | hold took 370–895 ms (whole state applied before the kick) |
| dev.9 (kick first, 250 ms near the ceiling) | unlimited (~2.4 Gbit/s total) | 500 MiB | 545.7 MiB | +45.7 MiB (+9.1 %) | cut 38–53 ms |
| dev.9, clients reconnect | unlimited | 500 MiB | 648.3 MiB | +148 MiB (+29.7 %) | ≈ 0.5 s of line rate per node |
| dev.9, clients reconnect | 500 Mbit/s | 1000 MiB | 1038.4 MiB | +38.4 MiB (+3.8 %) | |
| dev.9, clients reconnect | 100 Mbit/s | 500 MiB | 504.7 MiB | **+4.7 MiB (+0.9 %)** | old panel-only cut-off: ≈ speed × 6 s ≈ 150 MB |
| dev.9, clients reconnect | 20 Mbit/s | 100 MiB | 103.3 MiB | +3.3 MiB | |
| dev.9, clients reconnect | 5 Mbit/s | 30 MiB | 30.2 MiB | +0.24 MiB (+0.8 %) | |

Without reconnects (dev.9, 500 and 20 Mbit/s) the user was cut with 2–17 %
of the allowance left: when one node is exhausted first, part of the other
node's lease moves to it; a client that does not reconnect there never uses
it. Real clients reconnect (above: the allowance is then used in full).
Hold timings logged by the agent: connections closed 22–54 ms after the
ceiling was seen; full apply 300–760 ms (xray 70–220 ms, netfilter 50–150 ms).
Bound: overshoot ≈ per node, its rate × (watch interval 0.25–0.5 s + ~0.05 s).

Incident: while adding node n4 a one-time enrolment token (test panel, 1 h)
was printed in the session output by a parsing error. It was invalidated by
issuing a new token at once (issuing deletes unused tokens; verified: node 3
has one token, used) and never used.

### Session 7: demand-based shared speed, live speed change, mTLS on real nodes

Shared total 40 Mbit/s (`speed_limit_scope=total`), `tuser1` downloads via
vmess-ws on n2, then on n2 and n4, then only on n4 (2 s samples,
`tests/real/panel-host/speed_share.sh`):

| Build | n2 only | both nodes (settled) | n4 only (settled) |
|---|---|---|---|
| dev.9 | 2.9 | 4.0 + 2.0 = 5.9 | 2.9 — **FAIL** |
| dev.10 | 37–40 (after ~4 s) | **~20 + ~20 = 39–40** | **36–40** (after ~10 s) |

dev.9 failure: the panel raised n2's share 2 → 38 Mbit/s, but the agent's
reshape kept the xray user's tc rate of the last full apply, so the rate
stayed at ~3, the node looked unsaturated and the panel lowered the share
again. Fixed in dev.10 (`TestSpeedShareReshapesXrayUsers`). A re-split takes
~2 poll cycles (10–20 s); the total stayed at the limit (one 2 s sample 42).

Live speed-limit change (per node, user on n2, `live_speed.sh`): no limit
909.9 Mbit/s → limit 15 added **14.6** → 40 **38.9** → removed 922.2;
`vaslid-xray` MainPID unchanged on both nodes (no restart), no agent warning.

mTLS on the real agent n4: *rotate* → new certificate (1 year), served by
the agent at once without a restart, node online; *revoke* → node pending,
agent port refuses; re-running `install-node.sh` with a new one-time token
(installer re-run on an installed node: 5 s) → online with a new pinned
certificate. The installer refuses a panel of a different version
(`installer v0.1.0-dev.10 does not match the panel version v0.1.0-dev.7`).
Panel updates alpha.4 → dev.7 → dev.10 with the official updater: healthy,
schema v4.

### Session 7: expiry, panel SSH identity on a real node

Expiry while downloading (20 Mbit/s via n2, expire_at = now + 25 s): the
download broke **4.3 s after expire_at** (one poll cycle), status
`expired`, a new connection was refused (`expiry_test.sh`).

Panel SSH identity against node n2 (h-n3); the "existing credential" was a
throwaway ED25519 key generated on the panel host (never the Mac key):
| Step | Result |
|---|---|
| well-formed but wrong host-key fingerprint | refused before login: "fingerprint … does not match … (possible MITM)" |
| terminal with the throwaway key + correct fingerprint | `ubuntu-4gb-nbg1-26`, agent dev.10 |
| *Switch to the panel key* (adopt) | panel line added with `from="65.109.212.75"`, login verified, stored method `panel_key`, stored secret **empty** |
| terminal with the panel key | OK |
| rotate (owner) | new key `SHA256:Myd8…` on the node, old line removed, terminal OK with the new key |
| revoke | panel line removed from the node (0 left), credentials deleted in the panel |
| cleanup | throwaway key removed; `authorized_keys` byte-identical to the pre-test backup |

### Session 7: v0.1.0-rc.1 — three rebuilt servers, clean installs

`v0.1.0-rc.1` built and published by the official release workflow from
commit 78dcf34 (CI green: unit/race, e2e Xray, real iptables/tc, shellcheck,
installer checks, govulncheck, npm audit), marked pre-release, 9 assets.

| Time (UTC) | Server | Operation | Result |
|---|---|---|---|
| 21:00 | 177074415 | full panel backup (`vaslid-panel backup`) + test scripts to the Mac, sha256 verified | `6b83d086…`, `2cbc2da7…` |
| 21:03:54–21:04:16 | 177074415 | `hcloud server rebuild --image 161547269` | done |
| 21:05 | 177074415 | key `SHA256:nKyzEiHNye2eReFbUP/pdO+jVLz/bBy7wi9v9nQi9sE` identical from Mac, 91.107.240.43, 91.107.174.89; instance-id 177074415 | verified |
| 21:09 | 177074415 | **panel: published rc.1 command, unchanged**, domain typed at the prompt | installed (8 s after prerequisites), schema v5, Let's Encrypt for p.vaslid.com, `/api/health` ok; password only on the terminal (root-only log) |
| 21:16 | 177246014 | agent state backed up to the Mac (`65ce3e5d…`) | |
| 21:17:22–21:17:49 | 177246014 | rebuild | done |
| 21:18 | 177246014 | key `SHA256:/InRcjQ6cCUZ2kM9XA3ift/sp1cnYZ22lvlIg/0MfKk` identical from 3 paths; instance-id 177246014 | verified |
| 21:19 | 177246014 | **node 1: command generated by the panel (rc.1 installer, sha256-pinned, one-time token), run unchanged** | enrolled and connected in 164 s |
| 21:21 | 177263580 | agent state backed up (`2894a16d…`) | |
| 21:22:06–21:22:24 | 177263580 | rebuild | done |
| 21:23 | 177263580 | key `SHA256:ztzybYj+Ru361bhSXiu6mh3sR+8ph+xKEZvzbbJ27Gc` identical from 3 paths; instance-id 177263580 | verified |
| 21:25 | 177263580 | **node 2 from the panel UI over SSH** (Playwright, `ssh_install_panelkey.js`): panel-key line put once in `authorized_keys` (`from="65.109.212.75"`), auth method *panel key*, no password/private key entered | wrong fingerprint refused before login; install 87 s with live output, node online; *Update* and *Terminal* from the UI OK |

### Session 7: protocol matrix on rc.1/rc.2, updates, device limit across nodes

Protocol matrix (`tests/real/panel-host/rc_matrix.sh`, client = panel host,
user tuser1, 10 MB each; PASS = traffic left through the node and the panel
charged at least what was downloaded):

| Protocol | n2 (installed by command) | n4 (installed from the panel UI) |
|---|---|---|
| VLESS REALITY / VLESS WS TLS / VMess WS / Trojan gRPC TLS / SS-2022 | PASS (10.02 MB each) | PASS (10.02 MB each) |
| Hysteria2 (Let's Encrypt per node) | PASS 10.03 MB (first egress probe too early; re-run) | PASS 10.03 MB |
| WireGuard | PASS 10.74 MB | PASS 10.90 MB |
| IKEv2 (EAP-MSCHAPv2, certificate) | PASS 10.43 MB | PASS 10.44 MB |
| IPsec XAuth (PSK) | PASS 10.46 MB | PASS 10.44 MB |
| L2TP/IPsec | **FAIL on rc.1** → PASS 10.87 MB on rc.2 | PASS 10.81 MB |
| PPTP (test only, insecure by design) | PASS 10.57 MB | PASS 10.57 MB |

rc.1 failures found and fixed in rc.2: (1) activating 7 cores at once queued
parallel state pushes; abandoned requests aborted the agent's apply halfway
("context canceled", misleading "kernel module l2tp_ppp is missing");
(2) consequence on n2: xl2tpd kept its install-time config and refused every
L2TP user. After the rc.2 update the agent logged `config newer than the
running service: restarting unit=xl2tpd` and L2TP passed.

Updates to rc.2: panel by the published *update panel* command (3 s,
automatic backup, healthy, schema v5); node n2 **through its agent over mTLS**
(no SSH; 22:11:40 → 22:11:55, node online on rc.2); node n4 by the published
*update node* command (13 s, all services active). The agent-update log in
the panel showed only systemd noise ("Failed to open /run/systemd/transient/
…") → fixed after rc.2 (updater writes its own log; verified in rc.3).

Device limit 1 across nodes (`device_x.sh`; device A = panel host IPv4 on n2,
device B = same host IPv6 on n4; pre-check that B connects without a limit,
so no 10-minute kick block from an earlier run distorts the result):
| Run | B cut after | Notes |
|---|---|---|
| curl `--limit-rate 500K`, no server limit | B's curl kept receiving ~26 s | **test artifact**: the node had already delivered ~20 MB at line rate before the kick (charged 20.2 MB); the client's buffers fed curl afterwards. Node side: panel reject 4.7 s after B connected, agent kick 287 ms, B's upstream connection gone 0.3 s later, no further bytes through the node |
| user speed 4 Mbit/s (server side), no curl limit | **3.9 s** (1.16 MB) | panel reject → agent kick 279 ms; A undisturbed at its 4 Mbit/s; new B connection refused |

### Session 7 (rc.2): quota without the panel, reboot recovery

Panel stopped while tuser2 (allowance +200 MiB, 100 Mbit/s per node) downloads
through both nodes for 60 s with reconnecting clients
(`lease_offline.sh`): leases 100.0 + 100.0 MiB; the client got 101.4 MiB via
n2 and 100.7 MiB via n4 (332 attempts — every reconnect refused after the
hold, cut 41 ms); after the panel came back: **202 MiB charged of 200 MiB
(+2.43 MiB)**, status `limited`. A node never exceeds its lease without the
panel.

Reboots: node n4 rebooted while tuser2 was held — SSH back after 36 s, all
7 services active, node online on rc.2, and the agent reported `held=1` again
(ceiling kept in the journal). Panel h-n1 rebooted — SSH after 36 s, `/api/health`
ok, Let's Encrypt certificate served, both nodes online.

### Session 7: backup/restore, migration over SSH, rc.3

In-place backup/restore (rc.2, API = same as *Settings → Backup/Restore*):
backup 29 KB (DB, master key, CA + panel client key, ACME account and
certificate) → user `marker1` created → restore → `marker1` gone, the three
test users intact, panel restarted healthy, both nodes online without
re-enrolment, subscription links valid, previous state kept in
`pre-restore-*`.

Migration over SSH from the panel (target: 177263580 rebuilt, host key
verified from three paths; throwaway ED25519 key generated on the panel host,
deleted afterwards):
| Build | Result |
|---|---|
| rc.2 | **FAIL**: setup on the target refused — "p.vaslid.com resolves to [65.109.212.75], not to this server". The documented order is migrate first, then switch DNS. Target left with an inactive partial install (no unit, nothing listening). Fixed: `--skip-dns-check` for the migration target (`TestMigrationSkipsTheDNSCheck`) |
| rc.3 | **PASS in 4 s**: binary checksum verified on the target, backup restored, service healthy. Checked with `--resolve` (DNS unchanged): same Let's Encrypt certificate (from the backup), admin login with the same password, same users. The migrated panel could not reach node n2 — the node's agent port accepts only the old panel IP (`-s 65.109.212.75/32 … --dport 62050 -j ACCEPT`, then DROP) — so two panels never managed a node at once. The target panel was then stopped and disabled, and the server rebuilt back to node 2. |

Incident: the migration job's final line (panel URL with the secret UI path)
was printed in the session output. The panel path was changed at once (new
random path generated on the server, never shown; old path → 404).

rc.3 (`468e72f`, official workflow, pre-release; includes the download retry
fix made after the rc.2 tag): panel rc.2 → rc.3 by the published *update panel*
command; node n2 rc.2 → rc.3 **through its agent** (log empty for that step:
started by the rc.2 agent, which wrote no log file yet) and again rc.3 → rc.3
to check the new log: state `running` → `done` in 15 s, the panel showed the
real output ("current: … / node updated to vaslid-agent v0.1.0-rc.3") without
colour codes or systemd noise; log file root-only. Node 2 (177263580,
rebuilt 23:09:42–23:10:10 UTC, key `SHA256:H/58cB0s/iOLmuytbSe0g8PiOvUZYwG0TsAUl9mYmQU`
from three paths, instance-id checked) reinstalled from the panel UI over SSH
on its existing node record (panel key, wrong fingerprint refused first,
install, update, terminal): online on rc.3, all 7 services active.

### Session 7 (rc.3): matrix, shaping from the first packet, security, load, disk full

Protocol matrix on rc.3 (both nodes): all 5 Xray variants, Hysteria2,
WireGuard, L2TP and PPTP PASS (10 MB, charged 10.02–10.98 MB); Hysteria2 on n2
left over the node's IPv6 (`2a01:4f8:1c1b:759::1`, the check now accepts the
node's IPv6). IKEv2 and IPsec XAuth first got only 1–2 MB: the test user still
had device limit 1 and 4 Mbit/s from the device test, and the WireGuard session
of the previous step still counted as a device (handshake window 3 min) — the
panel rejected the IKEv2/XAuth sessions as second devices. With the user reset:
IKEv2 10.44 / 10.44 MB, XAuth 10.45 / 10.44 MB, PASS on both nodes. Fixed after
rc.3: a WireGuard peer is online only while it sent traffic within 40 s.

Speed limit 8 Mbit/s from the first packet (5 MB each, average incl. TCP
start): IKEv2 7.1, L2TP 7.7, PPTP 7.7 Mbit/s.

External checks (from another test server): node — open TCP only SSH and the
VPN ports (443, 2083, 2087, 8080, 8388, 1723), agent port 62050 filtered;
panel — 22, 80 (ACME), 443 only; UI without the secret path 404; TLS 1.1
refused; HSTS, nosniff, X-Frame-Options DENY, no-referrer; login: 429 after
10 failed attempts.

Load: 1000 users created in 0.32 s (bulk), both nodes in sync after ~9 s
(1002 users per xray inbound, live, no restart); panel RSS 154 → 182 MB, agent
~15 MB, xray ~42 MB; steady with 1001 leased users per node: panel 7.7 %,
agent 3.5 %, xray 0.5 % of one core; bulk delete → nodes in sync after 6.7 s,
xray PID unchanged.

Disk full on node n4 (all free blocks, ENOSPC for root): VPN kept working
(5 MB at 91 Mbit/s), agent logged `collect … no space left on device` every
5 s, nothing charged during the full period, after freeing the disk the 5 MB
were charged in full (5.02 MB, no loss, no double count). Found: leases were
not evaluated and the node looked healthy while full → fixed after rc.3
(`TestLeaseEnforcedWhenTheJournalCannotBeWritten`).

Agent crash during traffic (rc.3, n2, 30 MB at 40 Mbit/s): `kill -9` of the
agent ~3 s into the download; systemd restarted it (NRestarts 1), xray kept
serving (separate service), 30 MB at 38.1 Mbit/s, **30.05 MB charged** — no
loss, no double count.

Panel installer re-run on the installed panel (published rc.3 command, domain
typed at the prompt): finished in 8 s, "Existing admin accounts were kept",
service restarted; afterwards the secret path, the admin password, all users,
both nodes and the Let's Encrypt certificate unchanged. (The test harness
first printed the log of the original install because of a race on its
result file; the checks were repeated after the re-run finished.)
Updaters (`update-panel.sh`, `update-node.sh`) unchanged since alpha.8, so the
forced-rollback results of sessions 4–6 still apply.

### Session 7 (rc.4): WireGuard device window, disk full again

rc.4 (`b85971d`, official workflow): panel by the *update panel* command,
both nodes through their agents (panel showed `done` and the real last line
for each). Device limit 1 + 4 Mbit/s on n2 (`wg_switch.sh`): WireGuard then
IKEv2 at once → IKEv2 rejected as a second device (00:10:13, 3.19 MB then
cut) — the limit works; WireGuard, 45 s pause, IKEv2 → **PASS 10 MB at
3.6 Mbit/s, no rejection** (before: blocked up to 3 min).

Disk full on n4 with a lease (tuser2 +20 MiB, 10 MiB per node, 20 Mbit/s,
client reconnecting for 40 s): **FAIL** — 51.8 MiB through n4, 46.2 MiB charged
after recovery. Agent log: hold decided at 00:15:54 (kick 30 ms) but every
config write failed, so the user stayed in xray; at 00:16:19 the drift heal
restarted xray from the stale config file and the user was back. Usage itself
was not lost. Fixed after rc.4 (`TestHeldUserLeavesTheDataPlanesWhenTheDiskIsFull`):
live removal from xray (API) and WireGuard (`wg set … remove`) without a
writable disk, no restart from a stale config, repeated removals tolerated.
Also seen: the node showed the journal error only after a delay, and an apply
error from the full period stayed on the node until the next apply.

### Session 7 (rc.5): disk full with a lease — PASS

rc.5 (`92d138d`, official workflow): panel by the *update panel* command,
both nodes through their agents (`done` with the real last line). Same test
as on rc.4 (tuser2 +20 MiB, 10 MiB lease per node, 20 Mbit/s, disk on n4
filled until root gets ENOSPC, client reconnecting for 40 s): through n4 the
client got **10.6 MiB** (lease 10 MiB) — held at 00:32:57 (cut 23 ms), all 53
later reconnects refused, no xray restart; after freeing the disk **10.7 MiB
charged** (rc.4: 51.8 MiB through n4, 46.2 MiB charged). The node was healthy
without a stale error afterwards. The journal error appears only after the
filesystem stops accepting small writes (~20–25 s after filling, seen on rc.4).

rc.5 regression run (client = panel host; downloads now from a Hetzner test
server over a real path instead of a file server on the panel host, which no
longer exists after the rebuild):
| Test | Result |
|---|---|
| Protocol matrix, both nodes, 10 MB each | **22/22 PASS** (Xray ×5, Hysteria2, WireGuard, IKEv2, XAuth, L2TP, PPTP; charged 10.02–10.81 MB; Hysteria2 on n4 left over the node's IPv6) |
| Byte lease, 100 Mbit/s per node, +500 MiB, reconnecting clients | 512.4 MiB charged, **+12.4 MiB (+2.5 %)**, cut 21–35 ms (dev.9 on the short path: +4.7 MiB) |
| Shared speed 40 Mbit/s total | **FAIL**: both nodes stayed at the 2 Mbit/s floor (1.3 Mbit/s on one node, 1.3 + 1.2 on two). TCP behind the floor share reached ~65 % of it, below the 85 % "saturated" threshold (dev.10 passed only because of the very short path to the local file server). Fixed after rc.5 (`TestSharedSpeedLeavesTheFloor`) |

### Session 7 (rc.6): shared speed over a real path — PASS

rc.6 (`670e56a`, official workflow): panel by command, both nodes through
their agents. Shared total 40 Mbit/s, downloads from a Hetzner test server:
| Phase | Shares (panel) | Throughput |
|---|---|---|
| n2 only | 2 → **38** after ~10 s | 33–40 Mbit/s |
| both nodes | **20 + 20** | n2 ~19, n4 ~13 (total 30–34) |
| n4 only | 2/38 after ~10 s | ~25 Mbit/s |
The shares follow demand and never exceed the cap. n4 does not fill its
share: a single TCP flow from the panel host (Helsinki) through n4
(Falkenstein) behind the download policer reaches only part of it — a limit
of policing on that path, not of the allocation (documented in known gaps).

## Session 7, round 2 (rc.7/rc.8): fail-closed, lease precision, device leases, shaping

rc.7 (`0611d1e`) and rc.8 (`96714cd`) from the official workflow; rc.8 adds
fail-closed strongSwan for users removed from the state (found while
preparing the rc.7 tests). Release files carry a signed build provenance:
`gh attestation verify install-node.sh --repo amindarwishorg/Vaslid-Panel`
→ exit 0, signer `.github/workflows/release.yml@refs/tags/…`; a modified copy
has no attestation. Panel by the *update panel* command, both nodes through
their agents.

**Fail-closed with a full disk (n4, all four protocols).** Baseline: tuser3
over IKEv2, XAuth, L2TP, PPTP — 4/4 PASS. Disk filled until root gets ENOSPC,
tuser3 **disabled** in the panel: the node could not rewrite its files
(`chap-secrets` and the swanctl config still listed u3); the agent logged
`secrets of users that may not log in removed from charon ids=[eap-u3 xauth-u3]`.
Logins of tuser3: **4/4 refused**, nothing charged —
| Protocol | Server-side evidence |
|---|---|
| IKEv2 (EAP-MSCHAPv2) | server authenticated with its certificate, then `no EAP key found for … 'u3'`, `EAP-MS-CHAPv2 verification failed`, `AUTH_FAILED` |
| IPsec XAuth | `no XAuth secret found … 'u3'`, `XAuth authentication of 'u3' failed` |
| L2TP | IPsec up (shared PSK), PPP authenticated from the stale file, then `ppp session refused user=u3` and pppd terminated |
| PPTP | PPP authenticated from the stale file, `ppp session refused user=u3`, `pppd … Terminating on signal 15` |
(The first IKEv2 attempt failed on the client — its CA file was overwritten
by the 404 of the disabled user's profile — and was repeated with a valid
CA.) After freeing the disk and re-enabling tuser3: 4/4 PASS again.

**Byte leases (rc.8, 100 ms watch, both nodes, reconnecting clients):**
| Speed / node | Allowance | Overshoot rc.8 | before (rc.5 / dev.9) |
|---|---|---|---|
| 20 Mbit/s | 100 MiB | **+0.71 MiB (+0.7 %)** | +3.3 MiB |
| 100 Mbit/s | 500 MiB | **+7.5 MiB (+1.5 %)** | +12.4 MiB |
| 500 Mbit/s | 1000 MiB | **+20.2 MiB (+2.0 %)** | +38.4 MiB |
| unlimited (~1 Gbit/s per node) | 500 MiB | +55.4 MiB (+11 %) | +46…148 MiB |
Remaining cause found: the hold closed connections before the user left xray
(full apply), so the reconnecting client got back in → fixed after rc.8
(live removal first; re-measured on rc.9).

**Shaping (IFB instead of policing for xray download), per-node limit:**
| Limit | n2 1 conn | n2 4 conns | n4 1 conn | n4 4 conns |
|---|---|---|---|---|
| 20 Mbit/s | 19.0 | 19.0 | 19.0 | 19.0 |
| 100 Mbit/s | 94.4 | 94.7 | 94.8 | 94.7 |
(policing before: 13 of 20 Mbit/s with one connection through n4.) Shared
40 Mbit/s: n2 alone 32.3, both **19.1 + 19.1**, n4 alone **36.3** (rc.6: 19 + 13
and 24.9).

**Device leases (local admission), limit 1:**
| Case | Result |
|---|---|
| device B (xray, IPv6, n4) while A (IPv4, n2) downloads | rejected **by n4 218 ms after B connected**, B's transfer ended after 0.51 s (131 KB); before: 3.9 s / 1.16 MB through the panel; A undisturbed |
| device B over Hysteria2 | refused **at login** (`authentication error`), no traffic |
| device B over xray with the **panel stopped** | rejected by n4 itself after 0.66 s (360 KB), using the device leases last pushed |
| device A (the allowed one) | never cut (28.6 / 47.7 MB over the full test) |

**Protocol matrix rc.8:** 11/11 PASS on both nodes.

**Load, 5000 extra users (rc.8; each with a 5 GB quota → a lease on both
nodes, device limit 2):** bulk creation 1.44 s; both nodes in sync 53.8 s
after the last bulk call (1000 users: ~9 s); API latency over 20 requests
(median / max): user list 38 / 62 ms, search 45 / 80 ms, dashboard 46 / 65 ms,
nodes 37 / 67 ms; steady: panel 30 % of one core, agent 7.7–13.9 %, xray
0.7–1.1 % (RSS ~70 MB, agent ~31 MB); DB ~7 MB; 3.4 GB RAM free on the panel
host; bulk delete → nodes in sync after 7.3 s. Found: the agent read every
counter of every user every 100 ms, and the panel rewrote 10,000 policy rows
per poll → fixed in rc.9 (watch every 500 ms far from every ceiling, changed
counters only, no no-op idle writes); re-measured below.

**Forced rollbacks (rc.9, build `v0.1.0-dev.99` made by the official build
script with the panel's and the agent's `run` deliberately failing, sha256
pins consistent):**
| Updater | Result |
|---|---|
| `update-panel.sh --bundle` on the panel (rc.9 → dev.99) | health check failed → "rolled back to v0.1.0-rc.9; database restored from …pre-update-v0.1.0-rc.9-….tar.gz" in 32 s; panel healthy, users and nodes intact |
| `update-node.sh --bundle` on n4 (rc.9 → dev.99) | "the new agent is not healthy, rolling back" → still rc.9 after 9 s, all services active, node online |

**rc.9 regression run:** matrix 11/11 PASS on both nodes; shared 40 Mbit/s
19.1 + 19.0, 36.2 alone; leases +0.82 MiB at 20, **+4.75 MiB (+0.95 %) at 100**,
but **+124 MiB at 500 Mbit/s and +115 MiB unlimited (worse than rc.8)**;
5000-user load: panel **5.2 %** of one core (rc.8: 30 %), API 36–80 ms,
nodes in sync 43 s. Cause of the regression (agent logs): the 500 ms read
interval far from the ceiling, and holds that removed the user with one
`xray api rmu` process per inbound before closing connections (cut
131–215 ms instead of 34–59 ms). Fixed in rc.10: every 500 ms a full read
decides which users are close (small lease or close at their rate), and
those are read every 100 ms with one QueryStats pattern per user; holds
remove the user through HandlerService.AlterInbound in-process (both checked
against real xray 26.3.27).

**rc.10 — FAIL, found under load:** the 5000 load users of the rc.9 run had
not been deleted, so the whole rc.10 batch ran with ~5000 users per node.
Node n2 charged **nothing** during its matrix (0.00 MB on every protocol) and
leases were not enforced (overshoots of hundreds of MiB to GiB); n4 passed.
Analysis: no usage batches from n2 for minutes, the panel's state pushes to
n2 timed out, a goroutine dump showed the loop idle again afterwards. On the
node, `swanctl --load-all --clear` with 10,000 secrets took **15–16 s** and
ran on every apply; the agent loop's reshape waited for the apply lock, so
collection and lease enforcement stopped while applies ran back to back.
Fixed in rc.11: user secrets synced into charon incrementally over VICI
(`load-shared`/`unload-shared` of the difference — checked against a real
charon holding 10,005 secrets: milliseconds), a full load only when
connections, pools or PSKs change, after a start or a charon restart; the
loop's reshape never waits for an apply (retried on the next tick); slow
applies are logged with their steps; the load test deletes its users unless
`HOLD=1`. Also seen: an agent update reported "unknown" state while the agent
restarted itself (the UI keeps polling through that; the test script did not).

**rc.11 (`75e49ca`):** no load — leases +2.19 MiB at 20, **+4.27 MiB (+0.85 %)
at 100**, +110.6 MiB at 500, +60.8 MiB unlimited; matrix 11/11 PASS on both
nodes. **With 5000 extra users kept on both nodes:** nodes in sync 28 s after
the bulk calls (rc.8: 54 s); API 34–76 ms; panel 5.2 % CPU; **matrix on n2
under load PASS** (vmess 10.02, WireGuard 10.76, IKEv2 10.43, L2TP 11.13 MB
charged — rc.10 charged nothing); lease under load +7.33 MiB at 100 Mbit/s,
+148 MiB at 500. Applies with 5000 users still take 6–13 s on the nodes
(WireGuard `syncconf`, xray live updates, strongSwan when thousands of
secrets change), but no longer block collection. Remaining overshoot at
500 Mbit/s: the panel's small raises were used up before the next 500 ms full
read decided the 100 ms set → fixed in rc.12 (a new ceiling forces a full
read at once; leases below 128 MiB are always read every 100 ms).

**rc.12 (`5b29819`):** leases +9.15 MiB at 20, +4.67 at 100, **+117.5 MiB at
500 Mbit/s**, +52.2 MiB unlimited; matrix 11/11 on both nodes. The forced
full read on a new ceiling did not remove the 500 Mbit/s overshoot, so the
agent got diagnostics (dev builds of the branch, made with the official
build script and installed with `update-node.sh --bundle`, sha256-checked):

| Build | Finding (agent logs + lease tests, 2 nodes, 4 streams per node) | Fix |
|---|---|---|
| dev.100 | a hold was decided **216 MB past** the node's ceiling although the user's total ended only +24 MiB over: the ceiling had been *lowered* under the node. The panel lowers a lease from the counter it saw at its last poll; at 500 Mbit/s the node had already counted more, and pass 2 granted those already spent bytes to the other node (spent twice). | The agent collects at once when a lease is lowered or set and answers with its counter when that is above the new ceiling; the panel records `max(ceiling, counted)` as the node's lease (`TestLoweredLeaseKeepsBytesAlreadySpent` reproduces the double spend without the fix). |
| dev.101 | 500 Mbit/s ×3: +19.9 / +34.1 / +0.2 MiB (was +110…+148); unlimited ×3: +56 / +61 / +76 MiB — per node +17…20 MB counted at the hold and +14…27 MB after it: the full collection (every data plane, journal fsync) ran *before* the cut. | A watch hit holds and cuts at once; the collection follows (the pre-hold lasts until that collection; `TestLeaseWatchHoldsBeforeCollecting`). |
| dev.102 | **regression**: unlimited +63 / +472 / +760 MiB, 500 Mbit/s up to +560 MiB. The cut closed the sockets of the IPs in the *last collection's* sessions; a client connected 2 s earlier was not in them, so it was removed from the inbound but its open connections ran on at line rate until the panel's kick ~2.5 s later. dev.101 hid this only because it collected right before the cut. A latent bug since the kick was introduced. | The cut reads the user's live source IPs from xray (`GetStatsOnlineIpList`, before removing the user) and closes those sockets too; panel kicks use the same source (`TestHoldClosesConnectionsNewerThanTheLastCollection`). |
| dev.103 | 20: +0.29 MiB; 100: +1.85 MiB; **500 ×3: +16.7 / +14.8 / +20.1 MiB (max 2.0 %)**; **unlimited ×3: +11.6 / +23.0 / +46.2 MiB (max 9.2 % of 500 MiB)**; live IPs found in 85 of 86 holds; no errors. | — |

**rc.13 (`ff2e3ac`, official release, provenance verified):** leases +0.96
MiB at 20, +2.39 at 100, +13.6 at 500 Mbit/s, +17.5 unlimited; IFB 19.0/20
and 94.4–94.8/100 Mbit/s (1 and 4 connections, both nodes); shared 40 Mbit/s
19.1 + 19.1, 36.3 alone; device admission as in rc.8; 5000-user load: sync
28 s, API 33–78 ms, panel 4.2 % CPU. Found:
| # | Finding | Cause | Fix |
|---|---|---|---|
| 1 | **Agent crash on n4** (`fatal error: concurrent map read and map write`, systemd restarted it) | rc.13's own change: a policy push now collects in the HTTP handler while the loop's lease watch reads the WireGuard baselines | lease-watch reads serialised with collections (rc.14); `TestLeaseWatchAndPolicyCollectionDoNotRace` reports a DATA RACE without the fix |
| 2 | IKEv2/XAuth "charged 0.00 MB" on both nodes | **test client**, not the product: an unattended upgrade (`sudo`, 06:59) restarted systemd-networkd on the panel/test host, which removed charon's client rule `lookup 220`; the test traffic left outside the tunnel (SA counters 0 packets) and the harness reported "egress = node" because it only checked that a policy existed | harness: egress of IPsec verified by the client's SA byte counters (≥ 90 % of the download), PPP by `ppp0`; the rule is re-added when missing. With the rule back both PASS on both nodes (10.4–10.9 MB charged per 10 MB) |
| 3 | Deleting 5000 users: ~11 min of kicks per node | the panel kicked every revoked user on every node, sequentially (~130 ms each) | rc.14: kicks only for users with a known session, nodes in parallel; the agent itself ends open sessions of users it no longer serves |
| 4 | Matrix under load at ~10 Mbit/s | test leftover: `speed_share.sh` left tuser1 at 40 Mbit/s and the scope at "total" | script restores both on exit |

**rc.14 (`7b1899e`):** leases (2 nodes, 4 streams per node) **+0.53 MiB at
20, +1.98 at 100, 500 ×3: +11.2 / +8.7 / +11.5 MiB, unlimited ×3: +13.8 /
+13.4 / +20.9 MiB**; matrix 10/10 + PPTP (harness checked IPsec SA bytes for
PPP → fixed; PPTP charged correctly 10.55 MB); IFB 18.9–19.0/20, 94.6–94.8/100;
shared 19.1 + 19.1; device admission: Hysteria2 refused at login, Xray
refused 0.84 s after connecting with the panel stopped, device A never cut.
**Revocation (new test `revoke_test.sh`, tuser3 disabled during an open
download, measured at the node):** Xray connection closed **0.38 s** after
the disable (session known to the panel) and **0.39–0.47 s** (connection
newer than the panel's poll — only the agent can end it); new connections
refused; IKEv2 SA ended **0.85–0.95 s** after the disable, re-login refused.
5000-user load: sync 26 s, API 33–78 ms, panel 4.6 % CPU; bulk delete of 5000:
nodes in sync after 31 s, **0 kicks** on the nodes (rc.13: ~5000 per node);
no agent panic since the update. Under load, every apply took ~6 s on n2
(WireGuard `strip` + `syncconf` of 5000 peers: 4–5 s) → lease at 500 Mbit/s
+62.8 MiB, revocation Xray ~2 s, IKEv2 10.8 s → fixed in rc.15 (WireGuard
peers applied as a difference).

### rc.15 (`2fd2e86`) — final regression run of round 2

Official release (workflow, `SHA256SUMS` checked, build provenance verified
with `gh attestation verify` for both bundles: `refs/tags/v0.1.0-rc.15`);
panel updated with the published command, nodes through their agents (mTLS).

| Test | Result |
|---|---|
| Matrix, 11 protocol paths × 2 nodes (egress proven by traffic: IPsec SA / `ppp0` counters) | **11/11 PASS on n2 and on n4**; again 11/11 on n2 with 5000 extra users |
| Byte leases, 2 nodes, 4 streams per node (no load) | 20 Mbit/s **+0.64 MiB**; 100 **+3.47**; 500 ×3 **+8.7 / +13.0 / +14.4 MiB** (max 1.44 %); unlimited ×3 **+17.6 / +18.3 / +23.0 MiB** (max 4.6 % of 500 MiB) |
| Byte leases with 5000 extra users | 500 Mbit/s ×2: **+15.0 / +17.3 MiB** (rc.14: +62.8); unlimited: **+72.1 MiB (14.4 %)** — the cut took 125–212 ms on the busier node (50–80 ms without load) |
| IFB shaping, 1 and 4 connections, both nodes | 19.0/20, 94.5–94.8/100 Mbit/s |
| Shared 40 Mbit/s (scope total) | 19.1 + 19.1 on two nodes, 36.2–36.3 alone, re-split within ~10–20 s; user and scope restored afterwards |
| Device limit 1 (local admission) | Hysteria2 refused at login; Xray device B refused 0.69 s after connecting **with the panel stopped**; device A never cut |
| Revocation (disable during an open download, measured at the node) | Xray **0.36–0.38 s** (known session and session newer than the panel's poll); IKEv2 SA ended **0.82–1.79 s**; new logins refused. With 5000 extra users: Xray 2.0 s, IKEv2 **2.6 s** (rc.14: 10.8 s) |
| Load: 5000 extra users | bulk create 1.4 s; nodes in sync **23.8 s**; API median 36–47 ms, max 70 ms; panel **4.7 %** of one core, 37 MB RSS; DB 3.2 MB |
| Bulk delete of 5000 users | nodes in sync after **29 s**; **0 kicks** on the nodes |
| WireGuard apply with 5000 peers | 0.1–0.4 s per apply (rc.14: 4–5 s); no fallback to the full path |
| Agent health during the whole run | 1 start per node (the update), **0 panics**, 0 errors; slow applies (>3 s) only during the bulk create/delete (strongSwan 9–11 s for ~10,000 secret changes, xray 3–5 s) |
| **Fail-closed, disk full on n4** (0 bytes free, ENOSPC for root; `chap-secrets` and swanctl config still list u3) | baseline 4/4 PASS; tuser3 disabled: **IKEv2** `no EAP key found … 'u3'`, **XAuth** `no XAuth secret found … 'u3'`, **L2TP** and **PPTP** `ppp session refused user=u3` + pppd terminated — **4/4 refused, 0 charged**. PPTP: ~0.16 MB reached the client in the milliseconds between the PPP interface coming up and the refusal in `ip-up` (not charged; known gap). Disk freed, user enabled: 4/4 PASS |
| **Forced rollback, panel** (broken build from the official build script, sha256-consistent) | "update failed, rolling back … database restored" — back on rc.15 after **32.5 s**, panel active, users and nodes intact |
| **Forced rollback, node n4** | "the new agent is not healthy, rolling back" — rc.15 after **11.7 s**, agent/xray/strongSwan active, node online, traffic charged correctly right after |

### Final phase: pre-release review, rc.16 – rc.18 (v1.0.0 is built from the rc.18 code)

**Review:** four independent read-only reviews of the code (backend, agent,
installers/CI/frontend, requirements); ~25 findings, the real ones fixed with
regression tests (docs/security-review.md, round 3).

**rc.16 (`bde1e69`)** — new real tests:
| Test | Result |
|---|---|
| `loopback_test.sh` (through xray and hysteria2: xray API 127.0.0.1:10085, agent hook :10086, cloud metadata 169.254.169.254, `[::1]`, a domain resolving to 127.0.0.1) | first run: metadata "reachable" — the **test client's** config routes `geoip:private` directly (client default), so it answered locally; with the client routing removed **PASS on both nodes**: every target refused, internet works; kernel counters on the node: 20 packets to loopback, 5 to 169.254/16 rejected |
| `shared_ip_test.sh` (tuser1 and tuser3 from the same address, tuser3 disabled) | **PASS on both nodes**: tuser3's connection closed 0.40–0.50 s after the disable, tuser1 finished its 20 MB (exit 0) |
| PPP admission in `ip-pre-up`, disk full | 3/3 refused before the interface came up — but pppd handles the kill only after the script and still raised the interface ~40 ms (ip-up ran) → rc.17: a refused interface gets drop qdiscs (root `pfifo limit 0`, ingress `matchall drop`) before it comes up |

**rc.17 (`02a4a9d`)** — full regression: matrix 11/11 on both nodes and under
load, IFB 18.9–19.0/20 and 94.4–94.8/100, shared 19.1 + 19.1, device admission
(panel stopped: refused after 0.67 s), revocation 0.37 s, loopback PASS, load
(5000 users: sync 23.7 s, API ≤ 78 ms, panel 4.7 % CPU), bulk delete 26 s. **Found:
leases +13.6 MiB at 20 and +34 MiB at 100 Mbit/s** (rc.15: +0.6 / +3.5): `ss`
reports dual-stack sockets as `::ffff:a.b.c.d`, the xray log `a.b.c.d`; the
tracker's prune dropped the mapping of connections older than 10 s and long
downloads survived the hold until the panel's kick (logs: 4.8 + 1.2 MB counted
after the hold). The shared-IP test also failed there — its control download got
a 162-byte error page from the external speed server (busy after hours of
tests); re-run PASS; the test now checks HTTP 206 and reports INVALID instead.

**rc.18 (`326718b`)** — the candidate for v1.0.0 (official release, provenance
verified, deployed with the published command / through the agents):
| Test | Result |
|---|---|
| Byte leases, 2 nodes, 4 streams per node, no load | 20 Mbit/s **+0.17 / +0.03 MiB**; 100 **+2.51 / +1.95**; 500 ×3 **+25.1 / +11.8 / +13.1 MiB** (max 2.5 %); unlimited ×3 **+10.3 / +9.6 / +3.8 MiB** (max 2.1 % of 500 MiB) |
| Byte leases with 5000 extra users | 20 Mbit/s +0.26; 500 ×2 **+7.8 / +19.6 MiB**; unlimited ×2 **+35.2 / +26.8 MiB** (max 7 %; rc.15: +72) |
| Matrix, 11 paths × 2 nodes (egress proven by traffic) | **11/11 on n2 and n4**, 11/11 on n2 with 5000 extra users |
| Shared IP (two users behind one address) | **PASS** on both nodes and under load: the disabled user cut in 0.38–0.42 s (1.93 s under load), the other user's download complete (HTTP 206, exit 0) |
| Revocation | Xray 0.37–0.50 s (1.9–2.1 s under load); IKEv2 SA 4.4–5.4 s (6.3 s under load) — ended by the agent's sweep at its next collection (the panel had not seen the 3 s old session yet); re-login refused at once |
| Device limit (panel stopped) | Xray device B refused after 0.41 s; device A never cut |
| Load | 5000 users created in 1.8 s; nodes in sync 21.6 s; API median 37–49 ms (max 68); panel 4.6 % CPU, 31 MB RSS; bulk delete: in sync after 29 s |
| Agent | 0 panics, 0 errors; RSS 18–19 MB; access log (tmpfs) ≤ 0.8 MB; 4 IP-fallback cuts on n2 (user still online after the precise cut), 0 cuts on a shared IP |
| **Fail-closed, disk full on n4** (ENOSPC for root) | baseline 4/4; tuser3 disabled: attempts 1 and 2 — IKEv2, XAuth, L2TP, PPTP all refused, **0 bytes in the tunnel**, 0 charged; 4 PPP sessions refused before the interface came up; after an agent restart on the full disk: IKEv2/XAuth refused by charon, L2TP/PPTP refused, 0 bytes; disk freed: 4/4 PASS |
| **Forced rollback** (broken build from the official build script) | panel back on rc.18 after **32.5 s**, database restored, port kept; node after **9.7 s**, units restored, services active, traffic charged right after |

**v1.0.0 (`0a8ca01`, same code as rc.18)** — official stable release
(provenance verified: `refs/tags/v1.0.0`, commit 0a8ca01 = `main`), installed
with the published update command on the panel and through the agents on both
nodes. Check run: matrix **11/11 on n2 and n4**; leases +9.19 MiB at 100 Mbit/s
and +14.35 MiB unlimited (both higher than the rc.18 runs: spread between
runs; the documented maxima include them); revocation: Xray 0.38–0.46 s, IKEv2
SA 4.8 s, re-login refused; shared IP (n4) PASS; loopback (n2) PASS; panel
health ok; all services active on both nodes, 0 panics, 0 errors.

## Session 20 (2026-12-13): v1.7.0 / Vaslid VPN 1.4.0 — endpoint matrix, tunnel fixes, app

Test environment only (paneltest, Hetzner node test, relay, AWS us-west-1
test EC2). No production host, region or DNS was touched. Builds:
`v1.7.0-dev.418`–`.419` (branch `dev/v1.7.0`), app `1.4.0-rc.2` (release
signed, signer `f9d8b662…`, same key as 1.0–1.3).

**Endpoint matrix** (`android/engine/cmd/epmatrix`: signs in through the App
API as an app device of user app1 and runs every `/config` endpoint with the
app's own engine code; HTTPS exit IP, DNS through the proxy, UDP echo,
receiver-counted download/upload; run from the test panel host, a
datacentre, not a phone network):

| Run | Result |
|---|---|
| v1.6.0 agents | 66 endpoints: 45 PASS, 2 UNSUPPORTED (plain VLESS/WS, by design), 11 IPsec (harness has no IPsec client), 2 DNS_ERROR (Shadowsocks via tunnels 4, 5), 5 NO_DOWNLOAD (tunnel 5, wg-reality), 1 NO_UPLOAD (WireGuard via tunnel 4, wg-hysteria2 = `ip-13-56-219-193-wireguard`) |
| dev.418 (F-170-01…03 fixed) | **53 PASS**, 2 UNSUPPORTED, 11 IPsec not run; repeats of the formerly failing 56, 58, 69, 71: PASS ×7 (58 once NO_UPLOAD at 16 MB with a 25 s limit, PASS ×3 with 60 s: 10.6–15.5 Mbit/s up) |
| Hysteria2 with Salamander obfuscation (cores 12, 57) | 12 PASS (562/340 Mbit/s), 57 PASS through the relay (28/30 Mbit/s); 28, 44 unobfuscated PASS |

Root causes (measured): carrier loopback sockets dropped kernel WireGuard
bursts (`ss -uamp` drops 2165–13341 per socket, UdpRcvbufErrors 18637 on
the exit); Xray's UDP inbound pipe (16 KiB, discard on overflow) lost ~6 %
of full-size packets on the wg-reality upload (679 in / 636 out on
loopback, independent of MTU 1100–1360); the port allocator split the TCP
and UDP of one Shadowsocks port.

**Tunnel delete on the real relay (§24):** temporary wireguard tunnel 6
(relay → Hetzner FIP1, fallback mode, one core) created, active, then
disabled and deleted while 45 (tunnel 1), 58 (tunnel 5) and 83 (tunnel 3)
carried traffic: **12/12 PASS**; on the relay exactly tunnel 6's ip rules
(1300/1301 mark 0x40000006), DNAT, MSS, FWD and IN rules and `vt6` were
removed, nothing else changed; the exit node has no `vt6` and no rule.

**Hetzner Floating IP discovery (§22):** `GET /api/nodes/1/ips/discover`
with the read-only token: server 180212581, both test Floating IPs
reported assigned, both configured on eth0.

**App 1.4.0-rc.2 on the emulator (AVD vaslid-test, release-signed APK):**
- rc.1 crashed at start (R8 vs WorkManager's Room database): found only by
  launching the release APK; replaced by JobScheduler (rc.2) — starts.
- Connected through Xray (AWS, exit 18.145.66.11), a Hysteria2 group ping
  on the Hetzner node: the node saw all 4 probe sessions from the test
  machine's own address, **not** from the VPN exit (protected sockets,
  outside the tunnel); 165 ms, first connection 1607 ms.
- Ping tabs: a test running in the Xray tab does not show in the
  WireGuard tab; a WireGuard test started meanwhile runs beside it.
- Panel settings end to end: "refresh every app" revision 1 — the
  connected app went `prepared` → `applied` at its next heartbeat by
  itself; maintenance popup shown once (max 1), not again after a restart;
  Legal hidden from Account → "Legal and licences" opens it with the
  operator's title, the licences and the official source; unsupported
  endpoints hidden.
- Notification while downloading: `↑ 517 B/s ↓ 780 KB/s`, session totals
  `↑ 63.5 KB ↓ 61.3 MB`, chronometer, private on the lock screen.
- IPsec (strongSwan helper) on this emulator: the SAs come up and carry a
  few KB, the app's HTTPS check through them fails and it reconnects;
  **app 1.3.0 behaves the same** on this emulator today: an environment
  limitation of the test machine's network, not a 1.4.0 change. IPsec in
  1.4.0 and the ping protection while IPsec is up need the owner's phone.

**IPsec endpoints of app1** (`tests/real/client/ipsecmatrix.sh` →
`tunipsec.sh`: kernel charon client in a namespace, NAT'ed, like the
phone's native VPN; never over SSH): **11/11 PASS** — IKEv2 and XAuth on
both main IPs, IKEv2 on ip1, both on ip3, ip4 (via the relay tunnels) and
the Hetzner FIP2 — plus L2TP on the Hetzner node. Each: SA up, exit IP =
the endpoint's IP, DNS, 8 MB upload and 20 MB download counted by the
receiver, HTTPS POST 200. Together with the app harness: **64 of 66
endpoints PASS from the datacentre, 2 UNSUPPORTED by design.**

**Other test users** (one harness device each, app engine; IPsec with
`tunipsec.sh`): own1 29/29 + IPsec on its dedicated FIP1 2/2 (+4 shared
with app1's), ded1 28/28 + IKEv2/XAuth through the relay's IPsec tunnel
2/2, pub1 24/24, shared1 53/53; every user 2 UNSUPPORTED (plain VLESS/WS);
the remaining IPsec endpoints are the same hosts as app1's (PASS above).

**Separate subscription domain (§19)** — test record `sub.hztest.vaslid.com`
(and `sub2.hztest.vaslid.com` for the change) → test panel; the 15 other
records of the zone unchanged (hash before/after). `sub.vaslid.com` was not
touched or contacted.
- Same domain (panel = subscription, the state of every earlier session): PASS.
- Separate domain: Let's Encrypt certificate issued by the panel; user page
  200 on both names; **the admin API answered on the subscription domain**
  (`/api/auth/login` 401, i.e. checked) — fixed (finding 170): now 404 for
  the admin UI, admin API, agent enrolment and echo there; App API and
  health 200; `paneltest` unchanged.
- APK from the subscription page on that domain (ticket flow, as a browser):
  signer `f9d8b662…` (v2+v3), stamped `https://sub.hztest.vaslid.com`; the
  daily download limit page appeared correctly for app1 (2 of 2 used).
- Fresh install of that APK on the emulator: sign-in preset from the stamp,
  login code (own1), config, **connected**; the app's TLS connections from
  the device went only to `sub.hztest` (SNI count on the panel).
- Change of the subscription domain: the panel stopped serving the old
  name and the signed-in app was stranded ("cached data, server not
  reachable") — fixed (finding 171): 30-day grace for the old name, and the
  app follows (see below).
- Upgrade rc.2 → rc.3 → rc.4 over a signed-in app: sign-in kept.
- **rc.4, address follows the panel** (TLS ClientHellos counted by name on
  the panel; only the device's own connections counted):
  - old name dead (`sub.hztest` DNS record deleted while the app used it):
    the app moved to `paneltest`, an official address it had stored and
    that accepted its token; no "cached data" banner — PASS;
  - old name still served (signed in through `sub2` after the switch,
    `sub2` in its grace period): the app moved to an official address
    (`paneltest`) right after sign-in — PASS.
- Sign-in screen (rc.4): name plus address and "change server" (no
  longer only the name in a stamped APK); with "hide server address" on
  and a pairing link: "سرویس آماده است", the change field starts empty;
  an address the user typed stays visible (by design) — PASS. Sign-out and
  sign-in again (own1, new code) — PASS.

**Panel upgrade v1.6.0 → v1.7.0 on a copy of the real test database**
(`/root/vt/upgcheck.sh`: official v1.6.0 bundle, sha256 checked, then the
new binary, both in a network namespace with loopback only, so no node,
DNS or ACME traffic): schema 18 → 19; users 10, cores 86, core nodes 86,
IP pool 8, app access 5, app devices 22, groups and memberships identical;
**every subscription identical** (10 users × v2rayNG/Hiddify/sing-box);
differences only in runtime fields (`hosts.ping_at`, `nodes.last_sync_at`,
`tunnels.checked_at`, `nodes.desired_revision` and the `state_renderer`
setting: the new renderer). Backup/restore on schema 19: integration tests
(`internal/backup`, CI); not repeated on the real server this session.

### v1.7.0-rc.1 and v1.7.0 (stable) from the official releases (tag 2d26690, PR #21)

- Release workflow: both tags built and published by CI; `SHA256SUMS` OK;
  build provenance (`gh attestation verify`) bound to `refs/tags/v1.7.0-rc.1`
  and `refs/tags/v1.7.0`, commit 2d26690.
- App from the tag (clean worktree): `1.4.0-rc.5` (RC) and `1.4.0` (stable),
  signer `f9d8b662…`; the APK downloaded from the RC release is
  byte-identical to the local build and matches `Vaslid-VPN-SHA256SUMS`.
- Test panel and the three nodes updated with the published
  `update-panel.sh` / `update-node.sh` (sha256-pinned), rc.1 then v1.7.0:
  `vaslid-panel v1.7.0 (2d26690) schema v19`, agents `v1.7.0 (2d26690)`,
  tunnel carriers and framers active, 0 failed units.
- **Matrix on rc.1** (app engine, all five test users): app1 53/53,
  own1 29/29, ded1 28/28, pub1 24/24, shared1 53/53 PASS (2 UNSUPPORTED
  each, by design). IPsec (11 + L2TP): 10 PASS at once; `60` and `73`
  failed the first run (see below), repeat 60 PASS ×4.
- **Matrix on stable v1.7.0** (official updaters, all five users): app1
  53/53, own1 29/29, ded1 28/28, pub1 24/24, shared1 53/53 PASS; IPsec
  10/12 at once (`72` and `73` through ip4: download stall, then 2 more
  stalls and 5 clean runs the same hour).
- **Stability, 30 min on rc.1**: 20 rounds × 9 endpoints (the owner's
  WireGuard/Hysteria2 endpoints, obfuscated Hysteria2, wg-reality and
  wg-hysteria2 tunnels, Xray) = **180/180 PASS**; panel RSS 33 → 32 MB,
  agents 10–12 MB, 0 panic/fatal, 0 error-level agent log lines, 0 failed
  units.
- **Official APK (rc.5) on the emulator**: install over rc.4, sign-in (own1),
  connected, verified exit 91.107.255.138, notification with speed — PASS.
- **In-app update 1.3.0 → 1.4.0 (official assets, emulator)**: the test
  panel's active release is the official 1.4.0 APK (sha and signer match
  the GitHub release). The official 1.3.0 (from v1.6.0) signed in as own1
  showed "نسخه جدید 1.4.0 در دسترس است" with the release note; the update
  downloaded the whole file (31,351,406 bytes served on the ticket),
  passed the app's sha256 and signer checks and opened Android's "Do you
  want to update this app?"; after "Update", Google Play Protect asked to
  scan the app and could not reach Google from this emulator (no Google
  account): EXTERNAL LIMITATION for the last step (Play Protect was not
  disabled). The same official APK installed over 1.3.0 (`adb install -r`)
  kept the sign-in and the selected server and connected (exit
  91.107.255.138) — PASS. Note: the first update attempt failed because
  this test machine's resolver still cached the subscription domain as
  missing from the earlier domain-removal test (public resolvers answered);
  the update URL uses the subscription domain, by design.
- **Open: intermittent download stall of IPsec clients through tunnel 4
  (wg-hysteria2 → ip4)**: SA up, DNS, upload and HTTPS POST fine, a 20 MB
  download stayed at 0 bytes for 30 s — once without other load about 15
  minutes after the node update restarted the carriers, twice while the
  stability run saturated the same tunnel; on stable again 4 of 9 runs
  through ip4 (both IKEv2 and XAuth). In a stalled run the exit counts
  `IpFragFails` and sends ICMP "fragmentation needed" (23/24 in one run);
  clean runs show no such deltas. ip1/ip3/node/fip2/nodetest/L2TP never
  stalled. Known gap 80.

**Not executed this session:** physical phone (owner list in docs/v1.7.0-plan.md);
three ENIs (needs AWS sign-in); long stability runs.

## Session 21 (2026-12-14): v1.8.0 / Vaslid VPN 1.5.0 — gap 80, AWS simulation, DR, app

Scope rules of this session: **no AWS contact** (owner order 2026-12-14). Every
AWS feature below was exercised on `tests/real/awssim` (an LXD "EC2" with an
IMDSv2 mock, ENIs as bridge ports and Hetzner floating IPs as EIPs, on the
Hetzner test server Vaslid-Node2-Test). Such results are marked
**SIMULATED / INTEGRATION VERIFIED — LIVE AWS NOT AVAILABLE**. Production
(91.107.182.86, the AWS account, customer DNS) was not touched.

### Gap 80 — IPsec download stall through a relay tunnel: root cause and fix (Y-01…Y-04)

- **Root cause (reproduced, SIMULATED).** The relay forwards with DNAT and
  keeps the client's address; IKE/NAT-T use the fixed ports 500/4500. A
  client that reaches the exit node directly (fallback mode, or a mobile
  client switching between the relay entry and the exit address) within the
  conntrack timeout of a relayed session hits the *same* conntrack entry,
  which still carries the tunnel's CONNMARK. The exit then routes every
  reply into the tunnel (inner MTU 1280) instead of back out of the
  interface the packet arrived on: full-size ESP replies need fragmenting,
  DF packets are dropped (`IpFragFails`, ICMP frag-needed) and downloads
  stall. Capture on the exit: 21 packets in on the ENI (`ens6`), 27 replies
  out on the tunnel `vt7`. In strict mode the same packets also passed
  (they are not NEW).
- **Fix (agent, `internal/agent/tunnel.go`).** Fallback: a packet that
  arrives on any other interface for the exit address clears the tunnel
  CONNMARK (`! -i vtS -d EXIT -m connmark --mark M -j CONNMARK --set-xmark
  0x0/0xf000ffff`), so replies follow the arrival path. Strict: such packets
  are dropped (`VASLID-TUN-IN … -j DROP`). Unit tests in `tunnel_test.go`;
  the rules are accepted by the real kernel tools (`TestRealTunnelRulesAccepted`,
  iptables 1.8.10 nf_tables, run as root on Vaslid-Node2-Test).
- **Two more agent bugs found on the way (fixed):** (1) the first packets
  of a session to an address on a second ENI could leave by the primary ENI
  before the pool gate mapped it (DNS failed in 5 of 30 runs; 0 of 29
  after the gate follows the egress interface, `TestPoolGateFollowsEgressInterface`);
  (2) in a container the carriers restarted on every share change because a
  refused UDP buffer sysctl looked like a change (23 restarts/h; now read back
  and logged once, `TestEnsureUDPBuffersRefusedWrite`).
- **Verification, 30 cycles (SIMULATED topology, real kernels, real
  strongSwan/xl2tpd clients on the test panel host, tunnel 7
  wg-hysteria2 → awssim ENI2, fallback mode so that both paths are
  allowed):** modes cycle IKEv2 → XAuth → L2TP, the path alternates every
  three runs between the relay entry and the exit address directly (same
  client tuple — the trigger). Per run: exit IP, DNS, 8 MB upload and 20 MB
  download counted by the receiver, 8 concurrent 4 MB downloads + 8
  concurrent 1 MB uploads, HTTPS POST (speed.cloudflare.com), exit
  `IpFragFails` delta.
  - Result: 25 valid runs, **25/25 PASS** on every check (relay 15/15,
    direct IKEv2/XAuth 10/10). Fragfails: 0 in 23 runs; +2 in one relay
    L2TP run that still passed (PMTU discovery at the 1280 inner MTU);
    "+5" in run 5 is a measurement artefact (the SSH read of the counter
    before the run timed out, so the absolute value was printed).
  - The 5 direct **L2TP** runs were **invalid** and are not counted: the
    harness dialled L2TP to the relay name while the IPsec SA went to the
    exit, ppp0 never came up and the checks ran outside the VPN (exit = the
    client host). Harness fixed (`VIA` applies to L2TP; abort when ppp0 is
    not up or when the exit IP equals the client host).
  - L2TP re-run, alternating relay/direct every run: 9 runs executed,
    **9/9 PASS** (relay 5/5, direct 4/4, exit 167.233.189.79 each time);
    run 4 NOT EXECUTED (management SSH from the test machine reset).
  - Accounting: panel-counted bytes vs payload moved by valid runs:
    1933 MB / 1700 MB (×1.14) and 715 MB / 612 MB (×1.17) — encapsulation
    and ACK overhead, no double counting (×2) and no missing traffic.
  - Strict mode restored afterwards: relay run PASS, direct arrival refused
    (SA not up) — as intended.
- Earlier runs on real Hetzner nodes (tunnel 6 → Vaslid-Node-Test, before
  the fix): 30/30 PASS — the stall needs the dual-path tuple reuse, which
  the Hetzner set-up did not produce in that run.
- Status: **FIXED AND VERIFIED (SIMULATED topology for the EC2 side)**.

### Endpoint matrix (§8) — real Hetzner nodes, app engine (Y-10…Y-14)

`android/engine/cmd/epmatrix` (the app's own engine and Xray 26.11.9) run on
the test panel host (datacentre link), signed in through the App API as a
new app device of the test user `v180app`. Receiver-counted 8 MB up and
down per endpoint, exit IP compared with the expected IP.

| Path | Endpoints | Result |
|---|---|---|
| Direct, Vaslid-Node-Test primary (Trojan gRPC/TCP, VLESS gRPC-Reality/TCP-Reality/TCP-TLS/WS-TLS, VMess TCP/WS-TLS, SS-2022, SS-AES, Hysteria2, WireGuard) | 12 | 12/12 PASS |
| Direct, `vless-ws-none` | 1 | refused by the app (plain, unencrypted transport): by design, NOT APPLICABLE |
| IKEv2 / XAuth / L2TP on the primary (IPsec harness, strongSwan + xl2tpd) | 3 | 3/3 PASS (exit, DNS, 8 MB up, 20 MB down, HTTPS POST) |
| Tunnel **wg-reality** (relay → fip2) | 8 | 8/8 PASS, exit 167.233.177.86 |
| Tunnel **wg-hysteria2** (relay → fip3) | 7 | 7/7 PASS, exit 167.233.182.241 |
| Tunnel **wireguard** (same tunnel, engine switched) | 7 | 7/7 PASS |
| Tunnel **ipsec** (same tunnel, engine switched) | 7 | 7/7 PASS |
| IPsec clients through a relay | — | gap-80 runs above (tunnel 7, IKEv2/XAuth/L2TP) |

The IPsec entries of fip2/fip3 stay direct while tunnel 7 holds UDP
500/4500 on the relay's ingress address (documented: IPsec ports cannot be
remapped). Accounting for `v180app` after all runs: 984 MB counted for
≈ 900 MB of payload plus checks — no double counting.

Runs from the test machine itself (Mac) are **not** valid throughput
evidence: its uplink measured 31 kB/s without any VPN and its traffic goes
through a local proxy (ICMP to Germany answered in 0.8 ms). Upload checks
there failed for every protocol for that reason — EXTERNAL LIMITATION of
the test machine, not a product fault.

### App speed test, notification, refresh, ping (§9, §10) — emulator + engine

- **Speed test fault found and fixed:** on a slow link the download used the
  whole 15 s budget and the upload was never measured ("ارسال —"). The
  download now gets at most 60 % of the remaining time and still reports
  what it moved (`TestSpeedViaSlowLinkStillMeasuresUpload`, fails without
  the fix). Emulator on the slow link afterwards: download 0.3–0.8 Mbit/s,
  upload 0.4 Mbit/s, 18 s. Datacentre (epmatrix `-speed`, the app's
  constants): 12/12 endpoints measured both ways in 0.5–0.9 s, exactly
  10 MB / 2 MB (the caps). PASS.
- **No VPN disconnect:** VPN connected (`متصل`) before, during and after the
  speed test on the emulator; the speed-test bytes do not appear in the
  session totals (separate engine instance outside the tunnel). PASS.
- **Notification:** chronometer from the session start, live ↑/↓ rate,
  server, "این نشست" totals. After a server switch while connected
  (trojan-grpc → vless-grpc-reality) the session start (`when`) was
  unchanged and the totals kept growing (↑29.4→74.6 kB, ↓66.9→334 kB): no
  reset, no double count. PASS (emulator). Rekey/reconnect over hours on a
  phone: owner checklist.
- **Offline refresh:** Wi-Fi and data off → Refresh shows "به‌روزرسانی انجام
  نشد: اتصال به پنل برقرار نشد" and "اطلاعات ذخیره‌شده نمایش داده می‌شود"; never
  "updated". Network back → "آخرین به‌روزرسانی: همین الان", the VPN reconnected
  by itself. PASS.
- **Ping:** group test while connected: results per endpoint, "آخرین آزمون:
  همین الان", sort-by-delay reorders the list; the selected server and the
  connection did not change. PASS (emulator). Absolute values on this
  emulator include the test machine's local proxy, so accuracy against a
  reference RTT could not be judged here (see the datacentre connect times
  in the matrix: 32–272 ms first-connect, consistent with handshakes).
- **Security review (independent subagent, static, v1.8.0 diff):** no
  critical/high/medium findings. Fixed: L1 (device revocation after a
  restore now needs no newer node vouching for the device; decided at the
  end of the review), L3 (refresh revision race; `TestAppRefreshRevisionConcurrent`
  fails without the lock), L4 (IMDS subnet bounds; `TestEC2AddrForValidatesIMDS`),
  L6 (speed test start/cancel/start), info items (throttle map pruning,
  interface validation). Documented: L2 (uncertain; per-user comparison
  kept: revoked credentials must never revive), L5 (fallback-mode mark
  clearing by a spoofed tuple degrades only that session; strict mode is
  the recommended mode), networkd drop-in removal on agent removal.

## Not executed (see known-gaps.md)
Physical client devices other than the owner's iPhone (Android, Windows,
macOS, IKEv2 PSK mode); Ubuntu 26.04; more than 5000 users or 2 nodes; an
external penetration test.
