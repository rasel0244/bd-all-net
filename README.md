# BD All Net

Native Android VPN client (Kotlin + Jetpack Compose) with a Teal/White UI, a real
`VpnService`, real traffic counters and real protocol cores.

## What it does

| Area | Implementation |
|---|---|
| UI | Jetpack Compose + Material 3. Home (connect orb, live speed panel, active server card), Servers (add/edit/delete/select), Logs, Telegram, Settings dialog. |
| VPN | `BdVpnService` extends `android.net.VpnService`. Captures IPv4 through a TUN device (`10.111.0.2/32`, default route, DNS 1.1.1.1 / 9.9.9.9). |
| Data path | `Tun2Socks` (pure Kotlin) terminates TCP in-process with MSS/window-scale negotiation, receiver-window flow control, RTT-based retransmission backoff and bounded out-of-order buffering, forwards each flow through the active proxy connector, and carries DNS over persistent pipelined DNS-over-TCP connections (`DnsForwarder`, bounded-TTL cache) through the same tunnel. |
| Counters | Session download/upload speed and totals are counted once at the real TUN interface boundary (bytes read from TUN = upload, bytes written to TUN = download, all protocols) with no synthetic traffic. Monthly usage is cumulative across sessions, stored reliably on-device, and reset to zero automatically on the 1st of each month. |
| VLESS | Xray-core outbound (26.12.22), TCP or WebSocket, TLS or none. Standard VLESS uses `encryption=none`; when the server requires VLESS Encryption, the server-supplied `mlkem768x25519plus…` key is preserved verbatim. Raw `vless://` links and full account cards can be pasted from Servers → **Paste Link / Account Text** or imported from `.vdns`. |
| VMess | Xray-core outbound, AEAD (`alterId` 0 recommended), selectable VMess security/cipher (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`), TCP or WebSocket, TLS or none. |
| Trojan | Xray-core outbound, TCP or WebSocket, TLS or none. |
| SSH | sshj, every flow becomes a real SSH `direct-tcpip` channel. |
| SlowDNS | Selectable first-class protocol labelled **SlowDNS** (persisted/imported as `SLOWDNS`, legacy `DNSTT` accepted). Two separate tunnel implementations are shipped arm64-v8a: the standard `dnstt-client` (`libdnstt.so`) for normal SlowDNS/`dnstt-server`, and the separate HTTP Custom **HC** client (`libhcslowdns.so`) that performs the proprietary HC release authentication (`noise/hcauth` proof, certificate/offer exchange) and HC record encodings. HC mode is per-profile (a switch in the editor; account cards with `SlowDNS Mode ... HC`, `record-type` or `HTTP Custom` and `MTU` are auto-detected on import; `.vdns`/JSON can set `hcMode`, `mtu`, `backend: hc`). HC supports **AUTO, TXT, NULL, FT (DNSKEY/QTYPE 48), RX (HTTPS/QTYPE 65), VX (SVCB/QTYPE 64)**, UDP 53 direct resolver, Nameserver, Public Key and MTU (default 1232, sent as the EDNS(0) UDP payload size). AUTO compares HC FT/RX/VX with real HC tunnel probes and selects the fastest working mode (lowest measured probe time); TXT/NULL remain fallbacks if none of the three works. Standard SlowDNS keeps its existing client and supported types (`AUTO, TXT, NULL, A, AAAA, NS, CNAME, MX, SRV, 1F (SVCB), RX, VX`); RX maps to HTTPS (QTYPE 65, `-type HTTPS`), VX maps to SVCB (QTYPE 64, `-type SVCB`); FT/ST remain disabled for the standard client. The tunnel can carry an SSH login inside the tunnel (Server IP, Nameserver, Public Key, SSH username/password) or, for VLESS/VMess profiles, the Xray outbound: the tunnel starts first, exposes a real loopback listener (`127.0.0.1:10086` when free, otherwise a loopback port returned by the allocator) and Xray is pointed at that exact endpoint. DNS Resolver supports Automatic (real DNS + connectivity probes) or Manual. Legacy saved/imported values remain readable for profile/.vdns compatibility, and unsupported types are refused with a clear error. |

No license key, account gate or trial timer exists anywhere in the app.

## Screens

- **Home** — connect/disconnect orb, state line, live download/upload speed and
  session totals, active server card with protocol + validity chip.
- **Servers** — profile list; protocol-aware editor; validation before saving;
  delete confirmation; tap to make a profile active. The editor now mirrors the
  V2Ray DNS reference layout: a **SlowDNS** section first (DNS Resolver
  Automatic/Manual, Nameserver, Public Key, full DNS Type list with
  unsupported entries disabled) followed by the **Server protocol** section
  (VLESS/VMess, server address, port, UUID, VMess Alter ID/security, TLS, SNI,
  WebSocket path/host). Every shipped protocol (**VLESS, VMess, Trojan,
  SSH, SlowDNS**) can be selected for new profiles and remains editable;
  legacy persisted/imported `DNSTT` values load as **SlowDNS**. Choosing
  **SlowDNS** asks for Server IP/host, Nameserver, Public Key, DNS resolver/
  type and the SSH username/password that log in through the tunnel. For
  VLESS/VMess, filling Nameserver + Public Key routes the Xray traffic through
  the real SlowDNS tunnel; leaving them empty connects directly. A real
  "Test resolver & DNS type" probe is available in the SlowDNS section.
- **Logs** — real messages from Xray, dnstt, sshj and the tun data path, with a
  green **Successfully Connected ✅** card on successful connection;
  repetitive stream begin/end lifecycle noise is hidden.
- **Telegram** — opens the community channel.
- **Settings** (gear on Home) — Hardware ID (hashed `ANDROID_ID`), copy button,
  Background Running (battery-optimisation settings), Check for Updates
  (reads the latest GitHub Release `latest.json` via
  `BuildConfig.UPDATE_MANIFEST_URL`), version/build line.

## Project layout

```
app/src/main/java/com/bdallnet/vpn/
  MainActivity.kt            Compose entry point
  ui/                        theme, AppRoot, screens, dialogs
  model/Profile.kt           protocol enum + profile model
  data/                      ProfileRepository, LogStore
  vpn/BdVpnService.kt        VpnService + foreground notification + counters
  vpn/Tun2Socks.kt           IPv4/TCP/UDP data path (TCP stack, DNS/ICMP handling)
  vpn/DnsForwarder.kt        persistent pipelined DNS-over-TCP forwarder + cache
  vpn/VpnStatus.kt           observable connection state
  net/Connectors.kt          SOCKS5, SSH (sshj), direct
  core/XrayRunner.kt         generates Xray config, supervises the process
  core/DnsttRunner.kt        supervises dnstt-client
  util/Util.kt               formatting + Hardware ID
app/src/main/jniLibs/arm64-v8a/   (64-bit ARM)
  libxray.so                 Xray-core 26.12.22 (official android arm64 build)
  libdnstt.so                standard dnstt-client with -type support
  libhcslowdns.so            separate HTTP Custom SlowDNS HC client (-hc, -type, -mtu)
app/src/main/jniLibs/armeabi-v7a/ (32-bit ARM)
  libxray.so                 Xray-core 26.12.22 (official linux arm32-v7a static build)
  libdnstt.so                dnstt-client built from source for linux/arm GOARM=7 (static)
  libhcslowdns.so            HC-capable dnstt-client built from source for linux/arm GOARM=7 (static)
```

The cores are stored under `lib*.so` names with `extractNativeLibs=true` and
`useLegacyPackaging=true` so Android extracts them to `nativeLibraryDir`, the
one app-writable path where executables can be launched on Android 10+.

## Build

Requirements: JDK 17, Android SDK platform 35, aapt2, and Gradle 8.9 (wrapper
included). On Termux the SDK can be a folder containing
`platforms/android-35/android.jar` and `licenses/android-sdk-license`; the
project sets `android.aapt2FromMavenOverride` to the Termux `aapt2`.

```bash
./gradlew assembleRelease     # signed with keystore/bdallnet-release.jks
./gradlew assembleDebug
```

Release signing material is stored **outside the project/repository** in
`~/bd-all-net-signing/` (`bdallnet-release.jks` + `signing.properties`, alias
`bdallnet`, directory `0700` and files `0600`). Override the location with
`BDALLNET_SIGNING_DIR` or `BDALLNET_SIGNING_PROPERTIES` if needed. A backup
lives in `~/bd-all-net-signing-backups/`. Never commit signing files; they are
listed in `.gitignore`, and release builds verify that the keystore is outside
the repository before signing.

APK output: `app/build/outputs/apk/release/app-release.apk`
(copy + checksum in `dist/`). Current artifact:
`bd-all-net-1.0.90-release.apk`, 89751455 bytes,
SHA-256 `194a69642ea24d4d0b385581bcd9875cc9cb5499b42bf84496f0b877ce8df60d`
(versionCode 91 / versionName 1.0.90); prior artifacts including
`bd-all-net-1.0.89-release.apk` (89,726,503 bytes,
SHA-256 `5c220007b397bc87528f67938b660b11f029afa759389be28a6bb0af71137317`),
`bd-all-net-1.0.88-release.apk` (89,904,031 bytes,
SHA-256 `277aa21cafcf736bda2b462dccab6895c89e7f06136ebcc8a5a7f57945abc3df`),
`bd-all-net-1.0.87-release.apk` (89,900,403 bytes,
SHA-256 `4268130a4c0e22318797ce2f54c17f4d05ec1efdd13504aa56b1b0f30defe5de`),
`bd-all-net-1.0.86-release.apk` (89,887,575 bytes,
SHA-256 `f39d2eb3aa5983d643bca94af65291b1f0947845ec71ad950c46c623aade2597`),
`bd-all-net-1.0.85-release.apk` (89,855,927 bytes,
SHA-256 `f0a9458682f644b71c148013e62ffc8dc68971311e19d07a8b753dc13f6cab17`),
`bd-all-net-1.0.84-release.apk` (89,839,743 bytes,
SHA-256 `365f99a0edd0fb04eb2e844a55d2b07feacd23bb5a85a2ed2de09473e75e927b`),
`bd-all-net-1.0.83-release.apk` (89,829,783 bytes,
SHA-256 `973d24646e5ffac112b8897be1be2d4c45fdb596a6896a2d6eca43ba7e06c548`),
`bd-all-net-1.0.82-release.apk` (89,827,315 bytes,
SHA-256 `63d30fdd5c3ccba0b06599bacb1f9ee2a7377d212efd89620b62366cc396827d`),
`bd-all-net-1.0.81-release.apk` (89,826,271 bytes,
SHA-256 `69a574f2d97def4fca84d3a6264681b1866253812701963f319a4bf8f55c0582`),
`bd-all-net-1.0.80-release.apk` (89,819,883 bytes,
SHA-256 `2dd34115957c0f63dd850cbe41dfdc960591009bf1adc084f7368752fa0aafda`),
`bd-all-net-1.0.79-release.apk`, `bd-all-net-1.0.78-release.apk`, `bd-all-net-1.0.77-release.apk`, `bd-all-net-v1.0.76-release.apk`, `bd-all-net-v1.0.75-release.apk`,
`bd-all-net-v1.0.73-release.apk`, `bd-all-net-1.0.72-release.apk`, `bd-all-net-v1.0.71-release.apk`, `bd-all-net-v1.0.70-release.apk`, `bd-all-net-v1.0.69-release.apk`, `bd-all-net-v1.0.68-release.apk`, `bd-all-net-v1.0.67-release.apk`, `bd-all-net-v1.0.66-release.apk`, `bd-all-net-v1.0.65-release.apk`, `bd-all-net-v1.0.64-release.apk`, `bd-all-net-v1.0.63-release.apk`,
`bd-all-net-v1.0.62-release.apk`,
`bd-all-net-v1.0.61-release.apk`, `bd-all-net-v1.0.60-release.apk`,
`bd-all-net-v1.0.59-release.apk`, `bd-all-net-v1.0.58-release.apk`,
`bd-all-net-v1.0.57-release.apk`, `bd-all-net-v1.0.56-release.apk`,
`bd-all-net-v1.0.55-release.apk`, `bd-all-net-v1.0.53-release.apk` and older
are kept.

Android support: minSdk 28 (Android 9), compileSdk 35 and targetSdk 35
(latest stable platform available in the installed Android SDK). The generated
APK is a universal APK containing both armeabi-v7a (32-bit ARM) and arm64-v8a
(64-bit ARM) native libraries.

v1.0.90 VLESS/tunnel DNS resilience release:
- Fixed tunnel DNS lookups stalling until the whole verification deadline when
  a preferred resolver was dead or slow on port 53. `DnsForwarder.resolve`
  now gives every attempt its own deadline slice: healthy port-53 resolvers
  share the port-53 phase while a reserve is kept for fallback, cooled-down
  resolvers cannot starve later candidates, and once a tunneled DoH endpoint
  succeeds it is preferred (~10 min) without re-paying port-53 timeouts.
- Added tunnel-only DNS-over-HTTPS (`DnsOverHttps.kt`): RFC 8484 POST over
  port 443 to `cloudflare-dns.com` / `dns.google` through the existing
  connector/`Duplex` (SNI + hostname verification, HTTP content-length and
  chunked parsing, per-attempt deadline with duplex close). No direct or local
  DNS path is used, and responses are validated (QR/ID/RCODE/cache) before use.
- Smart DNS / benchmark resolver candidates now skip private/LAN/loopback/
  link-local/CGNAT/IPv6-ULA addresses that Xray freedom cannot reach through
  the tunnel; `probe` no longer launches the Smart DNS benchmark, removing
  verification-time contention.
- Preserved real DNS verification (`probe` QR=1/NOERROR/ancount>0), identical-
  query coalescing/cache, SlowDNS RX/VX/FT/AUTO/HC, DNSTT, VLESS/VMess/Trojan/
  SSH, UI, package identity and signing.
- Verification: host-JVM VlessDnsFixHarness 10/0 (real DoH TLS+HTTP to both
  endpoints, dead-primary failover, port-53 fail -> DoH fallback over 443,
  DoH preference, hanging DoH deadline, private-resolver filtering) plus all
  existing JVM regressions PASS (VlessDns 75/0, DnsBehavior 14/0, DnsLock 6/0,
  DnsTimeout 4/0, Tun2Socks 24/0, TcpDeep 26/0, Protocol 43/0, Phase4 31/0,
  Phase7 12/0, ClipboardJsonImport 21/0, ReconnectPolicy 51/0, Bench/Phase6
  rc=0); Gradle compileReleaseKotlin/lintRelease/testReleaseUnitTest/
  assembleRelease PASS; APK versionCode 91 / versionName 1.0.90, v2 cert
  unchanged. Real-device/ADB and live VPS port-53/DoH testing NOT TESTED
  (no device or VPS access); on-device behaviour is not claimed.

v1.0.89 SlowDNS HC KCP ACKNoDelay + adaptive poll pipeline release:
- Rebuilt the separate HTTP Custom HC tunnel client (`libhcslowdns.so`) for
  arm64-v8a and armeabi-v7a from the clean-room `dnstt-hc` Go source with
  verified client-only KCP/DNS transport tuning: `-kcp-acknodelay` now
  defaults true (flush ACKs immediately, wire-compatible), KCP receive
  window default raised 256 -> 1024 packets (send window remains 3072),
  `-poll-limit` default 16 -> 32 and new `-poll-boost` default 2 (extra
  empty poll tokens queued per received response, standard dnstt polling
  protocol). Existing `-kcp-snd`, `-kcp-rcv`, `-poll-limit`, `-poll-boost`,
  `-kcp-nodelay/-interval/-fastresend`, `-type`, `-mtu`, `-hc` overrides are
  preserved; `libdnstt.so` (standard SlowDNS), Xray/VLESS/VMess/Trojan/SSH,
  SlowDNS AUTO/FT/RX/VX/TXT/NULL, DNS/profiles/import-export/UI and
  auto-reconnect are unchanged.
- Source study of HTTP Custom v8.1.22 `libaio.so` recovered
  `configureClientKCP` (`StreamMode`, `SetNoDelay(1,20,2,1)`,
  `SetACKNoDelay(true)`, `SetWriteDelay(false)`, `SetWindowSize`,
  `SetMtu`) and automatic session/calibration/resolver-pool symbols. Only
  wire-compatible, offline-measurable client mechanisms were adopted; no
  HTTP Custom binary/code was copied, and multi-session bonding/calibration
  was not added (single-session HC client, unverified without device/server).
- Host-only A/B benchmarks (loopback + deterministic UDP delay/jitter/loss
  proxy, TXT/NULL/FT/RX/VX) with the rebuilt client defaults vs previous
  defaults: 30 ms WAN emulation 2 MiB DL median 845 -> 2396 KB/s (2.8x);
  40 ms + 0.5% loss 1 MiB DL 259 -> 771 KB/s (3.0x), 9 rounds, ping ~98 ms
  unchanged, client CPU lower, RSS ~12 MB; 2-session loss aggregate 377 ->
  1084 KB/s; sustained 8 MiB DL/2 MiB UL 1.90 MB/s DL / 310 KB/s UL with no
  timeouts; all five record types improved ~2.1-2.7x at 0.5% loss. These
  are host/emulated-path measurements, NOT HTTP Custom or on-device results.
- Verification: Go tests PASS; rebuilt arm64 `libhcslowdns.so` SHA-256
  `eaec06594c921228ad8dfc5720b0e8748cbccc5e3a48d2b13caa65d2141143a7`,
  armeabi-v7a `2011431afdbf7c03f1058965f16bafce9d0dbf8e95ef87d24f9d13d531bf1cc5`;
  default-flag smoke all 5 types PASS; host-JVM regressions all PASS
  (Tun2Socks 24/0, TcpDeep 26/0, DnsBehavior 14/0, DnsLock 6/0, DnsTimeout
  4/0, Phase4 31/0, Protocol 43/0, Phase7 12/0, VlessDns 75/0,
  ClipboardJsonImport 21/0, ReconnectPolicy 51/0, Bench rc=0, Phase6 rc=0);
  compileReleaseKotlin/lintRelease/testReleaseUnitTest/assembleRelease PASS;
  signed APK v2 certificate unchanged. Real-device/ADB and live server
  testing NOT TESTED (no device/VPS access); no on-device speed claim.

v1.0.88 DNS identical-query coalescing + clipboard JSON VLESS import release:
- Clipboard paste now accepts standalone JSON object/array payloads (for
  example `.vdns` / V2Ray outbound JSON copied from a client) by routing
  pasted `{`/`[` text through the existing `VdnsImporter`, alongside raw
  `vless://`/`vmess://`/account-card links. Server hint text updated; all
  existing link/account-card parsing is unchanged.
- Concurrent identical DNS queries arriving at the TUN `DnsForwarder` (same
  exact wire question after the transaction ID, including QNAME case and
  EDNS options) now share one upstream resolver lookup while each client
  still receives its own transaction ID and answer copy. Differently-cased
  QNAMEs and different QTYPEs stay separate (0x20/EDNS safe); transient
  truncated/uncached responses still re-query later; `close()` wakes waiters
  and drops late answers. On a miss the already-built cache key is reused
  instead of re-parsing the question.
- Phase 7 source study of HTTP Custom v8.1.22 (native Xray-core
  v1.260327.1 + integrated multi-session/calibrated SlowDNS) found no
  additional compatible verified change beyond BD's existing Phase 1-6
  tunables; Xray sockopt/TLS/WS/mux, SlowDNS HC KCP/window flags, and the
  single-session HC client were preserved unchanged.
- Verification: new `Phase7Harness` 12/0 PASS; host-JVM benchmark 32
  identical concurrent queries 32->1 upstream lookups and ~1.65 s -> ~55 ms
  (3 rounds); existing harnesses all PASS (Tun2Socks 24/0, TcpDeep 26/0,
  DnsBehavior 14/0, DnsLock 6/0, DnsTimeout 4/0, Phase4 31/0, Protocol
  43/0, VlessDns 75/0, ClipboardJsonImport 21/0, ReconnectPolicy 51/0,
  Bench rc=0, Phase6 rc=0); compile/lint/test/assembleRelease PASS; signed
  APK v2 certificate unchanged. Real-device/ADB and live server testing
  NOT TESTED (no device/VPS access); no on-device speed claim.

v1.0.87 VLESS `.vdns` nested TLS/WS import + DNS-path verification release:
- `.vdns`/JSON import now accepts nested V2Ray/Xray outbounds JSON as well as
  flat profiles: `outbounds[].protocol`, `settings.vnext[].address/port/users`
  (or Trojan `servers`), `streamSettings.network/security`,
  `tlsSettings.serverName/fingerprint/alpn/allowInsecure` (ALPN array or
  string) and `wsSettings.path/headers.Host` (plus `host`). Unsupported
  outbounds such as `freedom`/`blackhole` are skipped; flat import and
  validation remain unchanged. Missing fingerprint stays blank and is omitted
  from Xray config (never defaulted to `chrome`); imported WS Host is kept
  explicitly and falls back to SNI when absent.
- Multiplex is now OFF by default for every profile (including legacy
  profiles without the field and imported nested configs); it is emitted only
  when explicitly enabled. Allow Insecure remains OFF by default.
- Initial and periodic tunnel verification now also requires a real DNS A
  lookup through the active TUN DnsForwarder resolver path (same failover as
  TUN UDP/53), so an HTTP probe passing via Xray's remote hostname resolution
  can no longer show a false CONNECTED state when DNS fails. Existing healthy
  tunnel verification interval and auto-reconnect thresholds are unchanged.
- Verification: `VlessDnsHarness` 75/0 PASS, existing host harnesses 148/0 +
  ReconnectPolicyHarness 51/0 + BenchHarness rc=0 + Phase6Harness rc=0,
  compileReleaseKotlin/lintRelease/testReleaseUnitTest/assembleRelease PASS,
  signed APK v2 signature certificate unchanged. Real-device/ADB and live VPS
  testing remain NOT TESTED (no device/VPS access).

v1.0.86 latest-release metadata fix (2026-12-29, no app code/APK change):
- Root cause of "published v1.0.86 but app reports v1.0.85": the v1.0.86
  release was published non-draft/non-prerelease, and its attached
  `latest.json` was correct (versionName 1.0.86, versionCode 87, APK URL,
  SHA-256 f39d2eb3…), but GitHub's `/releases/latest` pointer still resolved
  to v1.0.85 because `make_latest=true` was sent in the same PATCH that left
  draft state. The updater's manifest URL
  (`releases/latest/download/latest.json`) and API fallback both follow that
  pointer, so they returned the v1.0.85 manifest.
- Fixed metadata: v1.0.86 release (id 502131313) explicitly PATCHed with
  `make_latest=true`; `/releases/latest` now resolves to v1.0.86 and
  `releases/latest/download/latest.json` serves versionName 1.0.86 /
  versionCode 87 / SHA-256 `f39d2eb3aa5983d643bca94af65291b1f0947845ec71ad950c46c623aade2597`.
- Prevention: `.github/workflows/release.yml` now marks `make_latest=true` in
  a separate PATCH after publishing, verifies `/releases/latest` points at the
  new tag, and runs new `tools/verify-latest-release.py` (checks latest tag,
  attached manifest/APK size+SHA-256 digest/URL, schema and versionCode).
  Local stale generated `release-assets/latest.json` was refreshed from
  `dist/latest.json`. No app code, protocols, TLS options, auto-reconnect,
  signing identity or package name changed.

v1.0.86 VLESS/VMess advanced TLS options release:
- Server Add/Edit now exposes TLS Fingerprint (uTLS), ALPN, TLS SNI,
  WebSocket Host, Allow Insecure and Multiplexing for VLESS and VMess.
  Fingerprint choices include `none`, `chrome`, `firefox`, `safari`, `ios`,
  `android`, `edge`, `360`, `qq`, `random` and `randomized`; ALPN choices are
  `http/1.1`, `h2` and `h2,http/1.1`. Allow Insecure defaults OFF.
  Multiplexing defaults OFF for newly created/imported profiles.
- Runtime Xray configuration applies `tlsSettings.fingerprint` (omitted for
  blank/`none`), ordered `tlsSettings.alpn`, `tlsSettings.allowInsecure` when
  enabled, and emits `settings.multiplex.maxInnerConns=8` only when multiplex
  is ON for VLESS/VMess.
- Backward compatibility: profiles saved before v1.0.86 keep the legacy
  behavior (multiplex ON unless auto-disabled for that server, and
  `alpn=["http/1.1"]` only for WebSocket TLS); the explicit field is omitted
  from their JSON until edited. SNI/WS Host and all other protocols, SlowDNS,
  DNS, TUN/Tun2Socks, auto-reconnect and speed settings are unchanged.
- `vless://`, `vmess://` and `.vdns`/JSON imports persist `fp`/`tlsFingerprint`,
  `alpn`, `allowInsecure` and `multiplex`; unsupported fingerprints/ALPN are
  rejected clearly, and profile/export identity keys include the new
  connection fields.
- Verification: compileReleaseKotlin PASS, lintRelease 0 errors / 24 existing
  warnings, `VlessVmessTlsHarness` 51/0 PASS, existing host harnesses 148/0 +
  ReconnectPolicyHarness 51/0 + Phase6Harness rc=0, signed APK v2 signature
  certificate unchanged. Real-device/ADB and live VPS runtime testing remain
  NOT TESTED (no device/VPS access); no speed improvement is claimed.

v1.0.85 background auto-reconnect release:
- Unexpected-disconnect self-recovery for VLESS and SlowDNS without relying
  on the Home screen, Activity resume or UI callbacks. The existing VPN
  foreground service persists user intent (`VpnSessionStore`), returns
  `START_STICKY` for connect sessions and restores only when the user still
  wants the VPN on — a manual disconnect/notification Stop/system revoke
  clears intent synchronously and is never auto-reconnected.
- Verifier checks TUN/Xray/SlowDNS structural health every second; network
  changes trigger a fast probe with a short debounce; full network loss shows
  an honest waiting-for-network state without burning reconnect attempts and
  resumes immediately when connectivity returns.
- Adaptive retry policy (`ReconnectPolicy`): immediate first retry, then
  1/2/4/8/16/32/60 s backoff, max 8 attempts per failure streak, reset only
  after real connectivity verification. Duplicate attempts and service
  restart races are guarded by generation/attempt flags. Readiness is still
  proven by real through-tunnel HTTP/TCP probes before showing CONNECTED.
- A bounded partial wake lock (10 min timeout, non-reference-counted) is held
  only during recovery and released on verified connect, manual disconnect,
  give-up or service destroy.
- UI/notification/logs show RECONNECTING with attempt count, retry delay or
  waiting-for-network state; logs show real failure reasons and
  `Successfully Connected ✅` only after verification. No MTU/TCP-buffer/DNS
  setting or protocol behaviour was changed.
- Added host-JVM `ReconnectPolicyHarness` (51 checks: backoff, thresholds,
  duplicate/manual guards, sticky restore, wake-lock/UI/manifest static
  Android 9–17 checks). Existing host harnesses 148/0 and Phase6Harness rc=0;
  compileReleaseKotlin and lintRelease 0 errors / 24 existing warnings.
- Verified on host only (no ADB/device): real-device background/locked-screen
  and network-switch behaviour, and OEM-specific FGS/process killing, still
  require on-device testing.

v1.0.84 update-checker fix release:
- Root cause of the reported "GitHub API rate limit exceeded (HTTP 403)"
  and stale v1.0.82 display: the updater called the unauthenticated GitHub
  REST `releases/latest` API on every app start/resume and on every manual
  Check for Updates tap, exhausting the 60 req/hour/IP limit; once limited
  all checks failed.
- Fix: `UpdateManager` now uses the repository's published `latest.json`
  manifest (`UPDATE_MANIFEST_URL`,
  `https://github.com/rasel0244/bd-all-net/releases/latest/download/latest.json`)
  as the primary metadata source (no API call/rate limit), with the GitHub
  `releases/latest` API + attached manifest only as a fallback.
- Handles HTTP 403 (rate-limit and general), 404, 429, 5xx, timeouts and
  network errors with clear messages; never reports "up to date" when the
  check fails. Compares versionCode (authoritative) and numeric versionName
  (`UpdateVersion`); shows installed and latest available versions separately
  in Settings; brief metadata cache (10 min background, 30 s manual) avoids
  excessive requests; APK download URL and SHA-256 still come from verified
  release metadata and the existing download/signature/install flow is
  unchanged.
- Verified: compileReleaseKotlin, lintRelease (0 errors/24 warnings),
  `UpdateVersionHarness` 12/0, live primary/fallback metadata checks 11/0,
  existing host-JVM regression harnesses 148/0 + Phase6Harness, live primary
  latest.json resolves v1.0.83 (versionCode 84) from v1.0.82/v1.0.83;
  APK v2 signature certificate unchanged `acfc3a7c…62d7d`; package
  `com.bdallnet.vpn`, versionCode 85 / versionName 1.0.84, universal
  arm64-v8a + armeabi-v7a. Real-device runtime/install testing remains
  NOT VERIFIED (no ADB/VPS access).

v1.0.83 final optimized release:
- Integrates all verified Phase 1–6 optimizations: Phase 4 TUN/DNS work,
  Phase 6 sustained-throughput changes (`Tun2Socks` adaptive send allowance
  256 KiB initial ramp to `MAX_IN_FLIGHT` on ACK progress, reduced `writeLock`
  scope with per-thread packet assembly, bounded full-MSS receive segment
  reuse and 1 MiB queue/backpressure preservation, and `SlowDnsBenchmark`
  5-second sustained download sampling). Preserves VLESS WS TLS/NonTLS,
  SlowDNS RX/VX/FT/AUTO/HC, VMess, DNSTT, Trojan, DNS, MTU, UI, import/export,
  locked configs and app settings; no protocol behavior changes, no
  speculative TCP/MTU/timeout tuning, no mux default change. `lintRelease`
  0 errors/24 warnings; existing host-JVM regression harnesses 148/0 plus
  `Phase6Harness` (host JVM only); APK v2 signature unchanged certificate
  `acfc3a7c…62d7d`; package `com.bdallnet.vpn`, versionCode 84 /
  versionName 1.0.83, universal arm64-v8a + armeabi-v7a verified.
  Real-device sustained VLESS/SlowDNS benchmarks and VPS telemetry remain
  NOT VERIFIED (no ADB/VPS access); no real-world speed gain is claimed.

v1.0.82 performance optimization release:
- Integrates all v1.0.80 and v1.0.81 stability/DNS fixes plus the Phase 4
  working-tree optimizations; no protocol, UI, configuration, import/export,
  data, package (`com.bdallnet.vpn`) or signing-identity changes.
  - `Tun2Socks`: received segments check receive-queue capacity before
    allocating/copying; in-order delivery avoids a duplicate copy; OOO path
    performs one boxed-key lookup/insert and still keeps the 128-entry /
    256 KiB bounds; data+FIN segments are coalesced into one state update and
    ACK; the 200 ms retransmit timer skips idle sessions while preserving
    authoritative RTO/backoff/head-only/retry semantics; receive/OOO/FIN state
    remains locked with retry on queue drain.
  - `DnsForwarder`: cache lookups build the normalized key directly from the
    wire question without Question/label-list allocations; miss parsing uses a
    single `StringBuilder`; expired cache eviction is in-place; resolver
    `send` builds one framed packet directly without copying the query twice;
    forwarder/connect pools keep a reusable core thread with timeout; bounded
    resolver connect/failover, per-server connect serialization and shutdown
    cleanup from v1.0.80/v1.0.81 are preserved.
- Host-JVM microbenchmarks showed reduced DNS cache-hit allocation
  (~574 → ~208 B/op) and OOO/DNS-send allocation reductions; these are host-JVM
  measurements only, not Android device speed claims. JVM harnesses: existing
  regression checks 117/0 plus targeted Phase4Harness 31/0; Kotlin compile,
  lintRelease (0 errors), `git diff --check`, APK v2 signature (unchanged
  certificate `acfc3a7c…62d7d`), package `com.bdallnet.vpn`, versionCode 83 /
  versionName 1.0.82 and universal arm64-v8a + armeabi-v7a libs verified.
  Real-device sustained VLESS/SlowDNS benchmarks, handoff and VPS telemetry
  remain NOT VERIFIED (no adb device or authorized VPS session).

v1.0.81 stability/performance release:
- Preserves every prior optimization and protocol/UI/config behavior. Adds
  the already-verified working-tree fixes on top of v1.0.80:
  - `DnsForwarder` now bounds every resolver connect/handshake with the
    caller's connect budget on a dedicated daemon connect pool, closes any
    late connection created after timeout or shutdown, and keeps the
    per-server connection serialization from v1.0.80. A dead or slow resolver
    candidate can no longer hold a DNS worker past its query deadline and
    block failover to the next candidate.
  - `Tun2Socks` receive path correctness fixes: serialize out-of-order map /
    `rcvNxt` / FIN state between the TUN reader and transmit pump, retry a
    rejected out-of-order segment once receive queue space drains, preserve
    early-FIN ordering so data before FIN is delivered, keep `queuedBytes`
    accounting accurate, and reset retransmit timer progress only after real
    forward progress. These improve reliability of VLESS WS (NonTLS 80 /
    TLS 443) and SlowDNS HC (RX/VX/FT) sustained transfers without changing
    MTU, window/buffer constants, mux/sockopt settings, DNS selection, server
    endpoints, credentials, UI or data format.
- No additional speculative tuning was applied: the advanced network audit
  found no further safe, evidence-supported source change. JVM harnesses
  verified the TUN/TCP RX cases (24/0) and DNS bounded-connect/failover cases
  (4/0) plus DNS lock regression (6/0); `compileReleaseKotlin`,
  `lintRelease`, `git diff --check` and signed universal APK verification
  (package `com.bdallnet.vpn`, versionCode 82 / versionName 1.0.81,
  arm64-v8a + armeabi-v7a, APK Signature Scheme v2 with the unchanged signer
  certificate `acfc3a7c…62d7d`) PASS. Real-device sustained VLESS/SlowDNS
  benchmarks, Wi-Fi/mobile handoff and VPS telemetry remain NOT VERIFIED
  (no adb device or authorized VPS session in this environment).

v1.0.80 DNS forwarder connect-lock fix:
- `DnsForwarder` no longer holds a single global lock across the blocking
  resolver connect/handshake. Previously one slow or unreachable resolver
  stalled DNS connection setup for every other resolver and every concurrent
  lookup behind it; a query to a healthy resolver waited for the dead
  resolver's full connect timeout before it could even start.
- Connection setup is now serialized per resolver server address, so concurrent
  lookups to different resolvers connect in parallel while duplicate
  connections to the same resolver are still prevented. `close()` is checked
  before and after the blocking connect so a connection created during
  shutdown is closed instead of leaking.
- DNS caching, Smart Auto DNS benchmark/ranking, failover, cooldowns, DNS-over-
  TCP framing, protocols, servers, credentials, SlowDNS endpoint/host/
  nameserver/public key/MTU, UI and data format are unchanged.

v1.0.79 encrypted `.bd` import filename fix:
- The Import Config dialog now displays the selected backup's original filename
  instead of provider-generated cache IDs such as `5_6165870889976997178.bd`
  (Telegram-style `<dc>_<documentId>.bd`).
- `ContentResolver` still queries `OpenableColumns.DISPLAY_NAME` first (with a
  null-projection retry for custom providers and safe URI fallback). Generated
  numeric/hex, UUID and temp/cache names are detected and never shown.
- Original filenames are preserved exactly across spaces, Bangla text, emoji,
  brackets and special characters, and restored from the authenticated
  encrypted metadata during import. A local fingerprint map remembers exact
  original names for exported/imported `.bd` files; for generated provider
  names the dialog recovers the embedded name using the device-local saved
  export password before password entry when available.
- AES-256-GCM/PBKDF2, password verification, Hardware ID validation, `.bd`
  format, backup files, existing UI styling and unrelated app functionality
  are unchanged. A generated-name backup from another device with an unknown
  password cannot be decrypted before password entry; the dialog shows neutral
  `backup.bd` instead of the generated ID, then restores the embedded original
  filename after successful import.

v1.0.78 stability fixes:
- `BdVpnService` no longer forces an HC AUTO SlowDNS reconnect 20 seconds
  after any underlying network/DNS callback while the tunnel is CONNECTED.
  The verifier still proves connectivity on network changes and reconnects
  only on real connectivity failures; HC mode re-benchmarking now happens on
  the next natural reconnect or verifier-triggered reconnect instead of
  interrupting healthy sustained transfers.
- `Tun2Socks` out-of-order reassembly now orders TCP sequence numbers with
  proper 32-bit wrap-around (0xFFFFFFFF → 0) during long sustained transfers.
- TCP timeout retransmission resends only the oldest unacknowledged segment
  per timer tick instead of every expired segment in one burst, avoiding
  synchronized retransmission storms on high-latency SlowDNS/VLESS paths.
- Cumulative ACK RTT sampling uses the newest covered non-retransmitted
  segment once per ACK, so stale queued segments no longer inflate srtt/RTO.
  No protocol, DNS selection, transport, server, credential, UI or data
  format was changed.

v1.0.77 update-system fix:
- In-app update check now queries the GitHub latest-release API
  (`https://api.github.com/repos/rasel0244/bd-all-net/releases/latest`), reads
  the actual APK asset `name`, `browser_download_url`, `size` and `digest`
  from the release asset list, and cross-checks them against the release's
  `latest.json` manifest; it never constructs or guesses an APK URL.
- GitHub HTTP 301/302/303/307/308 asset redirects are followed explicitly
  with HTTPS-only enforcement, and the downloaded APK must match the expected
  HTTP 2xx status, byte size, SHA-256 checksum, package name, versionCode,
  versionName and signing certificate before Android's installer is opened.
- The update status shows the available version/build, download progress and
  clear errors when the release, manifest or APK asset is unavailable.
  Existing Settings/update-popup UI, protocols, configurations, package name,
  app data and signing identity are preserved.
- Root cause of the v1.0.75 `Download server returned HTTP 404`: the release
  workflow replaced assets on the already-published v1.0.76 release by
  deleting the old APK before uploading the replacement. The live
  `latest.json` still advertised that APK URL while the asset was absent.
  The workflow now builds/uploads a new release as a draft and publishes only
  after every asset is verified, and refuses to delete or replace assets on an
  already-published release (a corrected build uses a new version/tag).
  Existing v1.0.75 installations can update now that the v1.0.76 assets are
  stable, and new builds use the hardened updater above.

v1.0.76 Smart Auto DNS:
- Adds `SmartDnsResolver` for ordinary tunnel DNS. It builds per-network
  candidates from the active non-VPN Android networks' DNS servers
  (SIM/carrier, Wi-Fi) plus Google, Cloudflare and Quad9 public resolvers,
  benchmarks them with genuine DNS-over-TCP queries through the active tunnel,
  ranks consistently reliable resolvers by measured median latency, and caches
  the per-network result (persistent cache with freshness/max-age limits).
- `DnsForwarder` prefers the selected Smart Auto DNS resolver, falls back
  through the ranked resolvers and existing public fallbacks, resets stale
  failure state when the underlying network changes, and benchmarks lazily in
  the background with bounded timeouts/cooldowns. No latency values are
  fabricated.
- Smart Auto DNS never modifies SlowDNS tunnel endpoints, server addresses,
  ports, public keys or server-side nameservers, and does not change Android
  global/Private DNS settings. The SlowDNS resolver display remains owned by
  `SlowDnsProbe`; non-SlowDNS profiles show the selected Smart Auto DNS
  address, group and measured median.
- All existing protocols, services, server configurations, credentials, UI,
  app data, package name and signing identity are preserved. No additional
  speed improvement is claimed from earlier benchmark experiments. Real-device
  verification on Android 9–17/ARM32/ARM64 has not been completed.

v1.0.75 locked backup import/export and card title fixes:
- Locked backups: `.bd` imports compute a SHA-256 fingerprint of the encrypted
  backup bytes and use a stable server-configuration identity excluding
  display/bookkeeping fields (`id`, name, remark, expiry, lock metadata,
  filename, fingerprint). Re-importing the same Password Only Lock or Hardware
  ID Lock backup is skipped; repeated same-server variants inside one backup
  or across separate backups are not duplicated, while genuinely different
  servers remain importable. Keyed in-flight guards prevent duplicate import
  callbacks/double taps. Existing profiles and data are never deleted or
  modified, and existing unlocked profiles do not block locked imports.
- Export deduplication: `.bd` export writes each unique stable server
  configuration once, keeping the first occurrence's original name, remark and
  exact expiry unchanged; expiry is never merged or extended, and `activeId`
  remaps to the kept representative. Locked profiles remain excluded.
- Locked server cards: locked cards display each profile's original stored
  profile name as the title, with the original `.bd` filename kept separately
  in the locked details dialog and delete confirmation; lock badge, expiry,
  status, styling and delete action are unchanged. Distinct server
  configurations are never merged.
- Daily Telegram join popup: opens once per local calendar day with the
  approved Bengali design and text, remembers the last shown date across
  restarts, resets on the next local day, opens
  `https://t.me/TrickbuzzRaselBD/254` from Join, and dismisses without blocking
  normal app usage.
- Includes v1.0.72 VLESS standard/ML-KEM/TLS compatibility and Export Config
  preferences. All existing VPN protocols, UI, settings, backup encryption,
  package name, signing identity and user data are preserved.

v1.0.73 locked backup duplicate detection and daily Telegram join popup:
- Locked backups: `.bd` imports now compute a SHA-256 fingerprint of the
  encrypted backup bytes. Re-importing the same Password Only Lock or
  Hardware ID Lock backup is skipped with an "Already Imported" notice;
  different backup contents remain importable even with the same filename,
  and existing profiles/data are never deleted or modified.
- Daily Telegram join popup: a premium clean Bengali popup opens once per
  local calendar day with the approved design and text, remembers the last
  shown date across restarts, resets on the next local day, opens
  `https://t.me/TrickbuzzRaselBD/254` from the Join button, and dismisses via
  "পরে করব" or close/back/outside tap without blocking normal app usage.
- Keeps v1.0.72 VLESS standard/ML-KEM/TLS compatibility and Export Config
  preferences; all existing VPN/protocol/server/backup features, package name,
  signing identity and user data are unchanged.

v1.0.72 VLESS compatibility and Export Config preferences:
- VLESS: standard `encryption=none` profiles now import, save and validate
  with or without TLS; server-supplied ML-KEM values (`mlkem768x25519plus…`)
  remain supported and are preserved verbatim. Xray security restrictions are
  not bypassed; configurations rejected by Xray remain unclaimed for VPN
  connectivity.
- Export Config: the latest backup filename and last successfully used
  security mode (Password Only Lock / Hardware ID Lock) are remembered in
  app-private preferences across app restarts and prefilled when the dialog
  opens. Preferences are saved only after a successful export (filename is
  also remembered once validated for review). Backup `.bd` format, encryption,
  password storage, Hardware ID binding and import compatibility are unchanged.

v1.0.71 connection-stability fixes:
- `Tun2Socks`: detect a peer TCP window stalled at zero for 60 s and reset
  the flow instead of silently dropping already-received bytes; fast
  retransmit after three duplicate ACKs; `closeNow()` wakes blocked
  `sendData()` waiters; removed nullable queue-peek warnings.
- `BdVpnService`: connect-timeout cancellation and worker interrupt now run on
  a daemon thread instead of the main thread.
- `Cancellation` / `SlowDnsProbe`: added `removeOnCancel()`; DNS probe UDP
  sockets and tunnel-check processes/sockets unregister their cancel callbacks
  in `finally`.
- `SlowDnsBenchmark`: HC RX/VX/FT benchmark cancellation stops native/IO
  resources asynchronously via `stopAsync()` and always removes the parent
  cancel callback.
- `Connectors`: `CancellableSocketFactory` tracks created sockets with one
  cancel callback, removes closed sockets, and fails fast after cancellation;
  `SshConnector` now closes SSH channels on a daemon pool instead of blocking
  callers on sshj's peer-close wait (up to the 15 s SSH connection timeout),
  preventing timer/DNS-worker stalls and slow teardown.
- `NativeCores`: `waitForTcpPort()` exits immediately on thread interrupt or
  cancellation instead of polling the full 15 s startup budget.
- All VPN protocols (VLESS, VMess, Trojan, SSH, standard SlowDNS and HC
  RX/VX/FT), native cores, server configurations, ports, profiles, credentials,
  UI, package name and signing identity are unchanged. Build, lint and
  ABI/signing verification passed; on-device stability/throughput benchmarking
  was not possible on the build host (no adb device transport), so no measured
  speed or stability improvement is claimed.

v1.0.70 data-path performance and accounting optimization:
- `Tun2Socks` now reuses a lock-guarded packet assembly buffer for TCP
  packets written to the TUN device instead of allocating a new byte array for
  every download packet/ACK/retransmit. IP and TCP checksum fields are cleared
  before recomputation and every header, option and payload byte is rewritten
  for the exact packet length; UDP/ICMP behavior and real TUN interface byte
  accounting are unchanged.
- Each TCP session now uses two threads instead of three: the connect thread
  opens the stream and continues as the receive pump, spawning only the upload
  pump. Close, reset, FIN, retransmit and teardown handling are preserved.
- `UsageRepository.addTraffic()` now accumulates TUN upload/download byte counts
  in lock-free atomic counters on the per-packet path; pending bytes are folded
  into monthly totals under the lock by `load`/`ensureCurrentMonth`/`publish`/
  `flush`, with month rollover enforced before draining and the existing 5 s
  ticker/teardown persistence kept. Real interface byte accounting and monthly
  reset behavior are preserved.
- All VPN protocols (VLESS, VMess, Trojan, SSH, standard SlowDNS and HC
  RX/VX/FT), native cores, server configurations, ports, profiles, credentials,
  UI, package name and signing identity are unchanged. Build, lint and
  ABI/signing verification passed; real-device speed benchmarking was not
  performed on the build host, so no speed figures are claimed.

v1.0.69 update announcement popup reliability fix:
- Fixed the v1.0.68 announcement popup not appearing. Detection now runs in
  a lifecycle-aware coroutine (STARTED) after onboarding/app startup, network
  work is on Dispatchers.IO, and UI state updates on the main thread. The
  latest manifest fetch handles GitHub’s 302 redirects to
  `release-assets.githubusercontent.com` explicitly with `no-cache`
  (bounded to 5 redirects, HTTPS only, same field validation).
- The handled versionCode is now persisted only after `UpdateAvailablePopup`
  actually composes/displays (and on dismissal), never during detection
  before display, so a failed fetch/UI path can no longer suppress the popup.
  A still-pending announcement survives activity recreation (`rememberSaveable`).
- Popup design, title, Join Channel and Update App behavior are unchanged;
  Update App still refreshes the published manifest on IO before opening the
  latest APK download URL. Existing Settings update flow, VPN code, cores,
  profiles, credentials and user data are untouched.

v1.0.68 professional GitHub Release update announcement popup:
- On app start (after the Telegram join onboarding), the app checks the
  published latest manifest at `releases/latest/download/latest.json`. Only a
  successfully published, non-draft, non-prerelease GitHub Release manifest is
  served there, so failed/draft/unpublished releases never trigger the popup.
- When the published `versionCode` is newer than the installed app, a Teal/
  White themed dialog appears with the title “🚀 New Update Available!”,
  the latest version/build, short release notes from the manifest, and two
  actions: **Join Channel** (existing official Telegram channel) and
  **Update App** (opens the latest published GitHub Release APK download).
  Update App refreshes the manifest first, so it always targets the newest
  published release APK; if that refresh fails it falls back to the validated
  APK URL from the popup’s manifest.
- Each versionCode is remembered in app-private SharedPreferences once its
  popup is shown/dismissed, so a version is announced only once; a later
  published versionCode is announced again. Closing/back/outside tap also
  dismisses the popup.
- Existing UI, VPN protocols, native cores, server profiles, credentials,
  user data and the Settings “Check for Updates” download/verify/install
  pipeline are unchanged. Native libraries arm64-v8a + armeabi-v7a remain
  byte-identical to v1.0.67. On-device runtime UI verification remains
  NOT TESTED (no adb/device transport from Termux).

v1.0.67 SlowDNS HC AUTO — genuine benchmark-based stable mode selection:
- New `SlowDnsBenchmark` measures each HC record mode (RX, VX, FT) with real
  traffic through the temporary HC tunnel for the selected profile:
  average download speed (real HTTP GET from speed.cloudflare.com), average
  upload speed (real HTTP POST), latency and jitter (repeated real HTTP
  requests) and loss (failed real tunnel HTTP operations / all attempts).
- The fastest stable mode is chosen from those measured values (weighted
  download/upload throughput with loss and latency penalties). No speed data
  is estimated; a mode is eligible only when both real download and upload
  transfers completed. If every mode fails to benchmark (for example the
  test endpoint is blocked on a network), the existing real tunnel-probe
  comparison is kept as fallback so working HC servers are never broken.
- Selection is persisted per profile + resolver + underlying network
  fingerprint (6 h TTL, revalidated with a real tunnel probe before reuse).
  Switching to a different mode requires a sustained, meaningful improvement
  (>=20% download gain, no upload/loss/latency/jitter regression) confirmed
  by a second full benchmark evaluation at least 10 minutes later. A failed
  active mode is replaced immediately. This prevents flapping and
  unnecessary reconnects.
- On a genuine underlying network change (Wi-Fi/mobile/DNS fingerprint
  change), AUTO HC profiles re-evaluate modes after a 20 s handoff debounce
  with a 90 s cooldown and coalesced reconnects; the new network fingerprint
  invalidates the previous saved benchmark.
- All VPN protocols, native cores, servers, configs, credentials, UI and
  user data are unchanged. Native libraries arm64-v8a + armeabi-v7a are
  byte-identical to v1.0.66. Live RX/VX/FT compatibility was verified
  against 51.79.140.12:53 on 2026-12-27 (all 200 OK, 0 failed operations);
  measured aggregate means — RX 133.2 KB/s down / 12.5 KB/s up, FT
  126.6 / 11.0, VX 112.4 / 10.4, idle ~139–149 ms, jitter ~50 ms, loss 0%.
  On-device Android runtime measurement remains NOT TESTED (no adb/device
  transport from Termux).

v1.0.66 performance pass — DNS failover/data-path corrections (all protocols):
- `DnsForwarder` (used by VLESS/VMess/Trojan/SSH/SlowDNS inside the VPN):
  fixed the RCODE extraction in `resolve()` (it read QDCOUNT's low nibble
  instead of the low 4 bits of the flags byte), so SERVFAIL/REFUSED replies
  now actually trigger failover to the next resolver instead of being
  returned/cached as if the resolver worked. SERVFAIL/REFUSED and failed
  resolver TCP connects now enter the existing 30 s cooldown, avoiding
  repeated full-timeout stalls on dead resolvers. New resolver connections
  are bounded by the per-candidate query budget (instead of the connector's
  15 s default) and the DNS-over-TCP query wait is capped by the remaining
  query deadline, so one blocked resolver cannot hold a DNS worker far past
  the lookup budget. The DNS-over-TCP length prefix and query are written in
  one buffered write instead of three per query. Cache/TTL semantics, the
  fallback list, resolver/type selection and all protocol configs are
  unchanged.
- `SlowDnsProbe` manual HC record types (RX/FT/VX/TXT/NULL): manual selection
  now uses the same measured 10 s + one-retry HC tunnel probe budget as HC
  AUTO instead of the old single 6.5 s attempt, matching the v1.0.48 live
  measurements (healthy HC starts up to 7.8 s on the degraded mobile path).
  Standard dnstt probing, resolver selection and AUTO comparison are
  unchanged.
- SlowDNS RX / VX / FT / HC data path, KCP windows, poll limit, MTU and Xray
  mux/tcpFastOpen were re-reviewed against the v1.0.48/v1.0.49 real-server
  measurements (no consistent gain from KCP/poll/MTU/mux/tcpFastOpen changes,
  degraded-link differences within noise); no native core, protocol mapping,
  server/port/credential, UI or profile data was changed. Native cores stay
  byte-identical to v1.0.65.
- Verification: `compileReleaseKotlin` PASS; full release build + signer +
  badging + on-device checks recorded in the release evidence. Real
  on-device Android 9–17 install/runtime and field throughput measurements
  remain NOT TESTED / BLOCKED from Termux (no adb/device transport); no speed
  or ping numbers are claimed. Backup before edit:
  `bd-all-net-backups/v1066-performance-20261227-20261227T110628Z/`; rollback
  to the previous published release `v1.0.65` if any field issue is reported.

v1.0.65 connectivity stability completion (all protocols):
- Connectivity checks (`ConnectivityChecker`) keep Google generate_204
  (`connectivitycheck.gstatic.com/generate_204`) as the primary endpoint and
  Cloudflare generate_204 (`cp.cloudflare.com/generate_204`) as the immediate
  fallback; secondary endpoints only run after that pair fails.
- Genuine tunnel disconnect detection now also checks the real native client
  processes: `XrayRunner.isAlive()` and `DnsttRunner.isAlive()` are verified
  together with both `Tun2Socks` TUN reader/timer threads. If Xray, the
  SlowDNS/HC client, or the TUN data path actually stops while connected, the
  tunnel is marked OFFLINE and automatically reconnected immediately (up to
  the existing bounded retry limit).
- Failed internet probes alone still do not trigger a reconnect: the existing
  3-consecutive-failure + 30 s grace period is retained, and the last genuine
  ONLINE state/metrics stay visible during the grace period, preventing false
  offline flashes and unnecessary reconnects on temporary handoffs.
- No UI, server settings, profile fields, native cores, protocol mappings or
  user data changed; all v1.0.64 optimizations preserved. Lint `0` errors;
  `apksigner` v2 PASS with the same signer `acfc3a7c…62d7d`; `aapt2` reports
  versionCode 66 / versionName 1.0.65, minSdk 28 / targetSdk 35, native-code
  `arm64-v8a` `armeabi-v7a`. Real on-device validation on Android 9–17 remains
  NOT TESTED / BLOCKED from Termux. Backup before edit:
  `bd-all-net-backups/v1065-connectivity-stability-20261227T043005Z/`; rollback
  to the previous published release `v1.0.64` if any field issue is reported.

v1.0.64 network performance and stability optimizations (all protocols):
- DNS data path (`DnsForwarder`, used by VLESS/VMess/Trojan/SSH/SlowDNS):
  recently failed/timed-out DNS resolvers are now deprioritised for 30 s and
  the last resolver that actually answered is preferred, so every lookup no
  longer pays the full timeout of a blocked primary resolver before falling
  back. Cooled-down resolvers are retried after the cooldown and remain
  last-resort candidates, so a cooldown can never cause a hard DNS failure.
  Cached answers still honour the real TTL (capped at 300 s).
- TCP data path (`Tun2Socks`, used by all protocols): TCP options are parsed
  only for new SYN sessions instead of every data packet (removes per-packet
  allocation from the hot path); the TUN download counter runs outside the TUN
  write lock; idle app TCP sessions are kept for 10 minutes instead of 3
  minutes so long-lived messaging/SSH/WebSocket flows are not reset during
  quiet periods on a healthy tunnel.
- SSH transport (`Connectors`): direct/SSH sockets enable `TCP_NODELAY` and
  keep-alive for lower small-packet latency and dead-peer detection. No
  server address, port, protocol, key, credential or profile data changed.
- Usage persistence (`UsageRepository`/`BdVpnService`): the speed ticker still
  refreshes live totals every second, while synchronous disk commits happen
  every 5 s and on every teardown/failure/destroy path, cutting persistent
  background I/O by 5x. Month rollover handling is unchanged.
- No UI, server settings, profile fields, native cores, protocol mappings or
  user data changed. Lint `0` errors; `apksigner` v2 PASS with the same signer
  `acfc3a7c…62d7d`; `aapt2` reports versionCode 65 / versionName 1.0.64,
  minSdk 28 / targetSdk 35, native-code `arm64-v8a` `armeabi-v7a`. Real
  on-device throughput/latency validation on Android 9–17 remains NOT TESTED /
  BLOCKED from Termux (no adb/device transport). Backup before edit:
  `bd-all-net-backups/v1064-network-optimizations-20261227T041317Z/`; rollback
  to the previous published release `v1.0.63` if any field issue is reported.

v1.0.63 universal 32-bit + 64-bit ARM compatibility:
- `app/build.gradle.kts` `abiFilters` now packages both `armeabi-v7a` and
  `arm64-v8a`; existing `arm64-v8a` native cores are byte-identical (SHA-256
  unchanged). Added `app/src/main/jniLibs/armeabi-v7a/` with 32-bit ARM
  `libxray.so` (Xray 26.12.22 linux arm32-v7a static build, SHA-256
  `097d2bec…da2e6a`), `libdnstt.so` and `libhcslowdns.so` (built from the HC
  dnstt source for linux/arm GOARM=7 static, 8,781,984 bytes, SHA-256
  `cf3f587b…ec558e`). All arm32 ELF32 ARM, static with no NEEDED libs and
  0x10000 segment alignment; arm64/arm32 ELF max page alignment is >=0x4000
  (16 KB compatible).
- Removed the misleading hardcoded `(arm64-v8a)` suffix from missing-core
  error messages and updated ABI comments in `NativeCores.kt`,
  `XrayRunner.kt`, `DnsttRunner.kt`. `NativeCores` still resolves from
  `applicationInfo.nativeLibraryDir`, so Android extracts and launches the
  matching ABI on 32-bit and 64-bit devices.
- APK verified universal: `aapt2 dump badging` reports
  `native-code: 'arm64-v8a' 'armeabi-v7a'`, minSdk 28, targetSdk 35,
  versionCode 64 / versionName 1.0.63, package `com.bdallnet.vpn`; v2
  signature PASS with the same signer certificate (`acfc3a7c…62d7d`); both
  ABI sets contain `libxray.so`, `libdnstt.so`, `libhcslowdns.so` and
  `libandroidx.graphics.path.so`. Extracted arm32 Xray prints its version and
  arm32 dnstt accepts `-hc`/`-type`/`-mtu`; 32-bit binaries were executed
  successfully under this Android ARMv8 kernel's 32-bit compatibility mode.
- VPN protocols, connection logic, app data, package name, signing identity,
  minSdk 28 and all UI unchanged. Device installation on real Android 9–17
  (32-bit and 64-bit) NOT TESTED / BLOCKED from Termux (no adb/device).
- Backup before edit: `bd-all-net-backups/v1063-universal-abis-20261227T031512Z/`.

v1.0.62 connection popup gradient styling:
- Updated only `ConnectedSuccessPopup` in `AppRoot.kt`: rounded pill now uses
  the CONNECTED button's green-to-teal gradient (`#3AD9AC -> #16B889 ->
  #0A8F69`), white checkmark icon, bold white "Successfully Connected" text,
  subtle green radial glow and colored soft shadow. No emoji text or extra
  content.
- Existing bottom-to-top slide-in, exact 2-second hold, smooth slide-down
  exit, position and once-per-connection trigger unchanged. VPN logic,
  connection behavior and all other UI unchanged.
- Build PASS, lintRelease 0 errors. Device visual check NOT TESTED / BLOCKED
  from Termux (no adb/device transport).
- Backup before edit: `bd-all-net-backups/v1062-connected-popup-gradient-20261227T025645Z/`.

v1.0.61 connection success popup:
- Replaced the old center "Enjoy 😎" dialog with a clean rounded bottom-center
  popup showing only `✅ Successfully Connected` in the existing BD All Net
  white/teal/green theme; no Ping, server details, OK button or extra text.
- Slides smoothly upward from the bottom of the screen (`AnimatedVisibility`
  with `slideInVertically` + fade), holds fully visible for exactly 2 seconds,
  then slides downward and disappears. Shown once when the VPN phase reaches
  CONNECTED, only after connection is fully established.
- Only `AppRoot.kt` changed; VPN protocols, connection logic, all other UI,
  fields and data preserved. Build PASS, lintRelease 0 errors. Device visual
  check NOT TESTED / BLOCKED from Termux (no adb/device transport).
- Backup before edit: `bd-all-net-backups/v1061-connected-popup-20261227T023036Z/`.

v1.0.60 Add/Edit Server dialog input fixes:
- Only Add/Edit Server dialog input fields changed in app code
  (`ServersScreen.kt`); all server fields, validation messages, save
  functionality, UI design, stored profiles/data and other screens are
  unchanged.
- Numeric inputs now keep their exact typed text in local state: the
  “Valid for (days, optional)” field displays and saves `7` as `7` (no
  timestamp truncation to `6`), Port/Alter ID/MTU clearing no longer snaps
  back, and values are parsed/validated at save. Existing expiry timestamps
  are preserved when the days field is untouched; reopening shows the same
  day count.
- Text fields no longer transform/trim/filter the value on every keystroke.
  Existing text stays fully visible (long values wrap up to 6 lines), can be
  selected, cleared, edited and deleted normally; server/username/SNI/WS
  fields are trimmed and Public Key colons/spaces stripped only when saving
  (validation accepts the same cleaned key as before).
- Inputs use `TextFieldValue` to preserve cursor position and selection
  through Select All, Backspace, copy/paste and text replacement.
- Added explicit IME Done action with focus clear, readable Ink text color,
  teal cursor and selection handles, full focused/unfocused/error/disabled
  label/border/container colors in the editor, and standard floating
  labels without overlap.
- Build PASS, lintRelease 0 errors, `apksigner` v2 PASS (same signer
  `acfc3a7c…62d7d`), `aapt2` minSdk 28 / targetSdk 35 / versionCode 61 /
  versionName 1.0.60 PASS. On-device input/visual validation on Android 9–17
  is NOT TESTED / BLOCKED from Termux (no adb/device transport). Backup
  before edit: `bd-all-net-backups/v1060-server-dialog-inputs-20261226T203721Z/`.

v1.0.59 welcome screen refresh (approved demo):
- Only the welcome screen (`TelegramJoinScreen.kt`) changed in app code;
  every other screen, feature, VPN core, profile, import/export and settings
  path is unchanged.
- Kept the Trickbuzz RASEL logo/branding and Telegram link
  (`https://t.me/TrickbuzzRaselBD/254`), the join-then-enable Continue flow
  (`channelOpened` gate), remember-saveable state and `onContinue` callback.
- Clean soft-white background (`#F8FAFC`), professional teal primary text and
  buttons, deep navy for important text, and slate/soft gray for Bangla
  instructions; system sans-serif provides clean Noto Sans Bengali fallback.
- JOIN TELEGRAM CHANNEL now shows
  “প্রথমে আমাদের Telegram চ্যানেলে জয়েন করুন।”; CONTINUE TO APP shows
  “চ্যানেলে জয়েন করার পর এখানে চাপ দিন।”; bottom instruction reads
  “চ্যানেলে জয়েন করার পর Continue to App বাটনে চাপ দিলে BD All Net অ্যাপটি খুলবে।”
- Rounded pill buttons with `heightIn(min = 74.dp)`, wrapped/scrollable
  content and responsive widths for small and large screens; disabled
  Continue state is clearly muted until the channel link is opened.
- Build PASS, lintRelease 0 errors, `apksigner` v2 PASS (same signer
  `acfc3a7c…62d7d`), `aapt2` minSdk 28 / targetSdk 35 / versionCode 60 /
  versionName 1.0.59 PASS. On-device visual validation on Android 9–17 is
  NOT TESTED / BLOCKED from Termux (no adb/device transport). Backup before
  edit: `bd-all-net-backups/v1059-welcome-screen-20261226T201222Z/`.

v1.0.58 Android 9–17 compatibility:
- Raised minSdk from 24 to 28 (Android 9) and targetSdk from 34 to 35 while
  keeping compileSdk 35, package `com.bdallnet.vpn`, the existing release
  signing configuration and all features/UI. The APK reports minSdk 28,
  targetSdk 35 and versionCode 59.
- Foreground VPN service now passes the declared `specialUse` foreground
  service type explicitly on Android 14+ (`ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE`)
  and requests immediate notification display; the 2-arg call remains on
  Android 9–13. `FOREGROUND_SERVICE_SPECIAL_USE`, the `vpn_tunnel` subtype
  property, notification channel creation and runtime `POST_NOTIFICATIONS`
  handling (Android 13+) are preserved, and the notification Disconnect action
  uses an immutable `getForegroundService` PendingIntent.
- Added Android 11+ `<queries>` for Telegram, package installer and APK/HTTPS
  `VIEW` intents; APK installation intents include `ClipData` URI grants.
  SAF/content-resolver import/export and FileProvider cache sharing remain
  unchanged (no external storage permissions needed).
- Replaced the deprecated `ConnectivityManager.allNetworks` path on API 31+
  with networks tracked by the existing non-VPN `NetworkCallback` plus the
  active network (legacy path retained on Android 9–11); non-VPN filtering and
  resolver auto-detection behavior are unchanged.
- Removed dead pre-Android-9 branches and deprecated legacy signature APIs
  (minSdk 28+ uses `GET_SIGNING_CERTIFICATES`, `longVersionCode` and
  `signingInfo`); replaced deprecated Compose `menuAnchor()` and guarded
  `canRequestPackageInstalls()` directly. Added `dataExtractionRules` and
  `fullBackupContent="false"` to keep the existing `allowBackup=false` policy
  on Android 12+.
- UI edge-to-edge on Android 15+ relies on existing `Scaffold` window insets,
  `navigationBarsPadding()` and `statusBarsPadding()`; no visual redesign.
- Verification: Gradle release build PASS, lintRelease 0 errors, `apksigner`
  v2 PASS with signer cert `acfc3a7c…62d7d`, `aapt2` minSdk 28 / targetSdk 35 /
  versionCode 59 / versionName 1.0.58 PASS, native ELF LOAD alignment
  `0x4000`/`0x10000` (16 KB compatible) PASS. Native libraries are extracted
  on install (`useLegacyPackaging=true`); with minSdk 28 AGP stores DEX
  uncompressed (Android 9+ ART supports this), which increases APK size.
  Compile-time lint checks API-level compatibility across Android 9–17;
  on-device installation/runtime validation on physical Android 9–17 devices
  is NOT TESTED / BLOCKED from Termux (no adb/device transport). Backup before
  edits: `bd-all-net-backups/v1058-android-compat-20261226T192431Z/`.

v1.0.57 locked config filename preservation and duplicate import fix:
- Password-protected `.bd` exports now embed the exact original display name
  inside the AES-256-GCM encrypted payload metadata; it is authenticated with
  the profiles and never stored in plaintext in the header.
- Importing a locked config restores that original filename/display name after
  successful password verification and decryption, preserving the extension,
  spaces, capitalization, dots, brackets and other special characters instead
  of falling back to renamed/numeric/timestamp names.
- Older exported `.bd` files without filename metadata remain fully compatible:
  they still decrypt with version 1/v2 formats and fall back to the selected
  file's display name.
- Duplicate locked-config imports are skipped using profile content identity
  independent of storage ID and file label; existing entries keep their
  original display name and are never overwritten or renamed. Existing unlocked
  profiles do not block locked imports.
- Export dialogs preserve a user-entered `.bd` extension exactly (including
  uppercase `.BD`) and no longer strip spaces before the extension.
- Password protection, Hardware ID Lock, Password Only Lock, AES-256-GCM
  integrity, lock/unlock protections and all UI/features are unchanged; only
  BackupManager, ProfileRepository, Profile, AppRoot, ServersScreen and
  BackupDialogs changed. Compile PASS; on-device runtime validation NOT TESTED /
  BLOCKED from Termux (no adb/device transport).

v1.0.56 connectivity stability and false-disconnect fix:
- Root cause fixed: underlying network callback changes no longer tear down
  a healthy connected tunnel. After connect, network handoffs/DNS updates only
  wake an immediate real probe; the tunnel is restarted only after repeated
  failed probes through a grace period. Automatic SlowDNS resolver re-detection
  during CONNECTING is preserved.
- Network fingerprint no longer treats Android validation-state flips as a
  SIM/Wi-Fi change, preventing callback reconnect loops; SlowDNS detection still
  runs on real interface/transport/DNS changes.
- Connectivity verifier now requires 3 consecutive real failures plus a 30s
  grace period before any auto-reconnect, keeps the last genuine ONLINE state
  and ping/loss/jitter visible while probing, and logs recovery if connectivity
  returns during the grace period. A single failed check never disconnects.
- Probe fallback now mixes several generate_204 hosts with IP-literal HTTP and
  direct TCP 443 reachability endpoints, each with a 4s per-endpoint timeout
  and bounded overall check; a blocked port 80 or DNS hiccup no longer looks
  like total internet loss. SSH channel-open timeout is bounded to 15s.
- Reconnect backoff is 3s..60s up to 8 attempts, resets on success, and keeps
  the existing manual disconnect behavior. Speeds and ping/jitter/loss remain
  genuine measurements from TUN counters and real probe RTTs.
- Existing protocols, profiles, configurations, UI, native cores and user data
  are unchanged. Compile PASS; on-device runtime validation NOT TESTED /
  BLOCKED from Termux (no adb/device transport).

v1.0.55 compatibility restore and cumulative v1.0.53 baseline:
- Restores all five original protocols (**VLESS, VMess, Trojan, SSH,
  SlowDNS**) to the new-profile editor; Trojan and SSH are no longer limited
  to editing existing profiles. All existing profiles, configurations and
  user data are preserved.
- Legacy `DNSTT` protocol values in saved profiles, JSON, `.vdns` and link
  imports now resolve to **SlowDNS** instead of silently falling back to
  VLESS. The `DNSKEY` alias maps to HC `FT` (QTYPE 48).
- Paid/unpaid account-card paste (`LinkImporter`) recognises `SlowDNS Host`,
  `SlowDNS Domain`, `Nameserver`, `SlowDNS Nameserver` and `Public Key`
  labels, and applies SlowDNS metadata to local-tunnel **VLESS, VMess and
  Trojan** links; direct links remain direct.
- RX (`-type HTTPS` QTYPE 65), VX (`-type SVCB` QTYPE 64), HC FT
  (`-type FT` / DNSKEY QTYPE 48), TXT/NULL and standard SlowDNS keep their
  verified record mappings; no protocol, core or SlowDNS HC/standard path is
  disabled.
- Includes the complete v1.0.53 feature baseline: real-time monotonic VPN
  timer, compact 2-second "Enjoy 😎" connected popup, accurate session/monthly
  usage tracking, Servers action cards, premium UI, `.bd` encrypted backup/
  locking, `.vdns` and link import, and SlowDNS HC/standard support.
- Static compile and signed release build PASS; on-device runtime/visual
  validation is NOT TESTED / BLOCKED from Termux (no adb/device transport).

v1.0.40 Logs screen connection-aware runtime display:
- Before connection: shows all useful live logs (Xray, TCP, DNS, connection
  progress, warnings, errors), hiding only stream lifecycle noise, redundant
  disconnect text lines and consecutive duplicates.
- On successful connect: appends `Successfully Connected ✅` as the final
  visible log entry and stops adding new runtime logs to the Logs UI; earlier
  useful logs are preserved.
- On disconnect: appends `Disconnected`, drops connected/teardown chatter, and
  resumes live useful logs for the next connection attempt.
- Internal logging, VPN traffic, tunnel processes, background services and
  protocols are unchanged; suppression is only in `LogsScreen.kt`.
- Existing Logs UI design, colors, timestamps and clear button preserved.

v1.0.39 Logs screen useful real-time runtime logs restored:
- Shows `Successfully Connected ✅` on connect and `Disconnected` on
  disconnect (green/neutral status cards, existing design).
- Shows useful runtime entries live while connected: `TCP connected IP:PORT`,
  Xray `accepted` entries, and important tunnel/connection errors and failure
  messages.
- Hides only noisy `begin stream` / `end stream` / stream/session lifecycle
  lines, duplicate consecutive entries, redundant disconnect text lines, and
  unnecessary internal setup/probe debug INFO logs.
- WARN/ERROR connection and failure messages remain visible; runtime logging
  itself and all VPN/tunnel/protocol behavior are unchanged.
- Only `LogsScreen.kt` changed in app code; Logs layout, colors, clear-log
  button and all other screens/features are unchanged.

v1.0.38 Logs screen status-only display:
- The Logs screen shows exactly `Successfully Connected ✅` (green card) when
  the VPN connects and exactly `Disconnected` when the VPN is disconnected.
- Runtime Xray, DNSTT, TCP, connected/accepted, stream lifecycle and other
  repeating connection logs are no longer rendered in the Logs UI; they are
  only suppressed from display and background VPN/tunnel behavior is
  untouched.
- Duplicate connection status entries are prevented; the existing Logs screen
  design, colors and clear-log button are unchanged.
- Only `LogsScreen.kt` changed in app code; no service, tunnel, protocol,
  profile or traffic code was modified.

v1.0.37 performance, stability and real connectivity optimization:
- Added a real end-to-end connectivity checker (`ConnectivityChecker.kt`)
  that sends HTTP requests through the active tunnel connector (Xray SOCKS5,
  SSH direct-tcpip or direct) and tries only the eight approved endpoints in
  order: `connectivitycheck.gstatic.com/generate_204`,
  `www.gstatic.com/generate_204`, `www.google.com/generate_204`,
  `clients3.google.com/generate_204`,
  `connectivitycheck.android.com/generate_204`,
  `play.googleapis.com/generate_204`, `cp.cloudflare.com/generate_204` and
  `cp.cloudflare.com/`. Each endpoint has a bounded timeout with automatic
  fallback; status, latency and detail are real measured values.
- Home shows the measured connectivity result and latency while connected
  (`Internet OK • N ms`), checking/offline states, and reconnects
  automatically after two consecutive connectivity failures.
- Connection lifecycle now has connect watchdogs (60 s standard, 180 s
  SlowDNS), bounded teardown, failure reporting, automatic reconnect with
  exponential backoff (2 s to 30 s, max 6 attempts) and cancellation-safe
  disconnect handling so a manual disconnect is never overridden by a racing
  auto-reconnect. Network changes trigger a bounded reconnect.
- Performance tuning: larger TUN2SOCKS TCP receive window/queues with bounded
  memory, larger DNS cache with expired-entry cleanup, Xray stream socket
  options (`tcpNoDelay`, keepalive interval), and SlowDNS/HC MTU clamped to
  the safe 512–1400 range (the standard dnstt client invocation is unchanged).
- All existing protocols, profiles, server configurations, UI design and user
  data are preserved.

v1.0.52 accurate VPN data usage tracking:
- Session Usage: total Download + Upload bytes are counted from the actual TUN
  interface for the current connection, shown live as a GB/MB total with
  per-direction breakdown, and reset to 0 immediately on disconnect; every new
  connection starts from zero.
- Monthly Usage: cumulative Download + Upload across all VPN sessions, persisted
  on-device (survives disconnect, reconnect, app restart and device reboot) and
  automatically reset to zero on the 1st day of each month (the Home card shows
  the next reset date). Also displays actual live Download and Upload speeds.
- Accuracy: Tun2Socks counts each byte exactly once at the TUN boundary (bytes
  read from TUN = upload, bytes written to TUN = download); all protocols routed
  through the VPN interface are tracked and payload/header/retransmit duplicate
  counting is removed. Monthly totals are flushed every second while connected
  and synchronously on teardown.
- UI: Home adds Session Usage (This Connection) and Monthly Usage (This Month)
  rows below the existing speed cards using the same teal/white BD All Net
  design; existing screens, profiles, protocols, native cores and user data are
  preserved. On-device runtime/visual validation is NOT TESTED / BLOCKED from
  Termux (no adb/device transport).

v1.0.51 connectivity, recovery and speed-accounting fix:
- False CONNECTED status removed: after the proxy data path starts, the app now
  performs a real end-to-end HTTP connectivity check (through the same tunnel
  connector used by user flows) while the UI stays CONNECTING. Only a
  successful check promotes the session to CONNECTED; a failure reports ERROR
  with the real reason (or retries automatically on automatic reconnects)
  instead of showing a misleading CONNECTED state. SlowDNS profiles get a
  longer 40 s initial verification budget; standard profiles 20 s.
- Tunnel health and recovery: the verifier now also checks that the TUN read
  loop is alive and reconnects if it stopped. Verification interval shortened
  to 15 s (still requiring two consecutive real failures before reconnecting),
  and Xray multiplex fallback also applies when the initial verification
  fails on VLESS/VMess.
- Reconnect-loop prevention: automatic reconnects are de-duplicated so a
  second failure during teardown cannot consume attempts or start twice;
  network-change reconnects now require at least 5 s of stable connection and
  a 12 s cooldown for both automatic-resolver and other profiles, and are
  ignored while a reconnect is already pending. Explicit user disconnect still
  cancels all pending automatic retries.
- DNS fallback: the DNS forwarder still prefers the resolver the client chose,
  but if it is blocked/timed out/SERVFAIL/REFUSED through the tunnel it
  transparently retries the query against the other well-known resolvers
  (1.1.1.1, 9.9.9.9, 8.8.8.8) within the same bounded timeout. SlowDNS
  profiles get a 12 s DNS budget (6 s standard). No direct/leaking DNS path.
- Accurate speed/totals: download/upload counters now measure only unique
  application payload actually forwarded through the tunnel (TCP payload bytes
  and DNS wire query/response bytes); IP/TCP headers, ACKs, SYN/FIN/RST,
  window updates and retransmissions are no longer counted, so speed no
  longer includes protocol overhead or phantom retransmission traffic.
- Existing protocols, profiles, Xray/SlowDNS configuration, native cores, UI
  design and user data are preserved. On-device runtime/throughput validation
  is NOT TESTED / BLOCKED from Termux (no adb/device transport); compile and
  signed release build PASS.

v1.0.50 main Connect button redesign (video reference):
- Only the Home Connect button was redesigned, matching the uploaded demo
  recording: a circular filled button with an animated outer ring/glow and
  centered glyph + label.
  - Disconnected: animated pink circular `CONNECT` button.
  - Connecting: orange circular `CANCEL` button with rotating sync-arrow icon
    and rotating outer ring arcs. Tapping it calls the existing
    `BdVpnService.disconnect` cancellation path for the ongoing attempt.
  - Connected: green circular `DISCONNECT` button; tapping disconnects via the
    existing VPN service logic.
  - Disconnecting: orange `DISCONNECT` transitional state (tap disabled).
- Smooth color, scale and ring/glow transitions; responsive diameter derived
  from available width (clamped ~148–214 dp) so it fits all screen sizes.
- Light theme, page background, cards, typography, navigation, status texts,
  all other screens, protocols and VPN logic are unchanged. Only
  `ui/HomeScreen.kt` app code changed. On-device visual/runtime validation is
  NOT TESTED / BLOCKED from Termux (no adb/device transport).

v1.0.49 measured VLESS/VMess multiplex optimization:
- Real live-server A/B tests from Termux using the bundled Xray 26.12.22 core
  against the same VLESS/VMess WS TLS endpoints on 443, 2 randomized rounds
  each: enabling the Xray 26.12 `settings.multiplex` (`maxInnerConns=8`)
  reduced repeated HTTPS request median latency from ~3.25–3.32 s to
  ~1.28–1.32 s and raised 4-stream parallel 1 MiB download aggregate from
  ~557–594 KB/s to ~786–1,199 KB/s, with the best single-stream runs reaching
  ~563–603 KB/s vs ~243–290 KB/s. Upload stayed in the same noisy ~21–57 KB/s
  band on the degraded mobile link.
- `XrayRunner.kt` now emits `settings.multiplex = {"maxInnerConns": 8}` for
  VLESS and VMess outbounds (including SlowDNS-carried Xray profiles).
  Everything else in the outbound config, transports, sockopt, profiles,
  credentials, protocols and UI is unchanged.
- Compatibility fallback: if two consecutive post-connect connectivity checks
  fail on a VLESS/VMess profile, `BdVpnService.kt` disables multiplex for that
  profile/server and auto-reconnects without it (servers that reject the new
  Xray multiplex protocol keep working). Trojan, SSH, SlowDNS internals,
  Tun2Socks and native cores are unchanged.
- On-device APK runtime/UI validation remains NOT TESTED / BLOCKED from Termux
  (no adb/device transport).

v1.0.48 measured SlowDNS HC AUTO probe reliability:
- Real live-server measurements from Termux (2026-12-26, resolver
  `148.113.37.179:53`, domain `slowdns.hasibur.cc.cd`, HC client
  `libhcslowdns.so`, MTU 1232): 27 interleaved FT/RX/VX SSH-banner tunnel
  probes completed in 2.1–7.8 s when healthy; the old 5 s single-attempt probe
  discarded slow-but-valid starts (6/27 exceeded 5 s) and transient stalls
  cleared when retried. HC AUTO now gives each FT/RX/VX probe (and the
  TXT/NULL fallback probes) a 10 s budget and one retry on failure; it still
  selects the lowest real measured probe time. Non-HC probing is unchanged.
- Real data-path transfers through the live HC tunnel (SSH and HTTPS
  keep-alive through the same tunnel; 1 MiB download / 512 KiB upload): FT and
  RX delivered ~40–47 KB/s down and ~13 KB/s up on the degraded mobile link,
  while VX was slower/inconsistent in the same window. Real A/B tests of HC
  client tuning flags (`-poll-limit` 32/64/128, `-kcp-rcv` 1024) showed no
  consistent gain, so no KCP/MTU/buffer changes were applied.
- Real `libxray.so` 26.12.22 tests from Termux against the live VLESS/VMess WS
  TLS endpoints on 443 using the app's outbound config: both delivered
  ~240–270 KB/s download (2 MiB) and ~37 KB/s upload with ~3.1–3.4 s trace
  median; the legacy `mux` key is ignored by Xray 26.12 (the new
  `settings.multiplex` behavior is covered in v1.0.49), and `tcpFastOpen`
  showed no measurable gain. Tun2Socks, profiles, credentials and UI handling
  remained unchanged in v1.0.48.
- Only `SlowDnsProbe.kt` changed (HC probe timeout/retry). On-device APK
  runtime, TUN throughput and real UI/latency validation were NOT TESTED /
  BLOCKED from Termux (no adb/device transport).

v1.0.47 Telegram tab direct open:
- Tapping the bottom-bar Telegram tab no longer opens an in-app Telegram
  screen (the old screen, buttons, cards, core-version text and options were
  removed / `TelegramScreen.kt` deleted). It directly opens
  `https://t.me/TrickbuzzRaselBD/254` in the Android Telegram app
  (`org.telegram.messenger`) when installed, otherwise in the default browser.
  The tab selection stays on the current screen, and all other tabs, UI,
  onboarding and features are unchanged.

v1.0.46 app-bar title fit:
- The top app-bar `BD ALL NET` title is now measured against the actual
  available header width (with current font scale) and keeps 21 sp when it
  fits, stepping down in 0.5 sp increments only when needed (down to 10 sp)
  so the complete `BD ALL NET` wordmark stays on one line without ellipsis on
  narrow screens or large font scales. `B` green, `D` red, `ALL` bold black,
  `NET` bold red are unchanged; menu and notification icons, spacing of all
  other titles, UI, icons and functionality are untouched.

v1.0.45 app-bar title colors:
- The top app-bar title `BD All Net` now uses the official logo colors:
  `B` green `#036502`, `D` red `#FD0200`, `ALL` black `#000000`, `NET` red
  `#FD0200`, remaining bold. Existing font size (21 sp), bold weight,
  letter-spacing, alignment, position, ellipsis behavior and all other header
  titles are unchanged; implemented only via an `AnnotatedString` in
  `Components.kt` (no UI, icon, color or functionality changes elsewhere).

v1.0.44 notification icon update:
- Replaced the VPN foreground/connected service notification icons with the
  official BD All Net logo: white monochrome status-bar small icon
  (`ic_stat_vpn`, 24–96 px across densities, made from the exact logo shapes)
  and the full-color logo as the notification large icon
  (`ic_notification_large`, 256 px @ xxxhdpi). Applied to every notification
  built by `BdVpnService` (connecting, connected, reconnecting, disconnecting,
  failed). Title, text, ping/latency, actions, notification ID/channel and
  connection behavior unchanged; launcher icon, UI, VPN core and unrelated
  files untouched.

v1.0.43 launcher icon update:
- Replaced every launcher icon asset (legacy `mipmap-*/ic_launcher.png`,
  `mipmap-*/ic_launcher_round.png`, adaptive foreground
  `drawable-xxxhdpi/ic_launcher_foreground.png`, adaptive background color
  `#FFFFFF`) with the exact supplied BD All Net logo. Logo proportions and
  green/red/black/white colors are preserved; the circular logo is centered on
  white and fitted inside the Android adaptive safe zone (256 px of the 264 px
  66 dp safe zone on the 432 px 108 dp canvas). Round legacy icon keeps its
  circular silhouette and square legacy icon keeps its rounded-square
  silhouette. No app UI, feature, package name, protocol or data change.

v1.0.42 performance and real-measurement refinement:
- SlowDNS HC `AUTO` now compares the named HC modes FT, RX and VX with real
  end-to-end tunnel probes and keeps the fastest working mode (lowest measured
  probe time) for the current resolver/network; TXT/NULL remain fallbacks when
  none of the three works. Manual type selections and standard dnstt AUTO order
  are unchanged; no unmeasured speed value is reported.
- `Tun2Socks` hot path removes two 4-byte IP-address allocations per packet for
  established TCP flows, removes one read-buffer copy per receive, and keeps
  all TCP/MSS/window/queue values unchanged. Loopback core-start polling is
  faster (60 ms vs 150 ms) to reduce connect setup delay.
- Real connectivity measurement now takes up to three real probes on the
  working approved endpoint (within the existing timeout), exposing measured
  average ping, jitter (mean absolute RTT difference) and probe loss
  (failed/attempted probes). Home shows these only when multiple probes ran;
  connectivity endpoints are never used as speed-test data. Download/upload
  speed and totals remain real TUN byte counters with elapsed time measured by
  monotonic clock.
- Xray VLESS/VMess WebSocket/TCP/TLS configuration, SlowDNS configured MTU
  (512–1400 clamp, default 1232), DNS settings, profiles, credentials, UI
  layout, one-click connect and user data are preserved unchanged. No
  unverified MTU/MSS/congestion/buffer value was changed; real-device
  before/after benchmarks remain required before such tuning.

v1.0.41 performance and measurement refinement:
- `Tun2Socks` upload pump now coalesces immediately queued client TCP segments
  into one write (up to 16 KiB). A lone segment is still written immediately;
  under load this removes per-segment write/flush overhead through SOCKS5, SSH
  and SlowDNS while keeping the same receive-window accounting, ordering and
  backpressure. No buffer/MTU/TCP tuning values were changed.
- SlowDNS HC `AUTO` probes supported record types in measured fastest-first
  order: FT, RX, TXT, NULL, VX (live HC measurements: FT/RX ahead of TXT/NULL/VX).
  If a server does not support a type, its real tunnel probe fails and the next
  candidate is tried; saved detector choices still go first after revalidation.
  Standard dnstt ordering and all manual DNS-type selections are unchanged.
- Home live speed/upload/download totals remain real bytes read/written on the
  TUN device (1024-based B/s, KB/s, MB/s, GB/s units); Home latency remains the
  real measured connectivity-probe round trip (never a connectivity endpoint
  used as a speed result). No UI or protocol/profile behavior changed.

v1.0.36 official BD All Net launcher icon:
- Added the provided final BD All Net logo as the Android launcher icon,
  preserving the gold circle, teal BD emblem, Wi-Fi symbol and red-green BD
  text exactly.
- Legacy launcher PNGs at mdpi (48), hdpi (72), xhdpi (96), xxhdpi (144) and
  xxxhdpi (192) for both square and round icons.
- Adaptive icon assets for API 26+: dark backdrop color, transparent logo
  foreground sized inside the safe zone, and `ic_launcher.xml` /
  `ic_launcher_round.xml`; manifest `roundIcon` points to the new round icon.
- No other UI, features, protocols or functionality changed.

v1.0.35 Home server card expiry pill badge:
- The active server card on the Home screen now shows the expiry as a
  premium green/teal pill badge with dynamic status text in the exact form
  `ACTIVE • 4 DAYS LEFT` (or `ACTIVE • UNLIMITED` / `EXPIRED • 0 DAYS LEFT`).
- No "Premium VIP" text or crown icon is present; server name, icon, card
  layout, DNS line and all existing functionality are unchanged.
- Only `HomeScreen.kt` changed in app code; no unrelated changes.

v1.0.34 Export Config saved password via Android Keystore:
- When the user enters a valid backup password and continues from the Export
  Config dialog, it is encrypted with an AES-256-GCM key held in Android
  Keystore and only ciphertext + IV are kept in app-private storage
  (`ExportPasswordStore`); failures are non-fatal.
- Future Export Config dialogs automatically load and reuse the saved
  password, remaining masked by default with the existing Show/Hide toggle.
- The password is still never written into exported `.bd` files or logs;
  export and import formats and all existing functionality are unchanged.
- Only `BackupDialogs.kt` and new `ExportPasswordStore.kt` changed in app code;
  no unrelated changes.

v1.0.33 Export Config security mode display order:
- In the Export Config dialog's **Choose Security Mode** section, **Password
  Only Lock** now appears above **Hardware ID Lock**.
- Both options, their default selection, selection behavior, descriptions,
  icons, validation and all existing export functionality are unchanged.
- Only `BackupDialogs.kt` changed in app code; no unrelated changes.

v1.0.32 Export Config filename input empty by default:
- The Export Config dialog's **Backup File Name** input is completely empty
  on open; the prefilled `bd-all-net-backup` text and placeholder were
  removed.
- The `.bd` extension display (`Saved as: <name>.bd` /
  `.bd is added automatically`), filename validation (required, invalid
  characters, trailing dot, max length), summary and folder-picker export flow
  remain unchanged.
- Only `BackupDialogs.kt` changed in app code; no unrelated changes.

v1.0.31 Logs screen UI restored + connected card + stream noise filter:
- Logs screen restores the exact existing card/list design (header, clear
  icon, timestamps, teal level indicators, empty state, bottom navigation).
- When the VPN reaches `CONNECTED`, a separate green-highlighted log card
  showing **Successfully Connected ✅** (with the genuine session-start
  timestamp) is appended to the timeline and kept as a real connection event.
- Genuine Xray and useful TCP live logs are shown again.
- Repetitive/internal `begin stream` / `end stream`, stream copy/session
  lifecycle entries from the bundled DNSTT/HC client are hidden on the Logs
  screen only; all WARN/ERROR entries and genuine connection messages remain.
- Only `LogsScreen.kt` changed in app code; all VPN functionality, profiles,
  encryption, `.bd` management and other screens/features are unchanged.

v1.0.30 locked `.bd` multiple import + delete:
- Importing the same encrypted `.bd` backup multiple times now always adds a
  separate new locked server entry for every profile in the backup; nothing is
  deduplicated, matched or overwritten, and every imported entry gets a fresh
  unique internal UUID. Existing unlocked and locked profiles are preserved.
- Decryption, password protection, Hardware ID Lock, Password Only Lock,
  lock mode, original `.bd` filename and expiry remain preserved unchanged.
- Locked file rows now show a **Delete** icon beside each entry (Edit remains
  hidden). Tapping Delete opens a confirmation dialog naming only the locked
  `.bd` filename and clarifying that the original `.bd` file will not change.
- Confirming deletes only the selected stored entry by id; other profiles and
  the original `.bd` file are untouched. Locked entries are never unlocked or
  decrypted by deletion.
- Only `.bd` locked import/delete management changed; VPN protocols/logic,
  encryption, Logs screen, Export dialog, profiles and other UI/features are
  unchanged.

v1.0.29 Logs screen connection status + real ping:
- Logs screen no longer shows raw Xray, DNSTT, TCP or internal debug log text.
- When connected it shows only **Successfully Connected ✅** and the actual
  active-server ping in `ms`, measured by a real TCP connect test bound to the
  non-VPN underlying network when available; no simulated or cached fake
  values are shown.
- Ping auto-refreshes every 5 seconds while connected and can be refreshed
  manually from the header; failures show `Ping unavailable`.
- Other states show only essential status: Connecting…, Disconnecting…,
  Connection Failed or Not Connected.
- Only `LogsScreen.kt` changed in app code; theme, navigation, VPN protocols,
  connection logic, profiles, encryption and all other screens/features are
  unchanged.

v1.0.28 Export Config filename field:
- Export Config dialog now has a **Backup File Name** input at the top,
  defaulting to `bd-all-net-backup`; the `.bd` extension is appended
  automatically (a typed `.bd` is not duplicated).
- Empty names, path/unsafe characters (`/ \ : * ? " < > |`, control
  characters), names ending in a dot and names over 120 characters are
  rejected with a clear error before review.
- The entered filename (for example `my-backup.bd`) is shown in the Export
  Summary and passed as the suggested filename to Android's folder picker.
- Only the Export Config dialog and its filename plumbing to the existing
  folder-picker launch changed; Hardware ID Lock, Password Only Lock, password
  field, AES-256-GCM encryption, locked `.bd` protections, `.vdns` import, VPN
  logic and all other screens/features are unchanged.

v1.0.27 locked `.bd` backup duplicate import fix:
- When an imported encrypted `.bd` backup contains a locked profile matching
  an existing unlocked profile, the imported entry is now restored as its own
  locked profile instead of being skipped as a duplicate. Duplicate suppression
  for `.bd` imports considers only already-locked entries.
- The restored locked profile keeps full locked protection: only the original
  `.bd` file name, **LOCKED** badge, ACTIVE/EXPIRED expiry status and lock type
  are visible; Edit/Delete are hidden and viewing, editing, deleting,
  extracting, copying and exporting remain blocked.
- The existing unlocked profile and its server credentials are never matched,
  overwritten or modified; colliding IDs are regenerated. Unrelated profiles,
  VPN functionality, UI, navigation and existing data are unchanged.
- `.bd` import/export encryption, AES-256-GCM authentication, Hardware ID Lock,
  Password Only Lock, legacy v1 compatibility and `.vdns` import are unchanged.

v1.0.26 locked `.bd` file protection:
- Profiles imported from Password-Locked or Hardware-ID-Locked `.bd` files
  store and display only the original `.bd` file name (never the server name)
  with the **LOCKED** badge and ACTIVE/EXPIRED expiry status.
- Locked file cards hide edit/delete actions; tapping a locked file opens a
  read-only lock notice showing only File Name, Status, Expiry and Lock Type,
  plus an **ACCESS DENIED** panel. No server name, domain, IP, port, UUID,
  password, SNI or configuration details are shown.
- Locked `.bd` entries are never previewed, edited, extracted, copied, shared,
  exported or included in `.bd` exports; locked profiles remain usable for
  VPN connections internally.
- `.bd` import/export still uses AES-256-GCM authentication with PBKDF2
  (210,000 iterations), rejects wrong passwords/tampered files, preserves
  Hardware ID Lock and Password Only Lock, and keeps legacy v1 compatibility.
- Unlocked configurations, navigation, VPN logic, design and unrelated
  features are unchanged.

v1.0.25 Servers screen cleanup:
- Removed only the **Copy Hardware ID** button (icon, text and its wrapper)
  from the Servers screen.
- Hardware ID generation, Hardware ID Lock, `.bd` import/export, Password
  Only Lock, AES-256-GCM encryption, profiles, VPN logic, design, navigation
  and all other UI are unchanged.

v1.0.24 `.bd` locked-server UI and protection:
- Profiles imported from encrypted `.bd` backups are marked locked and shown
  with a lock icon and **LOCKED** badge on the Servers screen.
- Locked cards keep only server name and status visible; domain, IP, port,
  UUID, password, SNI and all other configuration details are hidden.
- Locked cards show **ACTIVE** with remaining days, or **EXPIRED** with
  `0 days left` when expired; expired profiles remain locked and protected.
- Viewing, editing, deleting, copying, sharing and exporting locked profiles
  are blocked (repository `upsert`/`delete` refuse locked profiles and
  `exportJson` excludes them); unlocked profiles stay fully functional.
- Hardware ID Lock and Password Only Lock modes, AES-256-GCM authentication,
  and legacy v1 `.bd` import compatibility are unchanged.
- VPN connection logic, navigation, theme and unrelated UI were not changed.

v1.0.23 `.bd` Config Export/Import security modes:
- Export dialog now offers two explicit modes: **Hardware ID Lock** (bound to
  this device's app-scoped Android ID via `HardwareId.raw`, only a device with
  the matching Hardware ID and correct password can import) and **Password
  Only Lock** (no device binding; importable on any Android phone with the
  correct password).
- Separate **Copy Hardware ID** option on the Servers screen plus a copy
  button in the Export Config dialog.
- Password is asked only once (no Confirm Password field) and has a
  Show/Hide toggle on both export and import dialogs.
- Export shows a full summary (Mode, Hardware ID or "Any Android phone",
  AES-256-GCM, masked password, profile count, `.bd`) and a mode-specific
  warning before the final **Export Now** action.
- New `.bd` format version 2 keeps AES-256-GCM (128-bit tag) and
  PBKDF2-HMAC-SHA256 (210,000 iterations) with a fresh random 16-byte salt and
  12-byte nonce per export; the mode and bound Hardware ID are in the
  authenticated GCM AAD header. Password is never stored in the file.
- Legacy version-1 `.bd` backups remain importable as password-only backups.
- Only `.bd` export/import UI and data layer changed; VPN logic, existing
  profiles, navigation, other screens and settings are unchanged.

v1.0.22 one-time Telegram welcome screen redesign: white background with
teal accents, centered Trickbuzz RASEL channel logo
(`res/drawable/ic_trickbuzz_rasel_logo.png`, cropped as a circular logo from
the approved reference image), BD All Net title with short teal bar + dot,
gradient teal JOIN TELEGRAM CHANNEL pill with Telegram icon and chevron,
white outlined CONTINUE TO APP pill with circular chevron, and bottom
instruction text with small Telegram icon. Channel link remains
`https://t.me/TrickbuzzRaselBD/254`; Continue remains gated until Join is
tapped and the one-time completion flag in `MainActivity` is unchanged. No
other screen, VPN logic, navigation or settings changed.

v1.0.21 encrypted `.bd` backup:
- Servers screen import button is labelled `Import Config (.bd)`; existing
  `.vdns` import support remains intact. Paste Link / Account Text, Edit,
  Delete and all VPN features are unchanged.
- New `Export Backup` option asks for a user-chosen password (minimum 8
  characters, confirmed), then opens Android's system document picker so the
  user can save `bd-all-net-backup-YYYYMMDD-HHmmss.bd` to Downloads or any
  selected folder.
- `.bd` files are encrypted with AES-256-GCM (128-bit tag), key derived via
  PBKDF2-HMAC-SHA256 (210,000 iterations) from the password with a fresh
  random 16-byte salt and 12-byte nonce per export; header and nonce are
  authenticated as GCM AAD. The password is never stored in the file.
- Importing a `.bd` file requires the correct password; wrong passwords and
  modified/corrupted files are rejected by the GCM authentication tag.
  Restored profiles are merged into existing profiles without deleting or
  overwriting existing data (duplicate identities are skipped, colliding ids
  are regenerated). The Java/JCA round-trip self-test confirmed round-trip,
  unique salt/nonce, wrong-password rejection, tamper rejection and no
  password bytes in the file.

v1.0.20 one-time Telegram join screen: on first launch only, a white + teal
welcome screen offers the official channel link
`https://t.me/TrickbuzzRaselBD/254` with a prominent JOIN TELEGRAM CHANNEL
button; after tapping Join, CONTINUE TO APP opens the existing app and stores
completion in `SharedPreferences` (`bdallnet_onboarding` /
`telegram_join_completed`) so the screen is skipped on later launches and
restarts. No Telegram membership verification is performed or claimed;
completion is local after the channel is opened. VPN logic, server settings
and existing screens are unchanged.

v1.0.19 Home power-button alignment fix: the Connect/Disconnect orb is
centered horizontally via a full-width centered container and column
alignment, and status labels centered across the available width. Only
`ui/HomeScreen.kt` layout modifiers changed; design, VPN logic, server
card, navigation and all other UI are unchanged from v1.0.18.

v1.0.18 premium UI: white + teal theme, rounded cards, restored Active
Server card on Home (no Auto Select), bottom navigation tabs Home / Servers /
Logs / Telegram (Profile tab replaced by Telegram linking to
`https://t.me/TrickbuzzRaselBD/254`). All VPN protocols, SlowDNS HC/standard
cores, resolver logic and configurations are unchanged.
The build is `arm64-v8a` only because all cores are arm64 binaries.

## GitHub Actions release workflow

`.github/workflows/release.yml` builds, signs and publishes a GitHub Release
when a version tag such as `v1.0.1` is pushed (or when run manually with a
version name and versionCode). Release signing material is never committed or
printed: the workflow decodes `ANDROID_KEYSTORE_BASE64` into `$RUNNER_TEMP`
outside the checkout, writes a temporary `signing.properties`, builds with
Gradle, verifies the APK signature and package name, then deletes the temporary
signing files in an `always()` cleanup step.

Configure these repository secrets under **Settings → Secrets and variables →
Actions**:

| Secret | Meaning |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | Base64 of `~/bd-all-net-signing/bdallnet-release.jks` |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_PASSWORD` | Key password for alias `bdallnet` |
| `ANDROID_KEY_ALIAS` | Optional; must be `bdallnet` if set |

The workflow publishes four release assets: the signed APK
(`bd-all-net-<version>-release.apk`), its `.sha256` file, `SHA256SUMS`, and
`latest.json` (used by the in-app updater). Tagged releases use
`major * 10000 + minor * 100 + patch` as `versionCode`, or pass an explicit
`version_code` when dispatching manually. The workflow does not upload signing
keys or passwords as artifacts.

The publish step is idempotent: if the release for the tag already exists it is
reused (never deleted or recreated), assets whose checksum/content already
matches are skipped, and missing or changed assets are uploaded/replaced in
place. Re-running a tag release whose assets already match succeeds without
changing it; existing tags and previous releases are preserved.

## Core provenance

| File | Source | SHA-256 |
|---|---|---|
| `libxray.so` | Xray-core v26.11.9 `Xray-android-arm64-v8a.zip` from GitHub releases | `dbfe83c136ebb58635f5ad4e21d1df077473aa6fc4bfa1b7ee193516d0af8255` |
| `libdnstt.so` | reference `dnstt-client` with `-type` support, arm64-v8a, extracted from the `V2Ray_DNS` Android APK; arguments `-udp`, `-type`, `-pubkey` | `f8238ad36eac16f7ec2facd2d28d81b4d0b503fec6c38d89741f5e72e5150efe` |

Xray outbound configs were validated with `xray run -test` (VLESS/VMess/Trojan,
WebSocket + TLS) against the shipped binary. Note that Xray 26.x removed
`allowInsecure`, so profiles are expected to present a valid certificate.

## Protocol notes and current limits

- **SlowDNS** (protocol label `SlowDNS`, persisted/imported as `SLOWDNS`,
  legacy `DNSTT` accepted) requires a working `dnstt-server` (standard SlowDNS
  server) and its
  64-hex server public key plus the tunnel domain (`Nameserver`). The legacy
  SSH-style profile also needs SSH credentials; for VLESS/VMess the same
  Nameserver + Public Key fields make the app start DNSTT first and route the
  Xray outbound through the real local endpoint it returns
  (`127.0.0.1:10086` when free, otherwise an ephemeral loopback port). Resolver
  AUTO sends real DNS probes (with timeout and one retry) to candidates in a
  strict preference order: DNS servers discovered dynamically from Android's
  active cellular LinkProperties (`ConnectivityManager` + `LinkProperties`, so
  the SIM/carrier DNS of the data SIM is used, with no hard-coded operator
  addresses), then reliable public resolvers 8.8.8.8, 8.8.4.4, 1.1.1.1,
  1.0.0.1, 9.9.9.9, 208.67.222.222 and 4.2.2.1, then any saved/custom fallback.
  A candidate is selected only after its DNS probe AND real tunnel check both
  pass; a working SIM/Carrier resolver therefore wins, otherwise the first
  verified public resolver is used. Resolver liveness uses a neutral A query
  when the DNS type is AUTO (so a carrier is not rejected merely for refusing
  an extended QTYPE), and the active data SIM's cellular network is ranked
  ahead of other cellular networks. The selected resolver and type are saved
  per profile, and the UI reports both the IP and its source (SIM/Carrier DNS,
  Public DNS or Manual DNS); that state is cleared on disconnect/error so the
  Home card never shows a stale resolver. While an automatic SlowDNS tunnel is
  connecting or connected — including VLESS/VMess/Trojan profiles routed
  through SlowDNS — a registered cellular `NetworkCallback` watches link/DNS
  changes and automatically retries detection on a SIM/mobile network change.
  Manual resolver mode only ever probes the entered resolver chain and reports
  the failure instead of falling back. DNS Type
  AUTO probes TXT, NULL, 1F (SVCB), RX (HTTPS), A, AAAA, NS, CNAME, MX and SRV
  with real tunnel checks and starts `dnstt-client` with the first type that
  actually carries traffic (the bundled client's own `-type AUTO` is only an
  alias for SVCB, so the app resolves AUTO itself). "Test resolver & DNS type"
  shows the chosen resolver, DNS probe time, selected DNS type, tunnel test
  time and any skipped candidates/failures. TXT, NULL, A, AAAA, NS, CNAME, MX,
  SRV and 1F (SVCB, QTYPE 64) are sent as `-type <TYPE>` and use real DNS
  tunnel encoding in the bundled client. `1F` is 1FTunnel's label for SVCB;
  `.vdns` `recordType` values `SVCB` and `1F` both import. HTTP Custom `RX`
  maps to QTYPE 65 (`-type HTTPS`, with `HTTPS` also accepted on import), and
  `VX` maps to QTYPE 64 (`-type SVCB`). Both use the SVCB/HTTPS wire layout
  with priority 1, root target and key 65280 carrying the payload — verified
  byte-for-byte against the open-source slowdnsxc server/client (HTTP Custom
  mode numbers and `qtype` match: RX=65, VX=64). This works only against a
  server that implements those SVCB/HTTPS records (slowdnsxc does; the stock
  dnstt-server only answers TXT and NULL). **HTTP Custom HC** is a separate
  implementation since v1.0.14: the `libhcslowdns.so` client (not the bundled
  standard dnstt binary) performs the proprietary HC release authentication
  (`noise/hcauth` certificate/offer bound to the server public key), supports
  TXT (QTYPE 16, character-string payloads), NULL (QTYPE 10, raw RDATA),
  FT (QTYPE 48 / DNSKEY RDATA with the HC fixed prefix), RX (HTTPS/QTYPE 65)
  and VX (SVCB/QTYPE 64, SvcParam key 0xff00 with the HC `01` value prefix),
  and honours MTU (EDNS UDP payload size, default 1232) and UDP/53.
  HC `AUTO` probes FT, RX and VX with real HC tunnel checks and selects the fastest working mode (TXT/NULL fallback). In HC
  mode the editor exposes the HC switch and MTU; HC account cards are
  auto-detected on import. ST (QTYPE 65296) remains unsupported and is
  disabled with an explanation; existing profiles/.vdns files carrying it
  load but connect/probe refuse with a clear error.
- **SSH** uses password authentication.
- **VLESS/VMess/Trojan** support TCP and WebSocket with TLS or no TLS. gRPC,
  XHTTP, Reality and Shadowsocks are not exposed in this build.
- **Traffic** is proxied for IPv4 TCP and DNS (UDP/53 → persistent DNS-over-TCP
  through the tunnel, with transaction-id matching and a short bounded-TTL
  cache). Other UDP (e.g. QUIC) receives an ICMP port-unreachable from the data
  path so apps fall back to TCP quickly instead of waiting for a silent timeout.
  IPv6 is not routed.
- **Check for Updates** queries the GitHub latest-release API at
  `https://api.github.com/repos/rasel0244/bd-all-net/releases/latest`, reads
  the release's actual APK asset `name`/`browser_download_url`/`size`/`digest`
  and cross-checks them with the attached `latest.json` manifest. It compares
  the manifest `versionCode` with the installed build, follows GitHub HTTPS
  redirects to download the APK into app cache, verifies HTTP status, file
  size, SHA-256, package name, version and signing certificate, then opens
  Android's own package installer. Installing requires the user to allow
  "install unknown apps" for BD All Net; the app never installs silently.
- Hardware ID is a one-way SHA-256 prefix derived from `ANDROID_ID`; no
  license-key or server-side identity check exists.

## Testing status

- **v1.0.80** DNS forwarder connect-lock fix: local release build,
  `compileReleaseKotlin`, `lintRelease` (0 errors, 24 pre-existing warnings)
  and APK verification PASS (`dist/bd-all-net-1.0.80-release.apk`,
  89,819,883 bytes,
  SHA-256 `2dd34115957c0f63dd850cbe41dfdc960591009bf1adc084f7368752fa0aafda`,
  package `com.bdallnet.vpn`, versionCode 81 / versionName 1.0.80, minSdk 28,
  targetSdk 35, `arm64-v8a` + `armeabi-v7a`, v2 signer `acfc3a7c…62d7d` same
  as prior releases). JVM concurrency harness against compiled
  `DnsForwarder` PASS 6/6 after the fix (fast resolver answered while a slow
  resolver connect was blocked, slow resolver still completes, concurrent
  same-resolver queries share one connection, connection created after
  `close()` is closed, no post-close response) and FAIL 4/6 before the fix,
  proving the harness detects the global-lock stall and shutdown leak.
  Real-device 10-minute sustained throughput/latency benchmarks for VLESS and
  SlowDNS RX/VX/FT/HC, and Android 9–17 runtime/UI testing, are NOT TESTED
  (no adb/device transport from Termux); no measured speed gain is claimed
  without those on-device measurements.
- **v1.0.79** encrypted `.bd` import filename fix: local release build,
  `lintRelease` (0 errors, 24 pre-existing warnings), compile and APK
  verification PASS (`dist/bd-all-net-1.0.79-release.apk`, 89,819,615 bytes,
  SHA-256 `bb32af56d2f635a28eb25e6c1ab0bbd7165d8e4dd0f3b8a081ed870321c0f754`,
  package `com.bdallnet.vpn`, versionCode 80 / versionName 1.0.79, minSdk 28,
  targetSdk 35, `arm64-v8a` + `armeabi-v7a`, v2 signer `acfc3a7c…62d7d` same
  as prior releases). JVM filename harness PASS 23/23 (spaces, Bangla, emoji,
  special characters, generated cache/provider IDs, embedded-name preference,
  legacy fallback, locked labels); backup crypto harness PASS 12/12 (embedded
  filename round trip, no plaintext filename in header, wrong password/tamper
  rejection, Hardware ID same/different device, password validation).
  On-device/UI file-picker testing with the exact screenshot file is NOT
  TESTED (no adb/device transport from Termux). Changes are filename-only;
  backup crypto, Hardware ID checks, format, credentials and UI styling are
  unchanged.
- **v1.0.78** stability fixes: local release build, `lintRelease` (0 errors)
  and APK verification PASS (`dist/bd-all-net-1.0.78-release.apk`,
  89,812,723 bytes,
  SHA-256 `7ca640ed639bd51b760ad9fc1dc0d472f65b06a4200e25e27ac49c3cedae89d2`,
  package `com.bdallnet.vpn`, versionCode 79 / versionName 1.0.78, minSdk 28,
  targetSdk 35, `arm64-v8a` + `armeabi-v7a`, v2 signer `acfc3a7c…62d7d` same
  as prior releases). JVM harness PASS 6/6 covering 32-bit sequence-wrap
  ordering, single-head RTT timeout retransmit pacing, ACK head advance and
  cumulative-ACK RTT sampling. On-device 10-minute sustained throughput/latency
  benchmarks for VLESS and SlowDNS RX/VX/FT, and Android 9–17 runtime/UI
  testing, are NOT TESTED (no adb/device transport from Termux); no speed
  gain is claimed without those measurements.
- **v1.0.77** update-system fix: local release build, `lintRelease` and APK
  verification PASS; GitHub Release `v1.0.77` published from a draft and
  live-verified (`bd-all-net-1.0.77-release.apk`, 89,813,607 bytes,
  SHA-256 `de143d69869e37f4ff0a05eb3fa66aba891c402465347d565a1c0d80c14769b9`,
  package `com.bdallnet.vpn`, versionCode 78 / versionName 1.0.77, minSdk 28,
  targetSdk 35, `arm64-v8a` + `armeabi-v7a`, v2 signer `acfc3a7c…62d7d` same
  as prior releases). Live latest-release API, `latest.json`, asset `size`/
  `digest`, HTTPS 302 redirect download and full-file SHA-256 consistency
  PASS; legacy v1.0.75 update path now reaches HTTP 200 on the live asset.
  On-device Settings/installer UI and Android 9–17 runtime testing NOT
  TESTED (no adb/device transport from Termux).
- Kotlin compilation and APK packaging: PASS (release). **v1.0.48**
  release build: `dist/bd-all-net-v1.0.48-release.apk` (34,653,159 bytes,
  SHA-256 `e18c7b26848369ff3e8ea8eff15e20092e7bc042eadd7e6b785c0c897f74c031`),
  package `com.bdallnet.vpn`, versionCode 49 / versionName 1.0.48, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` `d52e809b…44a523`
  unchanged. SlowDNS HC AUTO probe timeout 10 s and one retry on failure from
  live FT/RX/VX measurements; no KCP/Xray/Tun2Socks changes (measured no
  consistent gain). Real Termux live-server HC FT/RX/VX and VLESS/VMess WS TLS
  measurements recorded in
  `bd-all-net-evidence/v1.0.48-performance-20261226/`. On-device
  runtime/TUN/UI validation NOT TESTED / BLOCKED from Termux (no adb/device
  transport).
- **v1.0.47**
  release build: `dist/bd-all-net-v1.0.47-release.apk` (34,652,899 bytes,
  SHA-256 `3120dcfd4dabc1f20095d1827e5bb8ab080e2c257945c33d35c595fdcff96872`),
  package `com.bdallnet.vpn`, versionCode 48 / versionName 1.0.47, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. Telegram tab
  now directly opens `https://t.me/TrickbuzzRaselBD/254` in the Telegram app
  or fallback browser; old in-app Telegram screen and its buttons/cards
  removed. Other UI/features unchanged. On-device intent/chooser behavior NOT
  TESTED from Termux (no adb/device transport).
- **v1.0.46**
  release build: `dist/bd-all-net-v1.0.46-release.apk` (34,655,675 bytes,
  SHA-256 `48691c7cd8e5ac380194f87f564a08e2e8bd0b46a63e73e4e8cb82c8c39c06ce`),
  package `com.bdallnet.vpn`, versionCode 47 / versionName 1.0.46, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. Top app-bar
  title auto-fits within available header width (21 sp preserved when it
  fits) so complete `BD ALL NET` shows on one line without ellipsis; logo
  colors, icons, other UI and functionality preserved. On-device rendering
  across screen sizes NOT TESTED from Termux (no adb/device transport).
- **v1.0.45**
  release build: `dist/bd-all-net-v1.0.45-release.apk` (34,653,267 bytes,
  SHA-256 `3df7ade213f88740122f3f43bc0b807198dda1b1626a20e8a6e7f0ce11c8e382`),
  package `com.bdallnet.vpn`, versionCode 46 / versionName 1.0.45, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. Top app-bar
  title `BD All Net` uses logo colors (B green, D red, ALL black, NET red)
  with existing font/size/alignment preserved; all other UI, icons,
  notifications, launcher icon and VPN core unchanged. On-device visual check
  NOT TESTED from Termux (no adb/device transport).
- **v1.0.44**
  release build: `dist/bd-all-net-v1.0.44-release.apk` (34,653,347 bytes,
  SHA-256 `dc55d24d4b83fe918fc93815a3be9deebf6d8fa452207859727de66257ea6ce7`),
  package `com.bdallnet.vpn`, versionCode 45 /
  versionName 1.0.44, APK Signature Scheme v2 verified with the same signer
  certificate (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. VPN notification
  now uses the white monochrome logo status-bar icon and full BD All Net logo
  large icon; launcher icon, UI, notification behavior and VPN core unchanged.
  On-device notification appearance NOT TESTED from Termux (no adb/device
  transport).
- **v1.0.43**
  release build: `dist/bd-all-net-v1.0.43-release.apk` (34,598,799 bytes,
  SHA-256 `9b0bd5b6abff6c97204c057dd1dbf769aa320afba4b404712257961e25774a2c`),
  package `com.bdallnet.vpn`, versionCode 44 / versionName 1.0.43, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. Launcher icon
  assets replaced from the supplied logo (legacy and adaptive, white
  background, centered inside the adaptive safe zone); previous icon assets
  backed up. No app UI, feature, package or protocol change.
- **v1.0.42**
  release build: `dist/bd-all-net-v1.0.42-release.apk` (34,666,943 bytes,
  SHA-256 `0d7273d61533fb5a9fa79e8dfbbeca6adb4befc3a02b24386d0d054b587983ca`),
  package `com.bdallnet.vpn`, versionCode 43 / versionName 1.0.42, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. HC AUTO now
  compares FT/RX/VX with real tunnel probes and selects the fastest working
  mode (TXT/NULL fallback); Tun2Socks removes per-packet address allocations
  and one read-buffer copy; real connectivity probing now reports measured
  ping, jitter and probe loss. No unverified MTU/MSS/TCP/buffer/Xray change.
  On-device mobile/Wi-Fi before/after throughput, latency, jitter, packet-loss
  and stability benchmarking NOT TESTED / BLOCKED from Termux (no adb/device
  transport).
- **v1.0.41**
  release build: `dist/bd-all-net-v1.0.41-release.apk` (34,664,939 bytes,
  SHA-256 `ab875e9c624b482cb0c9c142516754eefb8cef1afc5c5466481ff386bb1f1598`),
  package `com.bdallnet.vpn`, versionCode 42 / versionName 1.0.41, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d`,
  `libdnstt.so` `f8238ad3…150efe` and `libxray.so` unchanged. Upload write
  coalescing in `Tun2Socks` and measured-fastest-first HC AUTO type probing
  added; Home speed/latency values verified as real TUN bytes and real probe
  latency. On-device runtime/throughput/latency benchmarking NOT TESTED from
  Termux (no adb/device transport).
- **v1.0.40**
  release build: `dist/bd-all-net-v1.0.40-release.apk` (34,664,931 bytes,
  SHA-256 `259e91818c13c78148432ca72038293498d03d647289d0df01f1a183533223f5`),
  package `com.bdallnet.vpn`, versionCode 41 / versionName 1.0.40, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Logs screen now live-streams
  useful logs until connected, freezes after `Successfully Connected ✅`, and
  resumes after `Disconnected`. On-device UI verification NOT TESTED from
  Termux (no adb/device transport).
- **v1.0.39**
  release build: `dist/bd-all-net-v1.0.39-release.apk` (34,663,915 bytes,
  SHA-256 `149b8ffb24578e09b9d4de688eda72eaeeeccfc1bcae9ce48a425bab65e40f0e`),
  package `com.bdallnet.vpn`, versionCode 40 / versionName 1.0.39, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Logs screen restored useful
  real-time `TCP connected` / Xray `accepted` / error entries while filtering
  stream noise, duplicates and internal debug chatter. On-device UI
  verification NOT TESTED from Termux (no adb/device transport).
- **v1.0.38**
  release build: `dist/bd-all-net-v1.0.38-release.apk` (34,661,047 bytes,
  SHA-256 `d5a5fb56a2f3245a0c8643f4051d4877b64fbd3280f2c62d4b97547869ebc6ca`),
  package `com.bdallnet.vpn`, versionCode 39 / versionName 1.0.38, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Logs screen now shows only
  `Successfully Connected ✅` and `Disconnected` status cards. On-device UI
  verification NOT TESTED from Termux (no adb/device transport).
- **v1.0.37**
  release build: `dist/bd-all-net-v1.0.37-release.apk` (34,661,947 bytes,
  SHA-256 `a5be17ac29ff693939e377b5ec31531e13462cd5673bbf11bdbba161c3b6bdbb`),
  package `com.bdallnet.vpn`, versionCode 38 / versionName 1.0.37, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Performance, stability,
  real connectivity verification and bounded auto-reconnect added; compile
  PASS. On-device runtime/network verification NOT TESTED from Termux (no
  adb/device transport).
- **v1.0.36**
  release build: `dist/bd-all-net-v1.0.36-release.apk` (34,646,571 bytes,
  SHA-256 `7e689d9aee8f553df9e4a7e6be17ae0cdb30edfa20b5ed702cfa06c3e669bf81`),
  package `com.bdallnet.vpn`, versionCode 37 / versionName 1.0.36, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Official BD All Net launcher
  icon added at all densities plus adaptive icon assets.
  On-device launcher verification not run from Termux.
- **v1.0.35** release build: `dist/bd-all-net-v1.0.35-release.apk` (34,415,891 bytes,
  SHA-256 `0fa97971763ab2fd8d125d2b1dce7a902c761edf5ef9d0b8b4dd58d085936c2c`),
  package `com.bdallnet.vpn`, versionCode 36 / versionName 1.0.35, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Home active-server expiry pill
  badge added.
  On-device UI verification not run from Termux.
- **v1.0.34** release build: `dist/bd-all-net-v1.0.34-release.apk` (34,415,983 bytes,
  SHA-256 `68d9f598a20285622677934f532175b55a43880d3df1847e58ab418f4745c452`),
  package `com.bdallnet.vpn`, versionCode 35 / versionName 1.0.34, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Export Config saves/loads the
  password via Android Keystore-backed AES-GCM storage.
  On-device Keystore/UI verification not run from Termux.
- **v1.0.33** release build: `dist/bd-all-net-v1.0.33-release.apk` (34,413,623 bytes,
  SHA-256 `abac8a0a07b418e3ad9baf23805f23459d1fc30e73f9c113b4892d664d67ac2d`),
  package `com.bdallnet.vpn`, versionCode 34 / versionName 1.0.33, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Export Config security mode cards
  reordered only (Password Only Lock above Hardware ID Lock).
  On-device UI verification not run from Termux.
- **v1.0.32** release build: `dist/bd-all-net-v1.0.32-release.apk` (34,413,699 bytes,
  SHA-256 `d5ac66958e0c1b1122275f2182553c12935a375c2cc845171f3135f7c1526301`),
  package `com.bdallnet.vpn`, versionCode 33 / versionName 1.0.32, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Export Config filename input
  starts empty; validation/extension/export flow unchanged.
  On-device UI verification not run from Termux.
- **v1.0.31** release build: `dist/bd-all-net-v1.0.31-release.apk` (34,414,823 bytes,
  SHA-256 `d70ac2a28f1727d0ce8b84e3b8c7cb27da4acbd0ffe40078ac72dfd4b4efbe25`),
  package `com.bdallnet.vpn`, versionCode 32 / versionName 1.0.31, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Logs UI restored with clean
  green connected card and stream begin/end noise filtering.
  On-device UI verification not run from Termux.
- **v1.0.30** release build: `dist/bd-all-net-v1.0.30-release.apk` (34,413,911 bytes,
  SHA-256 `5771c066e5654ffebf94679a183e1078692395723b7897ed325693f913fd7c9a`),
  package `com.bdallnet.vpn`, versionCode 31 / versionName 1.0.30, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Repeated `.bd` imports create
  fresh locked entries; locked entries gain confirmed selected-only deletion.
  On-device UI verification not run from Termux.
- **v1.0.29** release build: `dist/bd-all-net-v1.0.29-release.apk` (34,414,943 bytes,
  SHA-256 `f7c5effeea34d9c7f0e812574116484205c82d447ad41c30a9c11d27605e042d`),
  package `com.bdallnet.vpn`, versionCode 30 / versionName 1.0.29, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Logs screen now shows only clean
  connection status and real measured server ping; raw logs hidden.
  On-device UI/ping verification not run from Termux.
- **v1.0.28** release build: `dist/bd-all-net-v1.0.28-release.apk` (34,412,803 bytes,
  SHA-256 `e89bd57221883b32b9eae63a330586e877ef141baa00e159ca7cafeb45d3a16d`),
  package `com.bdallnet.vpn`, versionCode 29 / versionName 1.0.28, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Export Config now accepts a
  custom backup file name (default `bd-all-net-backup`, `.bd` appended,
  invalid/empty names rejected) and passes it to Android's folder picker.
  On-device UI verification not run from Termux.
- **v1.0.27** release build: `dist/bd-all-net-v1.0.27-release.apk` (34,412,163 bytes,
  SHA-256 `49c73d8406285889cec08d38abac70409849a992b3a23ee370be2356efcc7f87`),
  package `com.bdallnet.vpn`, versionCode 28 / versionName 1.0.27, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Locked `.bd` imports matching an
  existing unlocked profile now restore as separate full-protection locked
  entries without overwriting or exposing existing credentials. On-device UI
  verification not run from Termux.
- **v1.0.26** release build: `dist/bd-all-net-v1.0.26-release.apk` (34,412,055 bytes,
  SHA-256 `69aac109d3d023866c1086601d62ed7b53d04c9fef43d38b98d9d3df457c63a6`),
  package `com.bdallnet.vpn`, versionCode 27 / versionName 1.0.26, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Locked `.bd` files now show only
  original file name, LOCKED badge, expiry status and lock type; server names
  and config details hidden; edit/delete actions hidden for locked files.
  On-device UI verification not run from Termux.
- **v1.0.25** release build: `dist/bd-all-net-v1.0.25-release.apk` (34,411,579 bytes,
  SHA-256 `af802d2db86fc5b7119710e445b3ef5ced28b04979a22b58138604c5f3f4fc2f`),
  package `com.bdallnet.vpn`, versionCode 26 / versionName 1.0.25, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Only the Servers-screen
  Copy Hardware ID button was removed. On-device UI verification not run from
  Termux.
- **v1.0.24** release build: `dist/bd-all-net-v1.0.24-release.apk` (34,411,407 bytes,
  SHA-256 `69e9e6cf4b7632f823d63e1c5b996b29d95898ab8159a0922eabb2636ad010a3`),
  package `com.bdallnet.vpn`, versionCode 25 / versionName 1.0.24, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`); bundled `libhcslowdns.so` `289c668f…9da97d` and
  `libdnstt.so` `f8238ad3…150efe` unchanged. Locked-profile UI/protection
  implemented; crypto self-test unchanged from v1.0.23. On-device UI/SAF
  verification not run from Termux.
- **v1.0.23** release build: `dist/bd-all-net-v1.0.23-release.apk`
  (34,396,511 bytes,
  SHA-256 `1091b0f9fbd7667f4b2b6f8e699edf98269ad3f0d5c974e08307fae107b3244a`),
  package `com.bdallnet.vpn`, versionCode 24 / versionName 1.0.23, APK
  Signature Scheme v2 verified with the same signer certificate. JCA crypto
  self-test PASS for Hardware ID Lock and Password Only Lock modes, tamper
  rejection, legacy v1 compatibility, unique salt/nonce, and no password bytes
  in file.
- **v1.0.22** release build: `dist/bd-all-net-v1.0.22-release.apk`
  (34,377,295 bytes,
  SHA-256 `f6116243a02aa211576cefdfb79e7543f84d89cc49f40368384ee483e6fdfe94`),
  package `com.bdallnet.vpn`, versionCode 23 / versionName 1.0.22, APK
  Signature Scheme v2 verified with the same signer certificate. One-time
  Telegram welcome screen redesign only.
- **v1.0.21** release build: `dist/bd-all-net-v1.0.21-release.apk`
  (34,290,439 bytes,
  SHA-256 `7a21a2d004668e313de19804ff5bc6e4b023e9e3acf7c2c1e3320c6caa99f0d9`),
  package `com.bdallnet.vpn`, versionCode 22 / versionName 1.0.21, APK
  Signature Scheme v2 verified with the same signer certificate. Encrypted
  `.bd` backup export/import with AES-256-GCM + PBKDF2-HMAC-SHA256; JCA
  crypto self-test PASS.
- **v1.0.20** release build: `dist/bd-all-net-v1.0.20-release.apk`
  (34,276,563 bytes,
  SHA-256 `c6dc7b71b716b06a5aa94960e453cb321a986a012e03592735ac68ebfd8e4672`),
  package `com.bdallnet.vpn`, versionCode 21 / versionName 1.0.20, APK
  Signature Scheme v2 verified with the same signer certificate. One-time
  Telegram join screen (local completion flag only; no membership
  verification).
- **v1.0.19** release build: `dist/bd-all-net-v1.0.19-release.apk`
  (34,270,051 bytes,
  SHA-256 `047fbf645798501118ab22a4274e435739da6884d29ce318a77e9c4bfa048fc5`),
  package `com.bdallnet.vpn`, versionCode 20 / versionName 1.0.19, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`). Home power-button alignment fix only.
- **v1.0.18** release build: `dist/bd-all-net-v1.0.18-release.apk`
  (34,269,723 bytes,
  SHA-256 `ce1d5a35a18668fa816e7828de8e28cf995f15bb4d0acc038d8403f71fb7c306`),
  package `com.bdallnet.vpn`, versionCode 19 / versionName 1.0.18, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`). Premium UI release:
- **v1.0.17** SlowDNS AUTO resolver fix:
  - Automatic resolver probes now discover every non-VPN underlying Android
    network (cellular SIM/carrier DNS first when the VPN owns the default
    route, plus Wi-Fi/ethernet) from `ConnectivityManager` +
    `LinkProperties`, and exclude VPN/TUN networks from both candidates and
    change detection.
  - Probe sockets call `VpnService.protect(DatagramSocket)` and are pinned to
    the selected underlying `Network` with `Network.bindSocket(...)` before
    sending, so public/carrier DNS checks bypass the VPN interface instead of
    failing with `ENETUNREACH`.
  - DNS reachability is tested before selection; public fallbacks are exactly
    `8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`, each tested
    individually through the underlying network.
  - Resolver/nameserver hostnames (including the SlowDNS `server` field) are
    never sent to Android's system resolver. They are resolved as A/AAAA
    through reachable bootstrap DNS over the same bound/protected probe
    socket; the native `dnstt` client only receives IP-literal `-udp`
    resolvers, preventing DNS routing loops.
  - Successful resolver, source and network fingerprint are cached per
    profile; the cache is invalidated/retried on SIM/Wi-Fi/default-network or
    DNS changes. Logs include the underlying network, transport, resolver
    source and bootstrap path. No reachable resolver now fails with an
    explicit "no reachable DNS resolver through the underlying mobile/Wi-Fi
    network" error instead of reporting Connected.
  - Source files: `SlowDnsProbe.kt`, `BdVpnService.kt`, `DnsttRunner.kt`;
    pre-fix backup `bd-all-net-backups/resolver-fix-20261225T160055Z/`.
  - Real Android-device `VpnService` verification (actual DNS queries and
    internet traffic through the VPN) is **BLOCKED** on this Termux-only host
    (no working adb transport to the phone yet; aarch64 `adb` is installed but
    wireless debugging is not enabled/paired). Termux tests cannot substitute
    for that device check.
- **v1.0.16**
  release build: `dist/bd-all-net-v1.0.16-release.apk` (34,253,951 bytes,
  SHA-256 `c92c320eb9166c071317f814561b00e424b8bcd058394ba1d012ba897ba104cf`),
  package `com.bdallnet.vpn`, versionCode 17 / versionName 1.0.16, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`). v1.0.16 deep-optimization/stability release:
  - HC client (`libhcslowdns.so`, SHA-256
    `289c668fd11c45e022311a4b1c4b394cc92447d8e4fb8a8507064db8eb9da97d`):
    fixed a Go 1.23+ timer deadlock in `sendLoop` (`pollTimer.Stop()` false
    followed by a blocking `<-pollTimer.C`, which could freeze the tunnel under
    traffic); replaced with a non-blocking drain. Tuning flags `-kcp-snd`,
    `-kcp-rcv`, `-kcp-nodelay`, `-kcp-interval`, `-kcp-fastresend`,
    `-poll-limit` are available with the measured-good defaults
    (3072/256, interval 10 ms, poll limit 16). Real network sweeps during a
    congested test window were too noisy to justify changing KCP/MTU/poll
    defaults, so defaults are unchanged. All five modes re-verified live:
    SSH banner, `api.ipify.org` -> `51.79.140.12`, `example.com` 200
    (evidence `tb-hc-live-test/e2e-candidate-20261225T153721Z/`).
  - `DnsForwarder`: a single query timeout no longer tears down a shared
    DNS-over-TCP connection while other queries are in flight (it cancels only
    that query and drops the connection only when no queries remain);
    cache keys normalise EDNS trailing options to the DNSSEC DO bit so
    different padding/option bytes do not defeat the cache; worker pool 32→64.
  - `Tun2Socks`: fixed partially overlapping client retransmissions (trim bytes
    already received instead of parking an undeliverable segment in the
    out-of-order map); receive-window updates are now sent as space opens
    (two segments / zero-window reopen) instead of only after half of the
    512 KiB queue drains, removing multi-second upload stalls on slow tunnels.
  - On-device Android `VpnService` traffic routing, YouTube/Facebook/browsing
    and sustained app-level download/upload latency/jitter/loss were NOT
    TESTED (no Android device/emulator attached); IPv6 remains unrouted.
    Backup before these edits:
    `bd-all-net-backups/deep-opt-20261225T151341Z/`.
- **v1.0.15**
  release build: `dist/bd-all-net-v1.0.15-release.apk` (34,246,739 bytes,
  SHA-256 `f13f5b76c19cf4aecac81b1a839d313b7c0553b77ee35a1c445a65bea3d88216`),
  package `com.bdallnet.vpn`, versionCode 16 / versionName 1.0.15, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`). v1.0.15 performance/data-path release:
  - Fixed the SOCKS5 CONNECT request length (`7 + host.length`); the previous
    one-byte-short request made every tunnelled connection fail with
    `IndexOutOfBoundsException`.
  - Added `DnsForwarder` (persistent pipelined DNS-over-TCP per resolver,
    transaction-id matching, bounded-TTL cache, reconnect on failure) wired
    to UDP/53 in `Tun2Socks`; non-53 UDP now returns ICMP port unreachable so
    apps fall back to TCP. Live VLESS WS TLS 443 test from Termux: DNS-over-
    SOCKS baseline was 1,880.8 ms/query with a new connection, 511.7 ms/query
    sequential on one connection, and 1,509.7 ms total for 12 pipelined
    queries; `DnsForwarder` did 12 queries in 787 ms (65.6 ms/query) on the
    warm persistent connection and 2 ms on a cache hit with one SOCKS open.
  - TCP stack fixes in `Tun2Socks`: client MSS/window-scale parsing, SYN-ACK
    MSS/WS negotiation, scaled receive window and peer-window flow control,
    dynamic SRTT/RTO with retransmission backoff, bounded 128 KiB out-of-order
    buffer, 512 KiB receive queue with window updates, safe half-close and
    RST cleanup.
  - Tuned HC client (`libhcslowdns.so`, SHA-256
    `1e56a35ef743af8b722e77859c5327ecd0dc2536b5259bb42b13b9d8c4002df4`):
    KCP `SetWindowSize(3072, 256)`, smux `MaxStreamBuffer` 4 MiB,
    `turbotunnel.QueueSize` 1024, UDP socket buffers 4 MiB. Interleaved A/B
    vs stock (512 KiB download): download mean gains 1.06–1.23× across
    TXT/RX/FT/VX/NULL (TXT 33.5→35.5, RX 31.1→36.0, FT 31.8→38.0,
    VX 23.2→24.8, NULL 28.2→34.7 KB/s); small 8 KiB upload results were
    mixed/noisy, while the longer 1 MiB/16 KiB run showed larger RX/FT/VX
    download and upload gains. Final binary re-verified live in all five
    modes: real SSH banner `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`,
    `https://api.ipify.org` → `51.79.140.12`, `https://example.com/` HTTP 200
    (evidence `tb-hc-live-test/e2e-final-20261225T143650Z/`,
    `tb-perf-fix-20261225/hc_ab.tsv`, `hc_pre2.tsv`, `hc_post.tsv`).
  - Unchanged/baseline VLESS path measured before this release: TLS 443
    download ~583 KB/s vs NonTLS 80 ~610 KB/s (3 MiB), upload ~52 vs
    ~58.5 KB/s (200 KiB), raw no-VPN ~851–1053 KB/s down / ~133–147 KB/s up.
  - On-device Android `VpnService` traffic routing and sustained app-level
    throughput were NOT TESTED (no Android device/emulator attached); IPv6
    remains unrouted. Backup before edits:
    `bd-all-net-backups/perf-fix-20261225T135853Z/`.
- **v1.0.14**
  release build: `dist/bd-all-net-v1.0.14-release.apk` (37,542,903 bytes,
  release build: `dist/bd-all-net-v1.0.14-release.apk` (37,542,903 bytes,
  SHA-256 `e212d29570e63cc3dc62aa51df61334e03bfbcb0ca47662e3dd02c592067ca16`),
  package `com.bdallnet.vpn`, versionCode 15 / versionName 1.0.14, APK
  Signature Scheme v2 verified with the same signer certificate
  (`acfc3a7c…62d7d`). v1.0.14 adds the separate HTTP Custom HC client
  (`lib/arm64-v8a/libhcslowdns.so`, SHA-256 `9d2465d8…44122d`), HC mode/MTU
  in `Profile` + editor + import, HC AUTO probing, SSH banner-first probing
  through the HC demux, and preserves standard SlowDNS. Live Termux evidence
  against the production HC server (`51.79.140.12:53`, UDP 53, AUTO, MTU 1232,
  `slowdns.trickbuzzrasel4.cc.cd`): all five HC modes TXT/NULL/FT/RX/VX
  reached the real SSH banner, and full Xray VLESS WS TLS 443 through the HC
  tunnel returned `{"ip":"51.79.140.12"}` from `https://api.ipify.org` and
  HTTP 200 from `https://example.com/` in every mode (evidence
  `tb-hc-live-test/e2e-xray-20261225T132131Z/`,
  `tb-hc-live-test/hc-go-modes-20261225T131230Z/`). On-device `VpnService`
  traffic routing test was NOT run (no Android device/emulator attached);
  direct VLESS fixes and v1.0.13 behavior are unchanged. Backup before these
  edits: `bd-all-net-backups/hc-integration-20261225T131359Z/`.
- v1.0.13
  release build: `dist/bd-all-net-v1.0.13-release.apk` (30,661,588 bytes,
  SHA-256 `e630689e…3fc3b35a`), package `com.bdallnet.vpn`, versionCode 14 /
  versionName 1.0.13, APK Signature Scheme v2 verified with the same signer
  certificate (`acfc3a7c…62d7d`). v1.0.13 bundles **Xray-core 26.12.22**
  (arm64-v8a; flat outbound settings, verified against the TRICKBUZZ server
  from Termux: VLESS WS TLS 443 with `encryption=none` and VLESS WS NonTLS 80
  with `encryption=mlkem768x25519plus.native.0rtt.g779vILx6j0nvPVy5UfRPcqfVKI38tXxspVWEjWG5kM`
  both returned `172.237.72.214` from `api.ipify.org` and `ok` from
  `/tb-health`). Profiles now persist per-profile `vlessEncryption` (passed to
  Xray instead of hardcoded `"none"`), the Servers tab has **Paste Link /
  Account Text** for raw `vless://`/`vmess://`/`trojan://` links and full
  TRICKBUZZ account cards (WS/TCP with TLS or none; UUID, SNI, WS host/path,
  encryption preserved; xhttp/Reality links are skipped with an explicit
  message), the editor exposes VLESS encryption with client-side validation
  matching Xray's key parser, and SlowDNS HC authentication failures report the
  proprietary `hcauth` incompatibility instead of a generic timeout. (v1.0.14
  above supersedes this with the separate HC client; the bundled standard
  dnstt client still cannot complete HC auth.) On-device `VpnService` traffic test was NOT run (no Android
  device/emulator attached). Backup before these edits:
  `bd-all-net-backups/vless-mlkem-20261224T040727Z/`.
- v1.0.12
  release build: `dist/bd-all-net-v1.0.12-release.apk` (30,214,700 bytes,
  SHA-256 `4ac16227…29ce1b91`), package `com.bdallnet.vpn`, versionCode 13 /
  versionName 1.0.12, APK Signature Scheme v2 verified with the same signer
  certificate (`acfc3a7c…62d7d`). v1.0.12 finishes the automatic resolver
  integration: SIM/carrier DNS candidates are ranked with the active data SIM
  first and other cellular networks after it, AUTO liveness uses a neutral A
  query while the real tunnel check still verifies the selected record type,
  network-change retry now also covers VLESS/VMess/Trojan profiles routed
  through SlowDNS, TLS tunnel probing tolerates IP-literal hosts without SNI,
  and resolver/type status is cleared on disconnect/error so no stale value
  remains. Backup before these edits:
  `bd-all-net-backups/auto-resolver-finish-20261224T033800Z/`.
  v1.0.11 exposes **SlowDNS** as a selectable
  protocol for new profiles (label `SlowDNS`, Server IP/host, Nameserver,
  Public Key, DNS resolver/type, SSH username/password) with real
  Connect/Disconnect, resolver/type probing and logs; existing protocol
  choices and profiles are preserved. v1.0.10 added automatic DNS
  resolver detection improvements: dynamic SIM/Carrier DNS discovery from all
  cellular `LinkProperties` (`ConnectivityManager.allNetworks` +
  `getLinkProperties().dnsServers`), strict preference order (SIM/Carrier DNS
  first, then public 8.8.8.8/8.8.4.4/1.1.1.1/1.0.0.1/9.9.9.9/208.67.222.222/
  4.2.2.1, then saved/custom fallback), real DNS + real tunnel checks for
  every candidate, resolver source label (`SIM/Carrier DNS`, `Public DNS`,
  `Manual DNS`) in logs/UI/selected state, and automatic retry via a cellular
  `NetworkCallback` when SIM/mobile network/link properties change. Manual
  resolver mode is unchanged. On-device resolver discovery, real SIM DNS
  testing, Connect/Disconnect and network-change retry were not run in this
  Termux environment because no Android device/emulator is attached (BLOCKED
  for on-device verification; compile/sign/checksums PASS). v1.0.9 added
  genuine HTTP Custom mapping: `RX` → QTYPE 65 (`-type HTTPS`) and `VX` →
  QTYPE 64 (`-type SVCB`) using the HTTP Custom-compatible SVCB/HTTPS layout;
  AUTO probes include RX (HTTPS) alongside SVCB. `FT` (QTYPE 48) and `ST`
  (QTYPE 65296) remain disabled because the bundled client rejects them.
  v1.0.8 fixed the Connect/Disconnect lifecycle.
- Core binaries: Xray 26.11.9 runs and opens its SOCKS inbound; dnstt-client
  starts a session; generated Xray configs pass `xray run -test`.
- Historical (pre-v1.0.14 standard dnstt client) record-type matrix against a
  real local `slowdnsxc` server (open source, HTTP Custom SVCB/HTTPS layout)
  and a TCP banner upstream: TXT, NULL,
  A, AAAA, NS, CNAME, MX, SRV, SVCB (`-type SVCB`, wire QTYPE 64), HTTPS
  (`-type HTTPS`, wire QTYPE 65) and AUTO PASS with `SSH-2.0-TESTBANNER`.
  RX resolves to `-type HTTPS` (QTYPE 65) and VX to `-type SVCB` (QTYPE 64),
  so both PASS against that server; the raw bundled client rejects literal
  `-type RX/VX/FT/ST` and numeric `-type 48/65296/64/65/16/10` with
  `unsupported record type`. Against the `slowdnsxc` server, raw QTYPE 64/65
  and TXT/NULL answer, while raw QTYPE 48/65296 return NXDOMAIN. The HC
  proprietary server rejects both the bundled client and `slowdnsxc` with
  `HC release authentication failed`; HC-auth server compatibility is
  BLOCKED. The bundled client's own `-type AUTO` is an alias for SVCB, so the
  app resolves AUTO by probing each supported type and passes the selected
  explicit type to the client.
- Verification evidence (local Termux temp dir
  `/data/data/com.termux/files/usr/tmp/opencode/`): `recordtype-e2e-run1.txt`,
  `qtype-verify-20261221.txt`, `qtype-capture-20261221.txt`,
  `sxc-qtype-20261221.txt`, `hc-bundled-https-20261221.txt`,
  `hc-bundled-svcb-20261221.txt`; APK build logs
  `bdallnet-build-1.0.9.log`, `bdallnet-build-1.0.10.log`, signature/SHA
  `bdallnet-1.0.10.sha256`.
- In-app update pipeline against the live GitHub Release `v1.0.6` (from
  installed v1.0.5, versionCode 6): PASS 28/28 - manifest HTTPS fetch reports
  1.0.6/7 with the v1.0.6 APK URL, downloaded APK is 30,192,112 bytes and its
  SHA-256 matches the manifest (`c06ea3f8…37f3c`), package is
  `com.bdallnet.vpn`, versionCode 7 > 6, signature verifies (APK Signature
  Scheme v2), and the signing certificate matches v1.0.5
  (`acfc3a7c…62d7d`). On-device tapping through Android's package installer
  was not executed in this Termux environment; existing app data is preserved
  by an in-place signed APK update.
- On-device end-to-end tunnel tests (requires a live VLESS/VMess/Trojan/SSH/
  SlowDNS server and a physical arm64 device): not run in this environment.
