# BD All Net

Native Android VPN client (Kotlin + Jetpack Compose) with a Teal/White UI, a real
`VpnService`, real traffic counters and real protocol cores.

## What it does

| Area | Implementation |
|---|---|
| UI | Jetpack Compose + Material 3. Home (connect orb, live speed panel, active server card), Servers (add/edit/delete/select), Logs, Telegram, Settings dialog. |
| VPN | `BdVpnService` extends `android.net.VpnService`. Captures IPv4 through a TUN device (`10.111.0.2/32`, default route, DNS 1.1.1.1 / 9.9.9.9). |
| Data path | `Tun2Socks` (pure Kotlin) terminates TCP in-process, forwards each flow through the active proxy connector, and carries DNS-over-TCP through the same tunnel. |
| Counters | Speed and totals are measured from bytes read/written on the TUN device — nothing is simulated. |
| VLESS | Xray-core outbound, TCP or WebSocket, TLS or none. |
| VMess | Xray-core outbound, AEAD (`alterId` 0 recommended), TCP or WebSocket, TLS or none. |
| Trojan | Xray-core outbound, TCP or WebSocket, TLS or none. |
| SSH | sshj, every flow becomes a real SSH `direct-tcpip` channel. |
| SlowDNS | Real `dnstt-client` process (DNS tunnel over UDP/53 to a `dnstt-server` whose target is SSH), with SSH inside the tunnel. DNS Resolver supports Automatic (real DNS + tunnel connectivity probe) or Manual; DNS Type supports Automatic or manual DNSTT/TXT (plus NULL, ST, FT, RX, VX, A, AAAA options that are probed and honestly rejected because the bundled dnstt core only tunnels TXT). |

No license key, account gate or trial timer exists anywhere in the app.

## Screens

- **Home** — connect/disconnect orb, state line, live download/upload speed and
  session totals, active server card with protocol + validity chip.
- **Servers** — profile list; protocol-aware editor; validation before saving;
  delete confirmation; tap to make a profile active. SlowDNS profiles include
  DNS Resolver (Automatic / Manual) and DNS Type (Automatic / manual) settings,
  persisted with the profile, plus a real "Test resolver & DNS type" probe.
- **Logs** — real messages from Xray, dnstt, sshj and the tun data path.
- **Telegram** — opens the community channel.
- **Settings** (gear on Home) — Hardware ID (hashed `ANDROID_ID`), copy button,
  Background Running (battery-optimisation settings), Check for Updates
  (`BuildConfig.UPDATE_MANIFEST_URL`; no channel is configured by default),
  version/build line.

## Project layout

```
app/src/main/java/com/bdallnet/vpn/
  MainActivity.kt            Compose entry point
  ui/                        theme, AppRoot, screens, dialogs
  model/Profile.kt           protocol enum + profile model
  data/                      ProfileRepository, LogStore
  vpn/BdVpnService.kt        VpnService + foreground notification + counters
  vpn/Tun2Socks.kt           IPv4/TCP/UDP data path
  vpn/VpnStatus.kt           observable connection state
  net/Connectors.kt          SOCKS5, SSH (sshj), direct
  core/XrayRunner.kt         generates Xray config, supervises the process
  core/DnsttRunner.kt        supervises dnstt-client
  util/Util.kt               formatting + Hardware ID
app/src/main/jniLibs/arm64-v8a/
  libxray.so                 Xray-core 26.11.9 (official android arm64 build)
  libdnstt.so                dnstt-client (built from upstream source with Go)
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
`bd-all-net-v1.0.0-release.apk`, 30,471,720 bytes,
SHA-256 `79203a844190a509b9bd4ec0b7b42dfb874a9aec3b9508128e3fa20c3fcdc506`.
The build is `arm64-v8a` only because both cores are arm64 binaries.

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

## Core provenance

| File | Source | SHA-256 |
|---|---|---|
| `libxray.so` | Xray-core v26.11.9 `Xray-android-arm64-v8a.zip` from GitHub releases | `dbfe83c136ebb58635f5ad4e21d1df077473aa6fc4bfa1b7ee193516d0af8255` |
| `libdnstt.so` | built with `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` from `https://www.bamsoftware.com/git/dnstt.git` (`./dnstt-client`) | `db6b91337ebe6dc3d229c4b5a237719be32f061ea2bf278c8532da98a9fbc0d4` |

Xray outbound configs were validated with `xray run -test` (VLESS/VMess/Trojan,
WebSocket + TLS) against the shipped binary. Note that Xray 26.x removed
`allowInsecure`, so profiles are expected to present a valid certificate.

## Protocol notes and current limits

- **SlowDNS** requires a working `dnstt-server` (SlowDNS server) configured to
  forward to SSH, plus its 64-hex server public key, tunnel domain and SSH
  credentials. Resolver defaults to `<server>:53` when left empty.
- **SSH** uses password authentication.
- **VLESS/VMess/Trojan** support TCP and WebSocket with TLS or no TLS. gRPC,
  XHTTP, Reality and Shadowsocks are not exposed in this build.
- **Traffic** is proxied for IPv4 TCP and DNS (UDP/53 → DNS-over-TCP through the
  tunnel). Other UDP (e.g. QUIC) is dropped by the data path; apps fall back to
  TCP. IPv6 is not routed.
- **Check for Updates** reads the latest GitHub Release manifest at
  `https://github.com/rasel0244/bd-all-net/releases/latest/download/latest.json`
  (override for testing with `-PupdateManifestUrl=…`). It compares the manifest
  `versionCode` with the installed build, downloads the HTTPS APK into app
  cache, verifies its SHA-256, size, package name, version and signing
  certificate, then opens Android's own package installer. Installing requires
  the user to allow "install unknown apps" for BD All Net; the app never
  installs silently.
- Hardware ID is a one-way SHA-256 prefix derived from `ANDROID_ID`; no
  license-key or server-side identity check exists.

## Testing status

- Kotlin compilation and APK packaging: PASS (debug + release).
- Core binaries: Xray 26.11.9 runs and opens its SOCKS inbound; dnstt-client
  starts a session; generated Xray configs pass `xray run -test`.
- On-device end-to-end tunnel tests (requires a live VLESS/VMess/Trojan/SSH/
  SlowDNS server and a physical arm64 device): not run in this environment.
