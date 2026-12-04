# v0.7 mobile profile import

The development SDK imports Hysteria 2 share links and standard WireGuard
configuration text through one Rust parser, originally added in C ABI **1.5**.
The current development importer also accepts Trojan, SS2022, VMess and
[SOCKS5 links](socks-profile-import.md) (ABI **1.13**) and
[HTTP/HTTPS proxy links](http-profile-import.md) (ABI **1.14**) and
[VLESS links](vless-profile-import.md) (ABI **1.17**).
The version-specific observations below describe the original v0.7 increment.
Current source support does not imply that a matching SDK binary is published
or claim complete upstream feature parity.

## API and ownership

`xray_profile_import_json` takes a UTF-8 byte span containing:

```json
{"format":"hysteria2","text":"hy2://example-password@server.example#Example","name":"Example","dnsServers":[]}
```

`format` is `vless`, `http`, `socks`, `trojan`, `shadowsocks2022`, `vmess`, `hysteria2` or
`wireguard`. Despite its name, `shadowsocks2022` also imports SIP002 links with
the classic AEAD methods; an older library rejects them with a configuration
error. `name` and `dnsServers` are optional;
unknown/duplicate fields are errors. The result is:

```json
{"schemaVersion":1,"name":"Example","serverAddress":"server.example","configJSON":"...canonical core JSON..."}
```

Call with `buffer=NULL, buffer_len=0` to obtain the required UTF-8 byte count in
`written`. It excludes the terminating NUL; allocate `written + 1` for the second
call. A short buffer returns `BUFFER_TOO_SMALL`, reports the required count and
leaves the buffer untouched. Other errors set `written=0` and leave the buffer
untouched. Input/output spans must be disjoint, valid and stable during a call.
Use the usual initialized error slot and `xray_error_free` ownership contract.

No core handle, runtime, socket, DNS lookup, file read or command execution is
needed. Rust validates the generated JSON and rejects any diagnostic except two
warnings. One is on a REALITY fingerprint that v26.10.21 servers refuse, since
older servers accept that profile as imported. The other is on a WireGuard
`remoteDNS` that no peer routes, since wg-quick also sends such DNS outside the
tunnel. The FFI also constructs an unstarted core to validate typed runtime
policy and cryptographic identities, including unusable/duplicate WireGuard peer
keys. The lower-level `xray_config::profile_import` API alone performs config
parsing, not the latter runtime validation. Import does not verify a remote
endpoint or certificate.

Capabilities are independent bits: `HYSTERIA2_OUTBOUND` (16),
`WIREGUARD_OUTBOUND` (17), `PROFILE_IMPORT` (18), under the
`XRAY_FFI_CAPABILITY_` prefix. Import requires ABI major 1, minor >=5, the import
bit and the selected protocol bit for the original formats. SOCKS requires minor
>=13 and `SOCKS_PROFILE_IMPORT` (26); HTTP/HTTPS requires minor >=14 and
`HTTP_PROFILE_IMPORT` (27); VLESS requires minor >=17 and
`VLESS_PROFILE_IMPORT` (30). Each also requires `PROFILE_IMPORT`. Swift/Kotlin
expose `supportsProfileImport` with the format-specific minimum version. For
VLESS the SDKs also keep their own link parsers, which differ from this
importer; see [VLESS share-link import](vless-profile-import.md).
Compile/link the adapter, header and native binary together; checking a bit
cannot make a missing strongly linked symbol loadable in an older artifact.

```swift
import XrayMobileAdapter

if XrayCore.ffiInfo.supportsProfileImport(.hysteria2) {
    let imported = try XrayProfileImporter.profile(from: linkText, format: .hysteria2)
    let profile = imported.clientProfile(providerBundleIdentifier: "example.app.tunnel")
    // Persist profile through the host's existing secure profile store.
}
let importedWG = try XrayProfileImporter.profile(
    from: fileText, format: .wireguard, name: "Private network",
    dnsServers: ["192.0.2.53"] // Supply only when the file has no DNS field.
)
```

```kotlin
if (XrayCore.ffiInfo().supportsProfileImport(XrayProfileFormat.Wireguard)) {
    val imported = XrayProfileImporter.profile(fileText, XrayProfileFormat.Wireguard)
    // imported.configJson is ready for the existing bootstrap/core-load path.
}
```

The host reads the clipboard/file, presents format/name choices and securely
persists the returned config. Existing VLESS import remains available. This
increment adds SDK entry points, not file-picker or sample-app UI changes.
Use the [mobile bootstrap path](v07-mobile-bootstrap.md) before starting a VPN;
the result retains endpoint hostnames and needs the ordinary outer-address pins.

## Accepted source syntax

Hysteria follows the [official URI format](https://v2.hysteria.network/docs/developers/URI-Scheme/)
within the implemented runtime subset:

- `hy2://` and `hysteria2://`, percent-decoded UTF-8 auth (including user/password
  separated by a colon), a host and optional port (443 by default), optional
  terminal `/`, and a percent-decoded display-name fragment. Literal `+` stays
  `+`; percent decoding happens once. Bracketed IPv6 is supported.
- `sni` and `insecure=0`. TLS certificate verification and ALPN `h3` are retained.
  Missing SNI uses the endpoint host. Duplicate decoded keys are errors.
- The v0.8 development branch additionally accepts `obfs=salamander` with
  `obfs-password` (4..4096 UTF-8 bytes); 0.10.0 also accepts `obfs=gecko` with
  the same password rules, mapped to a Salamander mask with `packetSize`
  `512-1200`, the sizes Hysteria's client uses for Gecko links. It accepts
  comma-separated/range ports in the
  authority or the `mport` query extension. An authority range and `mport`
  cannot both be supplied. At most 65535 expanded ports are retained, including
  duplicate weights. The default hop interval is 30 seconds. These options map
  to Xray `finalmask.udp` and `finalmask.quicParams.udpHop`; they are not part of
  the published v0.7 importer.
- `pinSHA256` maps to `tlsSettings.pinnedPeerCertSha256`. It takes Hysteria's
  spelling (hex, `:` or `-` separators, any case) and Xray's comma-separated
  list; each value must decode to 32 bytes. A pin is checked as Xray checks
  it: a matching leaf certificate is accepted without CA or name checks, so a
  self-signed server imports, and a matching CA certificate becomes the only
  trust anchor. Hysteria's own client also runs the CA check unless
  `insecure=1`. `insecure` takes Go's `strconv.ParseBool` spellings (`1`,
  `true`, `0`, `false` and so on), as Hysteria's client does; a true value
  imports only with a nonempty pin, where it changes nothing. An empty
  `pinSHA256` means no pin.
- `fm`, Remnawave's percent-encoded JSON of the host's `finalMask`, becomes
  `streamSettings.finalmask`, validated like canonical JSON; masks the core
  does not implement fail with an error naming `fm`, and an empty `fm` is
  absent. The profile dials with ChromeParrot, as an Xray-core client does,
  unless the mask sets `quicParams.disableChromeParrot`; the import adds the
  link's port hopping as an `udphop` mask after the others, the only place
  Xray-core dials it (a second hopping mask in `fm` is refused). Remnawave
  also writes the mask's
  Salamander entry as `obfs`/`obfs-password` for Hysteria's own client, which
  ignores `fm`: with both present, `fm` must contain a Salamander entry with
  the same password (with `packetSize` exactly when `obfs=gecko`), which
  appears once; a mismatch fails with an error naming `obfs`, since the two
  clients would otherwise connect differently.
- A true `insecure` without a pin, other `insecure` values, ECH, other
  obfuscation modes, bandwidth parameters and every unknown query field fail explicitly. Settings are never silently dropped to weaken verification or
  change the transport. Scoped IPv6 and nontrivial URL paths are unsupported.

WireGuard syntax follows [wg(8)](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg.8)
and [wg-quick(8)](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg-quick.8):

- One `[Interface]` followed by 1..8 `[Peer]` sections, case-insensitive field and
  section names, whitespace/CRLF and `#` comments. Address, DNS and AllowedIPs
  may repeat or contain comma-separated lists; duplicate scalar fields fail.
- Required interface `PrivateKey` and 1..2 `Address` values; optional `MTU`
  (default 1420, accepted 1280..1420). Core validation enforces address families
  and usable identities. File keys must be padded standard base64 encoding
  exactly 32 bytes, including optional `PresharedKey`.
- Every peer needs `PublicKey`, `Endpoint` with explicit port and nonempty
  `AllowedIPs`. `PersistentKeepalive` accepts 0..65535 seconds or `off` (default
  0). Order, overlapping prefixes and per-peer PSKs are preserved.
- Default/no-op values `ListenPort=0`, `FwMark=0`/`off`, `Table=auto`, and
  `SaveConfig=false` are accepted. Non-default values, hooks, custom table
  policy, unknown sections/fields and Amnezia extensions fail. Import never
  executes hooks. IPv4-mapped IPv6 prefixes and scoped endpoint literals fail.
- `Reserved`, which WARP profile generators add under `[Interface]` or
  `[Peer]`, becomes the outbound's `reserved`: three decimal bytes separated by
  commas, optionally in brackets (`1, 2, 3`, `[1,2,3]`), or padded standard
  base64 of three bytes (`AQID`). Xray-core's `reserved` belongs to the outbound,
  so every `Reserved` line in the file must carry the same bytes; other lengths
  and values fail.

## DNS and routing

Hysteria output has one default proxy outbound and an IPv4 FakeIP pool
(`198.19.0.0/16`, 32768 entries, TTL 60), allowing remote destination resolution.
Explicit `dnsServers` instead creates a real DNS configuration. TLS names and
auth are kept separately from the eventual bootstrap addresses.

WireGuard requires real DNS: 1..8 literal IP servers from the file's `DNS` or
the request's `dnsServers`. Supplying both is an error. No public resolver is
inserted. Search domains, hostname/URL resolvers, multicast/unspecified/scoped
IPs and mobile tunnel/DNS anchor addresses are rejected.

WireGuard output selects the proxy only for the union of `AllowedIPs` and uses
Freedom outside those ranges. `0.0.0.0/0` and `::/0` cover their respective
families; split routes remain split routes. DNS-server traffic follows those
same IP rules. `IPOnDemand` resolves domain destinations before IP matching;
there is no sniffing destination rewrite or FakeIP that could bypass the
explicit prefix policy. Addresses outside AllowedIPs, including DNS servers,
use the direct path. This is not a kill-switch profile: the host must show that
split-routing behavior when presenting an imported config.

## Limits and secrets

Source text is capped at 64 KiB; request/result JSON at 256 KiB each; display
names at 1..128 UTF-8 bytes without control characters or bidi embeddings,
overrides and isolates (U+202A..U+202E, U+2066..U+2069); Hysteria auth at 4096
bytes and query entries at 16; WireGuard prefixes at 256 across all peers.
Malformed Unicode, NULs, keys, ports, CIDRs and ambiguous input fail with static
errors that never echo credentials. Kotlin rejects unpaired UTF-16 surrogates
instead of accepting the JVM encoder's replacement characters.

Imported profile descriptions/debug output are redacted. Explicit config
properties contain secrets. Rust zeroizes owned request text, percent-decoding
buffers, guarded config values and serialized config/result; JNI and SDKs clear
their owned transfer buffers on success and failure. This is best-effort
ownership cleanup, not a promise to erase all serde/JSON/framework/compiler
temporaries, immutable JVM/Swift strings or caller copies. Hosts must avoid
logging the config and use their established credential storage and input
cleanup paths.

## Verification

Shared synthetic fixtures live in `tests/fixtures/profile-import`. Parser and
FFI tests cover successful import, bounds, negative options, crypto policy,
error redaction, exact output sizing, non-overwrite and concurrent calls.
Swift tests invoke the current Rust library and load both results into a core;
Kotlin has injected-boundary tests plus optional real host-JNI integration.

```sh
cargo test --locked -p xray-config -p xray-ffi --tests
swift test --disable-sandbox --package-path platform/apple \
  --filter 'XrayProfileImporterTests|XrayPacketTunnelPumpTests|XrayMobileDNSPreflightTests|XrayPacketTunnelProviderTests'
platform/android/gradlew -p platform/android :xraymobile:testDebugUnitTest
# Requires configured JAVA_HOME and Android SDK. Builds current host Rust/JNI.
scripts/test-profile-import-jni.sh
```

`profile_import` is included in the extended pinned-nightly fuzz campaign,
with raw URI/config and JSON-request seeds. Artifact checks compile the C
signature and scan the exported native symbol. Run the same package/header
revision together; published 0.6.1 binaries do not provide the new import API.

Observed on macOS arm64, 2026-09-11 UTC: 519 config/FFI tests, 181 selected
Swift tests and all 96 Kotlin tests passed, including two actual JNI/Rust
integration tests. The standalone host-JNI script then passed its seven import
tests. Strict config/FFI Clippy, Rust formatting, C-header compilation, exported
symbol scan, mobile-toolchain/fuzz script guards and all 13 public-fixture
checks passed. A 30-second pinned-nightly fuzz run completed 419489 inputs with
no crash. Swift used a temporary debug macOS-arm64 XCFramework; JNI used the
current host library. These runs did not build or publish mobile release assets.

Host checks do not replace Apple/Android cross-compilation or physical-device
lifecycle, reconnect and memory acceptance, nor independent native-server
interoperability. Those remain v0.7 release work.
