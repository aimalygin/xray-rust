# C ABI

The canonical interface is
[`crates/xray-ffi/include/xray_ffi.h`](../crates/xray-ffi/include/xray_ffi.h).
This page explains its lifecycle and ownership rules; the header remains the
source of truth for declarations and enum values.

## ABI version

Call `xray_ffi_version_major()` and `xray_ffi_version_minor()` before creating a
handle. The current ABI version is `1.20`. The checked-in Swift and JNI adapters
reject any major other than `1` and require minor `1` or newer. Their selector
and health methods require the corresponding ABI 1.2 capability bits; their
connection-management methods require the ABI 1.3 capability bit, and routing
policy replacement requires the ABI 1.4 capability bit, before calling optional
symbols. Profile import requires minor >=5, `PROFILE_IMPORT` and the selected
outbound capability for Hysteria2, WireGuard, Trojan, SS2022 or VMess.
SOCKS link import instead requires minor >=13, `PROFILE_IMPORT` and
`SOCKS_PROFILE_IMPORT` (bit 26); see the [format contract](socks-profile-import.md).
HTTP/HTTPS link import requires minor >=14, `PROFILE_IMPORT` and
`HTTP_PROFILE_IMPORT` (bit 27); see the [format contract](http-profile-import.md).
WireGuard carrier rebind requires minor >=6 and `WIREGUARD_OUTBOUND`.
Hysteria carrier rebind requires minor >=7 and `HYSTERIA2_OUTBOUND`.
Hysteria stream limits require minor >=10 and `HYSTERIA_STREAM_LIMITS` (bit 23).
TUN flow admission requires minor >=11 and `TUN_ADMISSION` (bit 24).
The on-demand outbound probe requires minor >=9 and `OUTBOUND_PROBE`.
Cancelling in-flight probes without the teardown latch requires minor >=15 and
`OUTBOUND_PROBE_CANCEL` (bit 28).
Startup-probe preflight requires minor >=12 and `STARTUP_PROBE_PREFLIGHT` (bit 25).
A TUN MTU other than 1500 requires minor >=16 and `TUN_MTU` (bit 29).
VLESS link import requires minor >=17, `PROFILE_IMPORT` and
`VLESS_PROFILE_IMPORT` (bit 30); see the [format contract](vless-profile-import.md).
Setting the runtime's worker threads requires minor >=18 and
`RUNTIME_WORKER_THREADS` (bit 31); see [runtime worker threads](#runtime-worker-threads).
The TUN path counters at the end of `XrayTunStats` are filled from minor >=19;
see [TUN path counters](#tun-path-counters).
Reporting a network change with one call requires minor >=20 and
`NETWORK_CHANGE` (bit 32); see [network changes](#network-changes).

An incompatible function signature, enum representation, ownership rule, or
required struct layout requires a major version change. Consumers should
compile against the header shipped with the exact native artifact and should
not infer compatibility from the Rust crate version.

Within one major, the minor version is additive. A newer minor may add symbols,
enum values, capability bits, or append-only fields governed by an explicit
size negotiation rule. It does not remove or reinterpret an older surface.

`xray_ffi_capabilities()` returns a 64-bit mask describing the optional
surfaces present in the loaded library. Use the `XRAY_FFI_CAPABILITY_*` values
from the header and preserve/ignore unknown bits. A capability bit is added in
the same change as its optional API; it does not override major/minor
compatibility checks. Bits 0 to 30 are constants of the `XrayFfiCapability`
enum. A C enum constant is an `int`, so bits from 31 on are 64-bit macros
instead (`#define XRAY_FFI_CAPABILITY_RUNTIME_WORKER_THREADS 0x80000000ULL`,
`#define XRAY_FFI_CAPABILITY_NETWORK_CHANGE 0x100000000ULL`), which Swift
imports as `UInt64`.

## Offline profile import

ABI 1.5 adds `xray_profile_import_json`, a handle-free, bounded UTF-8 JSON API
for Hysteria 2 links and WireGuard configuration text. Its two-call output
protocol, supported fields, routing/DNS policy and equivalent Swift/Kotlin
entry points are documented in [mobile profile import](v07-profile-import.md).
Import validates configuration and typed runtime policy without starting the
VPN or contacting the endpoint. The result contains credentials and belongs to
the caller. New bits 16, 17 and 18 respectively advertise Hysteria 2 outbound,
WireGuard outbound and this import surface; they do not claim full upstream
option coverage or device acceptance.

## Recommended lifecycle

### Network changes

ABI 1.20 adds `xray_core_network_changed(handle, wireguard_accepted,
quic_accepted, error)` and capability bit 32, `NETWORK_CHANGE`: the host's one
report that the OS network changed, Wi-Fi to cellular or back. It makes the
two rebind requests described below and returns their counts, so a host that
calls it needs neither `xray_core_rebind_wireguard` nor
`xray_core_rebind_hysteria`. The counts keep their meaning: requests accepted
and coalesced, not sockets bound, paths validated or connections that survive.

A rebind moves what can move, a QUIC connection or a WireGuard session. A TCP
connection cannot, and one whose interface is gone reports nothing: kept for
the next flow, it would be handed over and fail there after a timeout. So the
call also retires everything the core keeps of the old network between flows:

- Pooled connections: Mux.Cool and XUDP, gRPC, XHTTP over HTTP/1.1 and HTTP/2
  (its xmux slots), an HTTP outbound's shared HTTP/2 connection, MASQUE
  tunnels over HTTP/2, and an XDRIVE storage's HTTP/1.1 and HTTP/2
  connections. One that carries no flow closes. One that carries flows takes
  no new flow, keeps the ones it has until they end or fail on the dead
  network, and then closes. A connection being dialed across the call is not
  kept either: it serves the flow that asked for it and no other, and a gRPC
  or QUIC dial is abandoned for one on the new network.
- The connections VLESS `testpre` opened ahead close, and none is opened until
  the next flow asks, towards the addresses resolved for that flow.
- Cached DNS answers for destinations and servers are dropped, name errors and
  the stale answers of `serveStale` included; a lookup in flight across the
  call still answers its caller and is not cached.
- Persistent DNS connections: DNS over HTTPS and DNS over QUIC are dropped;
  DNS over TCP and TLS is closed when the next query or the idle sweep finds
  it, and no query is sent on a connection of the old network.

No flow is closed, and nothing is dialed, probed or warmed up: when and
whether to do that after a change is the host's decision. Not touched: FakeDNS
mappings, the answers a WireGuard or MASQUE tunnel resolved through itself,
routing, and the tunnels of a VLESS reverse bridge, which notice the loss as
before. Routing includes the outbound already chosen for a flow and the `dns`
outbound the TUN remembers for a client socket's queries: the socket's next
query goes to the same outbound, on a connection opened after the call. A flow
on a stream transport that was in progress ends on its own, by its idle
timeout or when the dead socket reports.

The call is nonblocking and needs no Tokio context. A second call finds nothing
kept and coalesces its rebinds, but a QUIC connection still being dialed starts
over at every call, so report a change of the network once it has settled
rather than every path update: calls that come faster than a handshake takes
hold up the flows that wait for it. Both outputs are required. A null handle or
a null output returns `XRAY_STATUS_NULL_ARGUMENT`, with the output that was
given set to zero.
Unlike the rebind calls, a handle without a loaded configuration returns
`XRAY_STATUS_OK` with zero counts rather than `XRAY_STATUS_CORE_NOT_LOADED`,
and so does a core that is not started or was stopped: a network monitor
outlives configurations, and a report with nothing to act on is not an error.
Calls may run with data-path and snapshot operations but not with core
lifecycle or free operations.

Swift `XrayCore.networkChanged()` and Kotlin `XrayCore.networkChanged()`
return `XrayNetworkChangeResult` (`wireGuardAccepted`, `quicAccepted`) and
require minor >=20 and the capability. The Apple packet-tunnel runtime and
Android's `XrayNetworkChangeCoordinator` make this one call when the loaded
library has it, and the two rebind calls otherwise; their observation,
coalescing and teardown are unchanged. Each pool, the DNS cache, a running
core and both wrappers are tested on hosts. The
[0.13.0 device report](device-results/2026-12-30-v0130-candidate/README.md#checks-of-what-0130-changes)
has Wi-Fi to cellular and back on an iPhone with VLESS + REALITY, Hysteria2,
XHTTP H3 and WireGuard, and Wi-Fi off and on on a Samsung. No phone has made the
move to cellular with a pooled gRPC, XHTTP HTTP/1.1 or HTTP/2, or Mux.Cool
connection.

### WireGuard network changes

ABI 1.6 adds `xray_core_rebind_wireguard(handle, accepted, error)` and Swift
`XrayCore.rebindWireGuard()`. A host network-change notification queues fresh
protected UDP sockets for each live WireGuard client, retaining its authenticated
WireGuard sessions, pending packets, inner TCP/UDP stack and current peer endpoints. It does not
resolve DNS again, synthesize NAT64 addresses, replace routing or restart the
core. The required output count reports accepted coalesced requests, not
completed socket replacements. Unused outbounds stay lazy. A socket bind or
protection failure closes the affected client; it never falls back to an
unprotected socket. Calls may run with data-path/snapshot operations but not
core lifecycle/free operations.

The Apple packet-tunnel runtime observes `NWPathMonitor` changes, coalesces
bursts for 500 ms, and reports the change when the path becomes usable: with
`xray_core_network_changed` from ABI 1.20, with this call and the Hysteria
one before it. Stopping
that runtime cancels the monitor and fences queued callbacks. JNI/Android
network callback wiring is not added by this Apple-specific increment.

### Hysteria network changes

ABI 1.7 adds `xray_core_rebind_hysteria(handle, accepted, error)` and Swift
`XrayCore.rebindHysteria()`. It queues a fresh protected UDP socket on the
connection's Tokio runtime, so the caller needs no Tokio context. The live QUIC
connection, authentication, streams and UDP sessions are retained; Quinn performs
path migration. The Apple observer requests this alongside WireGuard rebinding.

The required count means accepted/coalesced requests, not successful binds or
path validation. A bind/protection/rebind failure closes the client; the core can
create a new session on the next flow. Lazy outbounds stay lazy, and notifications
racing initial authentication are retained. Endpoints and DNS pins are unchanged;
this is not DNS64/NAT64 rebootstrap or Android network-callback integration.
Calls share the WireGuard method's lifecycle and pointer ownership rules.

The same call reaches every other live QUIC carrier of the core: XHTTP, MASQUE
and XDRIVE's storages over HTTP/3 take a fresh protected socket towards the
same peer and keep their streams and tunnels, and the count includes them. No
ABI or wrapper change comes with it: a host that reports network changes for
Hysteria already reports them for these. A connection behind a `realm`, `xdns`
or `xicmp` mask does not move (a realm socket needs a new introduction, the
other two carry nothing over UDP), and neither does mKCP, whose server tells
sessions apart by the client's address. An mKCP connection on its own UDP
socket, plain or behind `realm`, fails with `NetworkDown` at once if the
system now sends its datagrams from another address than at the dial; the
check protects one more socket through the host's protector and sends nothing.
Otherwise it waits for its server: three seconds when it has segments
unacknowledged, fourteen when it is idle, and fails if nothing that only its
own session's server sends arrives in that time. Either way its flows end, and
the next flow dials a new connection. One
over `xdns` or `xicmp` is left alone. The count includes every mKCP connection
told of the change, whether it then survives or fails, and one whose stream
is closed until it has terminated; a count above zero does not mean that
anything moved. A carrier that cannot bind or protect its new socket keeps
the old one.

A QUIC connection cannot change its address before its handshake is done, so
one that is still being dialed at the call, Hysteria's too, is dialed afresh
on a new socket and not counted; a dial does so for up to eight changes. The
flows that wait for it no longer wait for a handshake packet the old dial
would have sent again after 8 or 16 seconds.

A connection and a dial keep the server address they have, and a new network
may not lead there, as when IPv6 is gone. An XHTTP flow that opens after the
change and finds the server at other addresses uses neither: it dials its own,
and the flows that waited in the same xmux slot for the old dial join it.
Hysteria, MASQUE and an XDRIVE storage go on with such a connection until it
times out, and with such a dial until its own time limit; the next dial
resolves the server again.

The host may report the change a little before the path carries datagrams, or
long after the network went away. A moved connection tries the new path again
after an ordinary probe timeout, a few round trips, rather than after the
delay it had backed off to in the outage. A connection of Hysteria, XHTTP or an
XDRIVE storage whose server has been out of reach for longer than the idle
timeout, 30 seconds by default, is given no new flow, as the server may have
dropped it by then: the next flow dials, and the flows the connection has end
with it unless the server answers after all. The time a device sleeps is not
counted, so a connection from before a long sleep is still used for the rest of
its timeout. A MASQUE tunnel is used until its own idle timer ends it.

The development 0.8 Kotlin adapter now exposes both `rebindHysteria()` and
`rebindWireGuard()`, using the same version/capability gates and shared-call
lifecycle protection as Swift. Android hosts own `ConnectivityManager` registration,
usable-network selection, event coalescing and callback teardown; see the
[Android integration notes](../platform/android/README.md#network-changes-and-hysteria-limits).

### Hysteria concurrency limits

ABI 1.10 adds `xray_core_set_hysteria_stream_limits(handle, tcp, udp, error)`
and capability bit 23, `HYSTERIA_STREAM_LIMITS`. Call before config load;
accepted ranges are TCP 1..1024 from ABI 1.20 and 1..256 before it, and UDP
1..128. A library before ABI 1.20 answers a larger TCP value with
`InvalidArgument`. Defaults are 64/128 for every runtime profile (UDP was 32
before 0.11.0). Invalid values leave the previous policy intact. A loaded
handle rejects changes, including after stop; create a new core to change them.

These are per-outbound concurrent-flow limits shared by SOCKS, HTTP, TUN, DNS
and probes using that node, not Xray JSON fields or a device-wide guarantee.
All flows still share one lazy QUIC connection. One that its server may have
dropped in an outage keeps the flows it has, under limits of its own, until
they end, beside the connection that replaces it. Queue sizes, byte budgets,
timeouts and wire protocol are unchanged; admitting more simultaneous flows
can increase memory use. TUN and peer-advertised QUIC limits independently
apply. A new TCP stream past its limit fails without closing existing flows or
opening extra carrier connections. A new UDP session past its limit closes the
least recently active session instead, and that flow ends as at its idle
timeout: UDP has no close, so a flow whose client is done holds its session
until the runtime's idle timeout, and refusing new sessions meanwhile stalled
bursts of short exchanges. Closing a flow releases its slot.

Swift and Kotlin constructors accept optional `XrayHysteriaStreamLimits`.
Omission preserves the existing defaults. An explicit value
requires ABI 1.10 and the new capability. Rust hosts set
`TunRuntimeOptions.hysteria_stream_limits` using validated `HysteriaStreamLimits`.

### Runtime worker threads

Each handle runs its core on its own multi-threaded Tokio runtime, by default
with the available parallelism within 2..=6 worker threads whatever the TUN
runtime profile, as before ABI 1.18.

ABI 1.18 adds `xray_core_set_runtime_worker_threads(handle, worker_threads,
error)` and capability bit 31, `RUNTIME_WORKER_THREADS`. Call it before config
load with 1..=64 workers, or 0 to return to the default. A count that differs
from the current one replaces the handle's still idle runtime; invalid values,
a loaded handle and a runtime that cannot be built leave the previous runtime
and settings in place. If the setter runs inside a Tokio context, the old
idle runtime shuts down in the background. The setter returns with the new
worker count in effect. The CLI runs 2 workers. A host may choose fewer workers
to wake on a battery-bound device, but on Android the socket-protect callback
runs inline on a runtime worker, so a burst of new outbound sockets can occupy
every worker of a small runtime; measure throughput and CPU with protection in
the path before lowering it.

Swift `XrayCore` initializers take an optional `runtimeWorkerThreads: UInt32?`
and Kotlin `XrayCore.create` an optional `runtimeWorkerThreads: Int?`. Omission
keeps the default; an explicit value requires ABI 1.18 and the capability. The
reference VPN integrations take the count from an override of
`XrayPacketTunnelProvider.runtimeWorkerThreads()` or
`XrayVpnService.runtimeWorkerThreads()`, read once per start and given to every
core the start creates; a count outside 1..=64 fails the start before network
settings are applied or the VPN interface is established.

### Core lifecycle

1. Verify `xray_ffi_version_major()` and require a sufficient
   `xray_ffi_version_minor()`.
2. Read `xray_ffi_capabilities()` and select only supported optional surfaces.
3. Allocate a handle with `xray_core_new`.
4. Configure optional pre-load settings:
   - geodata search directory;
   - file logging;
   - startup probe;
   - socket-protection callback;
   - direct TUN fd and its ownership;
   - TCP timing collection;
   - TUN runtime profile;
   - runtime worker threads.
5. Call `xray_core_load_config_json` exactly once successfully.
6. Read `xray_core_config_warnings` and surface non-empty diagnostics.
7. Optionally call `xray_core_preflight_startup_probe` before changing host network
   settings. It uses the loaded config's startup probe and DNS policy without
   binding listeners or starting TUN I/O. Failure leaves host settings untouched.
   The probe is not consumed: when using a separate data-path handle, omit its
   startup probe to avoid running it twice. Call `xray_core_start` on that handle.
8. Use the packet, statistics, diagnostic-event, selector-override,
   outbound-snapshot, and connection-management APIs.
9. Call `xray_core_stop`.
10. Release the handle with `xray_core_free`.

A handle does not support config replacement. Create a new handle for a new
config or a fresh lifecycle. `xray_core_free(NULL)` is allowed and attempts to
stop a live core before releasing it. Once the core has stopped,
`xray_core_free` shuts the handle's runtime down and waits for its threads,
without a limit: when the call returns none of them is inside the
socket-protect callback, and the host may release the callback's `user_data`.
A system DNS lookup (`XRAY_DNS_BOOTSTRAP_MODE_SYSTEM`) cannot be cancelled, so
it runs on a thread outside the runtime, at most 64 at once. One still in
`getaddrinfo` is not waited for: it finishes by itself after the call returns
and calls no host callback.

Compiled geosite and geoip categories are cached for the whole process and
shared by every handle whose config names them, so the next handle a host
creates after a server switch reuses them. `xray_core_load_config_json`,
`xray_core_replace_routing_policy_json` and `xray_core_free` end by releasing
the categories no configuration references beyond a 4 MiB budget kept for
the next handle, whether they succeed or fail, so between calls the unused
categories stay within it. The cache has no C API of its own; see
[geodata](config-compatibility.md#geodata) for what is cached and shared.

## Handles and errors

- `XrayCoreHandle *` is an owning opaque pointer returned by
  `xray_core_new`. Free it exactly once with `xray_core_free`; all other handle
  arguments are borrowed and become invalid after that call.
- Initialize every `XrayError *` slot to `NULL` before passing its address.
  A call may clear/free the previous library-created error in that slot and
  replace it.
- A non-null `XrayError *` is owned by the caller and must be released exactly
  once with `xray_error_free`.
- `xray_error_message` returns a borrowed, read-only NUL-terminated pointer. It
  remains valid only until the owning error is freed or its slot is reused by a
  later call.
- Input strings and packet buffers are borrowed for the duration of the call.
  Output buffers remain caller-owned.

Always check the returned `XrayStatus`; the error pointer adds detail but is not
a substitute for the status. `XRAY_STATUS_NO_PACKET` is an expected polling
result rather than a failure. `XRAY_STATUS_PANIC` indicates that the FFI panic
boundary caught an unexpected Rust panic.

## Configuration warnings

`xray_core_config_warnings` uses a size-query pattern:

1. pass `buffer = NULL` and `buffer_len = 0`;
2. allocate `written + 1` bytes;
3. call again to receive UTF-8 plus the trailing NUL.

`written` excludes the trailing NUL. The function is valid only after a
successful config load and must not overlap lifecycle/configuration operations.

## Outbound selection and health

ABI 1.2 adds two independent capabilities:

| Capability | Optional surface |
| --- | --- |
| `XRAY_FFI_CAPABILITY_OUTBOUND_SELECTION` | Atomic selector override/clear and selection snapshots |
| `XRAY_FFI_CAPABILITY_OUTBOUND_HEALTH` | Read-only outbound health snapshots |

`xray_core_set_outbound_selector_override` validates that both tags name a
loaded selector group and one of its configured members, then atomically
redirects new flows. Existing flows and compiled/shared outbound handlers are
unchanged. `xray_core_clear_outbound_selector_override` restores the group's
configured strategy. Both calls are valid before or after `xray_core_start`.

`xray_core_outbound_selection_snapshot_json` and
`xray_core_outbound_health_snapshot_json` use the same two-pass UTF-8 buffer
contract as configuration warnings. Their documents are versioned separately
from the C ABI so fields can be evolved deliberately. Schema version 1 is:

```json
{
  "schemaVersion": 1,
  "revision": 2,
  "groups": [
    {
      "tag": "automatic",
      "candidates": ["proxy-a", "proxy-b"],
      "overrideTag": "proxy-b"
    }
  ]
}
```

```json
{
  "schemaVersion": 1,
  "revision": 4,
  "outbounds": [
    {
      "tag": "proxy-a",
      "state": "unhealthy",
      "delayMs": null,
      "lastTryUnixMs": 1788220800000,
      "lastSeenUnixMs": null,
      "consecutiveFailures": 2,
      "lastFailureKind": "httpStatus",
      "httpStatus": 503
    }
  ]
}
```

Health states are `unknown`, `healthy`, and `unhealthy`. Failure kinds are
`timeout`, `transport`, `tls`, `io`, `malformedHttpResponse`, and
`httpStatus`; nullable measurement/failure fields are emitted explicitly as
JSON `null`. Snapshot contents are redacted: they expose configured outbound
tags and typed probe results, not target URLs, endpoint addresses, free-form
errors, or credentials. Consumers must reject an unsupported `schemaVersion`
rather than guessing its meaning. The checked-in Swift and Kotlin models do
this decoding and expose equivalent public operations.

## On-demand outbound probe

ABI 1.9 adds `XRAY_FFI_CAPABILITY_OUTBOUND_PROBE` (bit 22) and
`xray_core_probe_outbound_url(handle, url, timeout_ms, outbound_tag, delay_ms,
failure_kind, http_status, error)`. It lets a host measure one outbound when its
own scheduler decides, for example a VPN tunnel heartbeat with immediate
retries or a check after the device wakes. The configured observatory remains
schedule-driven with a fixed 5-second probe timeout, and the startup probe runs
inside `xray_core_start` or explicitly through preflight without reporting its
delay. Bits 19–21 and ABI
1.8 remain reserved for the separate v0.8 client-protocol branch, so merging
that work later cannot reinterpret the probe capability.

The call sends one HTTP(S) `GET` through the startup probe's parser and dial
path: only `http` and `https` URLs without userinfo, fragments, or IPv6
literals are accepted, HTTPS verifies the certificate against the system roots,
and an HTTP 2xx/3xx status line counts as reachable. A null or empty
`outbound_tag` selects the default outbound; otherwise the tag must name a
configured leaf outbound. Routing rules, balancers, and selector overrides are
bypassed, and DNS uses the running core's resolvers, as for the observatory.
`timeout_ms` must be 1 through 60000 and bounds the whole call.

| Status | Meaning | Outputs |
| --- | --- | --- |
| `OK` | The probe ran | `failure_kind` is `NONE` and `delay_ms` is set for a 2xx/3xx status line; otherwise `failure_kind` names the failure, `delay_ms` is 0, and `http_status` is set only for `HTTP_STATUS` |
| `INVALID_ARGUMENT` | Empty or unsupported URL, timeout outside 1..=60000, unknown tag, or no default outbound; no network activity | Zero |
| `RUNTIME_ERROR` | The loaded core is not running, or teardown cancelled the probe | Zero |
| `NULL_ARGUMENT` / `INVALID_UTF8` / `CORE_NOT_LOADED` | Caller contract violation | Zero when the output pointers are valid |

`delay_ms`, `failure_kind`, and `http_status` are required and zeroed on entry.
`failure_kind` is an `int32_t` carrying an `XrayOutboundProbeFailureKind`:
`NONE` (0), `TIMEOUT` (1), `TRANSPORT` (2), `TLS` (3), `IO` (4),
`MALFORMED_HTTP_RESPONSE` (5), or `HTTP_STATUS` (6). The non-zero values match
the health snapshot's `lastFailureKind` categories. `TRANSPORT` includes
outbound construction, dial, and proxy or transport handshake failures, while
`TLS` refers to the probe's own HTTPS handshake. `delay_ms` covers the outbound
dial, optional TLS handshake, request write, and status line, as the health
snapshot's `delayMs` does.

Probe sockets pass through the registered socket-protect callback like other
outbound dials. The probe does not update health snapshots, selector state, the
connection inventory, or outbound accounting. Error messages and runtime debug
log lines never contain the URL host, path, query, or transport error strings.

`xray_core_cancel_outbound_probes(handle, error)` is a nonblocking shared
teardown step in the same capability. It cancels all current and future probes
on that running core. Cancellation returns `RUNTIME_ERROR` with zero outputs,
without publishing a health failure. It is idempotent and a no-op before config
load. Since ABI 1.12 it also cancels current and future startup-probe preflights
on an unstarted core; the legacy probe inside `xray_core_start` is unaffected.
Create a new handle and load its config to enable probes again. Raw C hosts must
cancel, drain shared callers, then acquire exclusive access for stop/load/free;
cancellation alone does not make lifecycle calls safe to overlap a probe.

ABI 1.15 adds `XRAY_FFI_CAPABILITY_OUTBOUND_PROBE_CANCEL` (bit 28) and
`xray_core_cancel_inflight_outbound_probes(handle, error)` for a host that
abandons a probe while the core keeps running, for example when the user
dismisses a health check. It cancels the probes already in flight on that core;
each returns `RUNTIME_ERROR` with zero outputs, the error message
`outbound probe cancelled by the host`, and no health failure. Later probes run
normally, and a probe that starts concurrently with the call may complete. It
is a nonblocking shared call, idempotent, and a no-op before config load or
when nothing is in flight. It is not a teardown step: it does not set the
latch above and does not cancel startup-probe preflights. Kotlin
`cancelOutboundProbes()` and Swift `cancelOutboundProbes()` require minor 15
and the capability.

It is a shared call: it may overlap packet, statistics, snapshot, and other
shared calls, including other probes, but not load/start/stop/free. Each
in-flight call blocks its caller and holds at most one outbound connection, so
hosts should run one heartbeat at a time. Do not call it from a thread that
drives the core runtime, such as the socket-protect callback. The Swift
`probeOutboundURL(_:timeoutMs:outboundTag:)` and Kotlin
`probeOutboundUrl(url, timeoutMs, outboundTag)` methods check the capability,
run under the adapters' data-path gate; lifecycle calls cancel probes before
waiting for shared calls, and return typed results with the health failure kinds.

## TUN MTU

ABI 1.16 adds `XRAY_FFI_CAPABILITY_TUN_MTU` (bit 29) and
`xray_core_set_tun_mtu(handle, mtu, error)`. The host owns the TUN interface, so
the MTU is a runtime option rather than Xray JSON: a tun inbound's
`settings.mtu` is ignored with a parser warning. Set it before config load, in
`1280..=9000`; any other value returns `INVALID_ARGUMENT` and keeps the previous
one, with no clamping, and a call after config load returns `RUNTIME_ERROR`.
The default stays 1500 on every profile. It is a lifecycle call: it must not
overlap any other call on the same handle.

Give the interface the same value (`VpnService.Builder.setMtu`,
`NEPacketTunnelNetworkSettings.mtu`). The core drops packets longer than its MTU
in both directions, so a mismatch loses traffic. A host that finds no `TUN_MTU`
capability keeps both at 1500. Kotlin `XrayCore.supportedTunMtu(requested)` and
Swift `XrayCore.supportedTunMtu(_:)` return the value to use for both, and
`XrayCore.create(..., tunMtu)` / `XrayCore(..., tunMtu:)` apply it; the reference
`XrayVpnService.startXrayTunnel(..., tunMtu)` and the `tunMtu()` override of
`XrayPacketTunnelProvider` do both steps. Size `xray_tun_poll_packets` buffers
by the MTU; the adapters do this from `tunMtu`.

What grows with the MTU:

- each TUN TCP socket's receive buffer is `max(32 KiB, 4 × MSS)` once the
  client has sent data on it (it starts at `max(8 KiB, 2 × MSS)`), because
  Linux, Android and Darwin senders only put whole segments into the window.
  32 KiB already covers MTUs up to 8232; at 9000 it is 35 KiB, at most
  768 KiB more on the `Mobile` profile (256 flows) and 1.1 MiB on `MobilePlus`;
- the DNS response cap (`MTU − 28` or `− 48`), still bounded by the client's
  EDNS size;
- UDP datagrams the host may send. The outbound and any proxy hops may impose
  smaller limits.

Rust allows up to 8192 bytes of UDP payload for length-prefixed VLESS UDP,
Mux/XUDP and Trojan, and 8094 bytes for native VMess. The 8192-byte limits for
native Shadowsocks and SOCKS include their framing. For an IPv4 destination,
that leaves 8153 bytes for `aes-128-gcm`, 8142 for
`2022-blake3-aes-128-gcm` and 8182 for SOCKS. WireGuard and MASQUE subtract
28 bytes for IPv4 or 48 for IPv6 from their tunnel MTU. WireGuard defaults to
1420 bytes and MASQUE uses 1280. Direct freedom and native Hysteria2 add no
smaller local payload limit within the TUN MTU. Hysteria2 fragments UDP over
QUIC datagrams.

Peer limits can differ by direction. In Go Xray v26.11.9, the native
VLESS/VMess XUDP writer sends payloads up to 7526 bytes and the server's Mux
reader accepts up to 8192 bytes. The Go Hysteria2 reader accepts up to 8192
bytes after reassembly. Its writer drops messages exceeding 8192 bytes
including the Hysteria2 header before fragmentation, which leaves up to 8169
bytes of payload for `192.0.2.1:7777`.

When a datagram exceeds the local UDP path limit, the core drops it, keeps
the flow up and increments `udp_oversize_datagrams` (Kotlin
`XrayTunStats.udpOversizeDatagrams`, Swift `udpOversizeDatagrams`). The host
gets ICMP "fragmentation needed" (IPv4) or "packet too big" (IPv6, path MTU
>= 1280) carrying the path MTU. Senders with PMTU discovery can shrink their
datagrams. Others may fragment their next IPv4 datagrams locally, and the TUN
stack drops those fragments. Before ABI 1.16, an oversize datagram could end
the flow or reach the target split in two over length-prefixed VLESS UDP.

When the inner UDP socket's send queue fills in WireGuard or MASQUE, the
relay drops that datagram and keeps the flow open. TUN counts each drop in
`udp_remote_write_errors` and excludes its bytes from
`udp_remote_written_bytes`. TUN and SOCKS both exclude dropped bytes from
outbound uplink totals. A successful write means the inner socket accepted
the datagram. Delivery to the peer remains best effort.

The inbound and outbound packet queues do not grow: they keep their packet
depth and also hold at most `depth × 1500` bytes (at least one MTU), so a jumbo
MTU does not multiply their worst case. At 1500 or less the packet count binds
first, as before.

## Routing-policy replacement

ABI 1.4 adds `XRAY_FFI_CAPABILITY_ROUTING_POLICY_UPDATE`. When present,
`xray_core_replace_routing_policy_json` accepts an Xray JSON document whose
only top-level member is an object named `routing`. The parser uses the same
default, fallback, or exclusive geodata search policy configured on the handle,
so `geosite:`, `geoip:`, `ext-domain:`, and `ext-ip:` references are compiled
before publication.

The update may run before or after `xray_core_start` and affects new flows only.
It may replace ordered rules and `domainStrategy`; the outbound graph, handler
pools, listeners, DNS settings, and existing flows remain unchanged. A
`balancerTag` update must include the loaded balancer definitions so the parser
can resolve the tag, and those definitions must exactly match the immutable
topology. Unknown outbound/balancer tags, changed topology, malformed geodata,
or an out-of-scope top-level member return `XRAY_STATUS_CONFIG_ERROR` without
advancing the active revision.

`xray_core_routing_policy_snapshot_json` uses the standard two-pass UTF-8
contract. Schema version 1 is redacted and exposes no matcher contents:

```json
{
  "schemaVersion": 1,
  "revision": 3,
  "ruleCount": 24,
  "domainStrategy": "ipIfNonMatch"
}
```

`domainStrategy` is `asIs` or `ipIfNonMatch`. The checked-in Swift and Kotlin
adapters expose typed replacement and snapshot APIs and reject unknown snapshot
schema versions.

## Connection management

ABI 1.3 adds `XRAY_FFI_CAPABILITY_CONNECTION_MANAGEMENT`. When present, hosts
may call `xray_core_connection_snapshot_json`,
`xray_core_outbound_accounting_snapshot_json`, and
`xray_core_close_connection`. Both snapshots use the same two-pass UTF-8
contract as the outbound snapshots and currently use schema version 1.

The connection document is an ID-sorted point-in-time inventory:

```json
{
  "schemaVersion": 1,
  "revision": 9,
  "connections": [
    {
      "id": 17,
      "state": "active",
      "inboundTag": "tun-in",
      "outboundTag": "direct",
      "network": "udp",
      "addressType": "ip",
      "address": "127.0.0.1",
      "port": 53,
      "startedUnixMs": 1788220800000
    }
  ]
}
```

States are `opening` and `active`; networks are `tcp` and `udp`; address types
are `ip` and `domain`. Tags are nullable. Targets are intentionally visible to
the owning host because per-connection display and close are the purpose of the
surface; credentials and free-form transport errors are not included.

The accounting document keeps cumulative totals after flows leave the active
inventory and reports the bytes of flows that are still in it:

```json
{
  "schemaVersion": 1,
  "revision": 10,
  "outbounds": [
    {
      "outboundTag": "direct",
      "openedConnections": 3,
      "completedConnections": 2,
      "hostClosedConnections": 1,
      "uplinkBytes": 64,
      "downlinkBytes": 96,
      "activeUplinkBytes": 4096,
      "activeDownlinkBytes": 1048576
    }
  ]
}
```

Byte fields count relayed application payload between the inbound client and
the target: uplink toward the target, downlink back. Transport framing,
encryption and handshakes are not included. `uplinkBytes` and `downlinkBytes`
count completed flows only; a flow adds its bytes once, when it leaves the
inventory. `activeUplinkBytes` and `activeDownlinkBytes` count the bytes relayed
so far by the opening and active flows routed to that outbound, read when the
snapshot is taken. Both pairs are read under the registry lock that moves a
completing flow's bytes from the active to the completed pair, so each byte is
counted exactly once and `uplinkBytes + activeUplinkBytes` (likewise downlink)
never decreases between snapshots. A host builds a per-outbound speed meter by
polling the document and dividing the change of that sum by the interval.

`revision` is shared with the connection document and advances when a flow
opens, becomes active, is asked to close, or completes. Relayed bytes alone do
not advance it, so two documents with the same revision can carry different
active byte counts; a meter must not skip a poll because the revision is
unchanged.

Within schema version 1, documents may gain fields; consumers must ignore
fields they do not know. The active byte fields were added this way, so a
library that predates them omits them. The checked-in Swift and Kotlin models
report them as `nil`/`null` in that case.

`xray_core_close_connection` accepts a nonzero ID from a recent connection
snapshot. It marks the host-close request before signalling cancellation, so a
concurrent flow exit is still attributed correctly. Zero and IDs that are no
longer registered return `XRAY_STATUS_INVALID_ARGUMENT`. A successful call is
idempotent only while that entry remains registered; callers should refresh the
snapshot rather than retrying a disappeared ID. The current registry covers
routed SOCKS TCP/UDP, HTTP TCP, and TUN TCP/UDP sessions. Each SOCKS UDP
`(client, target)` flow owns a separate ID; closing the TCP `UDP ASSOCIATE`
control connection still removes all of its child flows. A UDP DNS query
that the TUN routes to a `dns` outbound is an entry of its own while it is in
flight, not a flow: every query opens and completes one connection of that
outbound, with the query's and the answer's bytes, and closing it cancels the
query. A DNS-over-TCP flow of the TUN and a query the TUN answers without a
`dns` outbound have no entry.

## Threading

Serialize all configuration and lifecycle calls for a handle:

- `xray_core_load_config_json`;
- `xray_core_start` / `xray_core_stop`;
- every pre-load `xray_core_set_*` call;
- `xray_core_free`.

Routing-policy replacement, selector override/clear, connection close, and the
on-demand outbound probe are the exceptions: they use the shared runtime gate
and may overlap packet/statistics calls, snapshot reads, and each other. All
five snapshot calls have the same shared-call behavior. None of these shared
calls may overlap load/start/stop/free.

The header explicitly permits `xray_tun_poll_packets` to run concurrently with
`xray_tun_push_packet`, `xray_tun_poll_packet`, and `xray_tun_stats` on the same
handle. None of those data-path calls may overlap lifecycle/configuration/free.
Use separate output buffers, counters, and `XrayError *` slots for concurrent
calls.

The socket-protection callback may execute on runtime worker threads while the
core is running. It must be fast and thread-safe. Its `user_data` pointer is
borrowed by the core and must stay valid for as long as the loaded core can dial
outbound sockets.

## Packet APIs

`xray_tun_push_packet` copies one raw IP packet into the bounded inbound queue.

What the host writes into the TUN, through `xray_tun_push_packet` or a
[direct TUN descriptor](#direct-tun-file-descriptors), is taken to come from
the host's own network stack, which computed its checksums. The core checks
each IPv4 header checksum and each UDP checksum, but not the checksum of a TCP
segment, as Xray-core's TUN inbound checks none
([TUN checksums](xray-core-differences.md#tun-checksums)). IPv6 has no header
checksum, so nothing of an IPv6 TCP segment is checked. A host that writes
packets other devices sent it, such as tethering through the tunnel or a
gateway for a network, relies on their link layer and its own stack to have
checked them: a segment corrupted after that becomes stream data rather than
being sent again.

`xray_tun_poll_packet` is nonblocking:

- `XRAY_STATUS_OK` returns one packet;
- `XRAY_STATUS_NO_PACKET` writes zero to `written`;
- `XRAY_STATUS_BUFFER_TOO_SMALL` writes the required size and retains the
  packet for the next poll.

`xray_tun_poll_packets` waits up to `wait_ms` for the first packet, then drains
ready packets without waiting. Packets are packed back-to-back; use
`packet_lengths` to split them. The effective batch is bounded by both
`max_packets` and `buffer_len / mtu`.

The event poll functions are diagnostic queues and return
`XRAY_STATUS_NO_PACKET` when empty. Their string outputs are NUL-terminated and
may be truncated to the caller's buffer. The checked-in Swift and Kotlin
adapters both expose typed bounded-drain methods for TCP slow-flow, flow-summary,
remote-write-slow, and open-error events plus UDP slow-flow, response-gap, and
QUIC-blocked events. These methods require the existing
`XRAY_FFI_CAPABILITY_TUN_DIAGNOSTIC_EVENTS` bit; the Kotlin/JNI projection does
not change the C ABI version.

Before `xray_tun_stats`, initialize:

```c
XrayTunStats stats = {0};
stats.struct_size = sizeof(stats);
```

Within ABI major 1, `XrayTunStats` is append-only. The library accepts the
original prefix ending with `tun_fd_write_batch_max_packets` (560 bytes on the
supported 64-bit targets) and writes at most
`min(stats.struct_size, sizeof(XrayTunStats))` bytes. The current layout is 632
bytes on those targets (ABI 1.16 appended `udp_oversize_datagrams`, ABI 1.19
the five TUN path counters); an older caller receives every field in its prefix and
the allocation size in `struct_size` is preserved, so the same object remains
safe to reuse. A future caller's unknown tail remains untouched. Buffers shorter
than the original prefix are rejected with `XRAY_STATUS_BUFFER_TOO_SMALL`.

This prefix rule applies only to append-only growth of `XrayTunStats`. Do not
reuse a header from a different ABI major.

### TUN path counters

ABI 1.19 appends five counters of the TUN packet path, always on in release
builds, so a phone can show how the path spends its turns without a debug
build:

| Field | Counts |
| --- | --- |
| `tun_loop_turns` | wakeups of the TUN runtime loop, the task that owns the packet stack |
| `tun_stack_polls` | passes of the packet stack over its sockets |
| `tun_fd_read_calls` | `read` calls of the [file-descriptor pump](#direct-tun-file-descriptors) |
| `tun_fd_read_would_block` | those that found no packet (`EAGAIN`) |
| `tun_fd_write_calls` | `write`/`writev` calls of the pump, `EAGAIN` included |

They start at zero with the core and wrap modulo 2^64; subtract two snapshots
(with wrapping arithmetic) for the counts in between. Ingress and egress
packets were already counted: `inbound_packets` plus `inbound_dropped_packets`
is what the host or the pump delivered, `outbound_packets` what the core
queued for the TUN, and `tun_fd_write_batch_packets` what the pump wrote.
Packets per loop turn, reads per packet and stack polls per turn follow from
these. The fd counters stay zero on the packet-pump backend. Each task gathers
its counts locally and adds them to the shared counters once per turn (the fd
read counts when the pump returns its next packet), so a snapshot can lag by
one turn. Kotlin `XrayTunStats` and Swift `XrayTunStatsSnapshot` carry them as
`tunLoopTurns`, `tunStackPolls`, `tunFdReadCalls`, `tunFdReadWouldBlock` and
`tunFdWriteCalls`.

## Direct TUN file descriptors

`xray_core_set_tun_fd` must run before config load. Packet formats are:

- `XRAY_TUN_FD_PACKET_FORMAT_RAW_IP` for Android-style raw IP;
- `XRAY_TUN_FD_PACKET_FORMAT_DARWIN_UTUN` when packets include Darwin's
  four-byte address-family header.

Ownership policies:

- `BORROWED`: the caller keeps ownership and must keep the fd valid until the
  core has stopped/freed its fd runtime;
- `OWNED`: ownership transfers after a successful call; the caller must not
  close the fd.

While running, the fd bridge holds one private close-on-exec duplicate for
async readiness. Stopping the bridge closes that duplicate and applies the
ownership policy above to the original fd.

Replacing a configured fd with a different one closes the old fd when its
policy was `OWNED`. Reconfiguring the same numeric fd transfers its packet
format and close policy without closing it.

The fd bridge starts and stops with the core. Do not simultaneously run a host
packet pump against the same TUN interface.

When the core's inbound queue is full, by bytes or by packets, the fd bridge
stops reading the descriptor until the core has taken a packet, so further
packets wait in the kernel's TUN queue instead of being dropped; only a packet
longer than the MTU is dropped. Packets a host pushes with
`xray_tun_push_packet` keep the old rule: a full queue drops the packet,
counts it in `inbound_dropped_packets` and returns `XRAY_STATUS_TUN_ERROR`.

## Socket protection

Android VPN hosts should register
`xray_core_set_socket_protect_callback` before config load. The core invokes it
before outbound TCP connect or first UDP use. A callback return value of zero
rejects protection and causes the outbound operation to fail; nonzero means
success.

The callback does not transfer ownership of the socket fd. It may use the fd
only for the duration of the callback.

## Status values

The ABI currently defines:

| Status | Meaning |
| --- | --- |
| `OK` | Operation completed |
| `NULL_ARGUMENT` / `INVALID_ARGUMENT` / `INVALID_UTF8` | Caller contract violation |
| `CONFIG_ERROR` | Config or pre-load option was rejected |
| `CORE_NOT_LOADED` | Operation requires a successful config load |
| `RUNTIME_ERROR` / `TUN_ERROR` | Runtime or packet-path failure |
| `NO_PACKET` | Poll queue is empty or wait timed out |
| `BUFFER_TOO_SMALL` | Caller must provide more output storage |
| `PANIC` | Panic caught at the FFI boundary |

Use the numeric constants from the header rather than duplicating them in a
foreign-language adapter. The checked-in Swift and JNI wrappers demonstrate
the intended mapping.

## Optional TUN flow admission (ABI 1.11)

`xray_core_set_tun_admission` installs an owned host callback before config load.
With no callback the existing TUN behavior is preserved. With one installed,
TCP is checked after its local handshake and before outbound opening; UDP is
checked before routing, DNS interception and FakeDNS answers. The callback sees
the original source and destination, including fake IPs. TCP denial resets the
local flow; UDP denial is cached until 60 seconds without datagrams. Allowed UDP
entries are checked again when the associated runtime flow is replaced or closed.
DNS-only UDP tuples use the same idle expiry. Policy replacement requires a new
core; a host callback may read its own atomic policy for subsequent new flows.

The callback returns exactly `1` to allow and any other value to deny. A timeout
of 1–5000 ms and explicit `fail_open` choose the response to a timeout or an
unavailable worker. Explicit denials, Java exceptions and Rust callback panics
always deny. Unsupported IP protocols (including local ICMP), IPv4 fragments
and IPv6 extension/fragment chains are dropped when this policy is enabled;
they cannot reach an unchecked local responder or reassembly path.

Four process-wide blocking workers and 64 queued jobs bound host work. A timeout
cancels the decision, not arbitrary host execution. Stop/free do not wait for a
blocked callback: its owned context is retained until that callback returns.
The mandatory release callback runs exactly once after all references retire,
on any thread, possibly after core free. Registration failure retains ownership
with the caller. Callbacks/release must return promptly, must not unwind across
C, and must not call core lifecycle methods. Clear before config load by passing
null callback, release and context. Code/context must remain valid until release.

UDP admission has at most 64 pending decisions, four retained packets per pending
flow, 1 MiB of retained packet data, and a cache bounded by the TUN profile's UDP
flow budget. Overflow drops packets even with fail-open configured. Established
TCP does not call the policy again; enabled UDP uses a bounded tuple lookup.
There are no per-packet host/JNI calls. `XrayTunAdmissionOptions` exposes the same
optional policy in Kotlin and Swift.
