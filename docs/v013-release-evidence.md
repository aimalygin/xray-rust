# v0.13 evidence collection

The [0.13.0 campaign](device-results/2026-12-30-v0130-candidate/README.md) passed
48 gated rows and recorded 95 on the candidate, and both phones ran the device part.

0.13 keeps the [0.12 evidence](v012-release-evidence.md) and its rules. That page
describes the campaign, how a row is judged, a failing row and the limits of the
gate. This page lists only what changed.

## What changed since 0.12

| | 0.12 | 0.13 |
| --- | --- | --- |
| Checker | `check-v012-release-evidence.py` | `check-v013-release-evidence.py`, the same checks |
| Dispatch workflow | `v012-release-evidence.yml` | `v013-release-evidence.yml` |
| Contract | `perf-gate-contract-v012.json`, frozen | `perf-gate-contract.json` |
| `prev` engine | v0.11.0 | v0.12.0 for 0.13.0, v0.13.0 for 0.13.1 |
| `xray` engine and server | Xray-core v26.11.9 | Xray-core v26.12.22 |
| `anchor` engine | v0.9.0 | v0.9.0 |

The rows, their classes, the floors, the caps and the ceilings are those of
0.12. The collector judges only by the current contract, so to collect a 0.12
archive again, run it from the `v0.12.0` tag. The published 0.12.0 archive still
passes its own checker, against the frozen contract.

0.13.1 keeps this profile. Its contract differs from 0.13.0's only in the release it
names and in `prev`. The contract's file changed with it, so the published 0.13.0
archive passes the checker of the `v0.13.0` tag and not the one on `main`.

The numbers of the `xray` engine are not comparable with 0.12's: both its client
and the server every engine talks to are a newer release. The gate compares the
candidate only with engines measured in the same campaign.

### VLESS profiles

Xray-core v26.12.22 refuses `vnext`, and v0.9.0 reads nothing else. The profiles
therefore keep `vnext`, and `run-v08-protocol-comparison.py` rewrites the one
server flat in `settings` for the `xray` engine alone. A test holds that nothing
else in the profile changes.

## Performance

```bash
python3 scripts/run-perf-gate.py --campaign <dir> --build \
  --reference <xray v26.12.22> --go <go tool> --output <new dir>
```

It needs Python 3.12 and a quiet Mac for about 2 h 15 min. `--smoke` makes a short
diagnostic run, which is never release evidence. The run stops before the first
build if the contract and the collector name different references.

## Phones

The device part takes the [0.11 scenarios](v0110-release.md#evidence-contract), as
0.12 did. The fixtures run Xray-core v26.12.22.

The `xmc` case needs a second server. v26.12.22 changed the mask's login, which
the client does not speak yet, so `smoke-v010` and `--protocol xmc` also take
Xray-core v26.11.9:

```bash
python3 scripts/run-v07-apple-protocol-fixture.py --protocol smoke-v010 --mode smoke \
  --bind <LAN IP> --reference-binary <xray v26.12.22> \
  --previous-reference-binary <xray v26.11.9> --output <new dir>
```

The fixture moves the `xmc` inbound to that server and leaves the other six cases
on v26.12.22. The Android fixture takes the same flag. The evidence must say
that `xmc` was collected against v26.11.9.

Both binaries must be clean builds of the exact commits. Check the fixtures on
the host before the phones:

```bash
python3 scripts/check-v010-fixture-loopback.py --suite smoke-v010 \
  --reference-binary <xray v26.12.22> --previous-reference-binary <xray v26.11.9> \
  --client-binary target/release/xray-rust --work-dir <new dir>
```

### Checks the archive does not require

These changes since 0.12.0 are not part of the archive's scenarios. The
[device report](device-results/2026-12-30-v0130-candidate/README.md#checks-of-what-0130-changes)
has the results and what was not tried. The list says what each check expected, not
what the phones showed:

1. **Network change.** Wi-Fi to cellular and back with the app reporting it
   through `networkChanged()` (ABI 1.20): new flows connect at once, on new
   connections. The call closes no open flow. One on a pooled carrier goes on
   while the old network works and otherwise fails with it.
2. **Paused XHTTP downloads.** A video paused for a minute over XHTTP on HTTP/2
   resumes, and other flows go on meanwhile.
3. **DNS burst.** An app that sends about 100 queries at once gets an answer to
   each on the `Mobile` profile. `LowMemory` takes 64.
4. **Core log.** It stays within 32 MiB per file and carries the reasons of
   failures and the start and stop lines.
5. **Memory.** Parallel uploads, and WireGuard with many flows, stay within the
   memory limit of the iOS extension.

The SDK has the `v013` profile and ABI 1.20 since
[#76](https://github.com/aimalygin/xray-rust-mobile/pull/76).
