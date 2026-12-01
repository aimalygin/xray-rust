# Failed attempts

Three attempts of counted runs failed on the 0.11.0 candidate's build
(`fbe58be6`). Each run then passed on its next attempt, which is the one the
report counts. None of the three changed the native library, the production
provider or the harness between attempts, except the remote fixture's output
directory for `ios-xicmp`.

| Run | Attempt | Cause | Counted attempt |
| --- | --- | --- | --- |
| `ios-xicmp` | attempt-1 | Harness: no device run | attempt-2, passed |
| `android-cancel-v07` | attempt-1 | Timing race in the collector's check | attempt-2, passed |
| `ios-wan-xhttp-h3` | attempt-1 | Operator timeout at the cellular step | attempt-2, passed |

## ios-xicmp, attempt-1

- The remote fixture on the VPS refused to start: its output directory
  `/tmp/xray-0110-wan/ios-xicmp-a1-fixture` already existed, left by the
  first candidate's (`602501cb`) run of the same name.
- The phone never ran, so there is no result file. The wrapper
  `wan_run_v011.sh` now names the remote directory with the candidate,
  `ios-xicmp-fbe58be6-a<N>-fixture`. The old directories were left alone.

## android-cancel-v07, attempt-1

- [Device events](android/android-cancel-v07-attempt-1/events.jsonl).
- WireGuard on the file-descriptor backend passed the collector's checks in both
  modes, and on the packet pump `close-connections` passed.
- In packet-pump `disconnect`, the probe's held HTTP request failed with
  `SocketTimeoutException` (the probe's 5-second socket timeout) 0.28 s after
  the stop request, clock-corrected. The collector, `local_cancel_v011.py`,
  accepts only a connection error, not a timeout, so it stopped the run with
  exit 1 before the Hysteria2 cases.
- This is a race between the probe's own timeout and the stop. Attempt 2
  passed all eight cancellations: local cancellation 8 of 8, and the remote
  end saw EOF inside the 3-second bound in 6 of 8.
- The two misses are WireGuard's `disconnect` on both backends. That is the
  known limitation `wireguard-tunnel-stop-remote-close`; the collector does
  not count the remote bound.

## ios-wan-xhttp-h3, attempt-1

- [Device result](ios/ios-wan-xhttp-h3-attempt-1-result.json).
- The Wi-Fi baseline passed: TCP over IPv4, IPv6 and a name, UDP over both
  families, and the DNS anchor.
- At 16:33:28Z the probe asked for the cellular step. The phone stayed on
  Wi-Fi: `en0` reported "unchanged" and Wi-Fi stayed among the available
  interfaces.
- At 16:36:28Z the probe's transition timeout ended the run
  (`XrayProtocolDeviceProbe` code 6, `transitionTimeout`).
- The run had started right after the seven-minute WireGuard idle run, and
  the switch was not made in time. Attempt 2, started at the owner's
  «Готов, запускай», passed every stage.
