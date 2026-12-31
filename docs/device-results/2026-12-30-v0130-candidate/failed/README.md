# Attempts outside the success counts

## iPhone

- `ios-full-lifecycle` attempts 1 and 2 failed before the core started. The
  application had no saved VPN configuration, and saving a new one did not return
  while iOS waited for permission, so the startup-cancellation step had no start to
  cancel (`cancel-missed`). The prompt was seen on the phone and is not in the logs.
  After the owner allowed it, attempt 3 ran the same build and fixture and passed.
- Two diagnostic launches of the same test between attempts 2 and 3 were ended by
  hand. The first stopped at the same place. The second, after the permission, got
  past it. Neither is counted.
- One diagnostic upload run of the candidate application against a slowed server
  (`slow-cand-1`) failed. The server took about 160 KB/s, so its first 32 MiB upload
  could not finish in the test's 90 seconds. Its files were not kept, and no figure
  in the report uses it.
- One check fails on purpose. It uses FakeDNS with the routing `domainStrategy` set to
  `AsIs`, where requests to an address must pass and a request by name must be refused.
  The
  [negative run](../ios/ios-fakedns-negative-result.json) and the
  [recovery](../ios/ios-fakedns-recovery-result.json) are both part of the
  IP-on-demand check.

## Android

Every counted run passed on its first attempt. Inside two of them, four checks passed
only on a second try, which the driver allows for 90 seconds.

- After seven idle minutes over WireGuard with the `file-descriptor` backend, the
  first TCP exchange timed out after five seconds. The test relay in front of the
  WireGuard server received nothing from the phone until 5.7 s after the probe started. That handshake was answered, and the UDP
  exchange and all later ones passed. WireGuard repeats an unanswered handshake after
  about five seconds, so the first one may have been lost on the way. No packets were
  recorded. `packet-pump` had no such failure, and neither did the iPhone, or the
  Samsung with 0.12.0. The iPhone with 0.12.0 had a different one after the same wait:
  three TCP exchanges passed, a UDP exchange got no answer in 10.7 s, and the retry
  passed.
  The code that restarts the device has not changed since 0.12.0.
- In three of the eight checks after wake (VLESS + REALITY with `file-descriptor`,
  WireGuard with both backends) the probe did not start within 15 s of the screen
  coming on, so the test asked again. No exchange failed there. 0.12.0 had four such
  retries.

The comparison run of Wi-Fi drops with the 0.12.0 application stopped at its sixth
case of ten, XHTTP H3 with `packet-pump`, when the phone disappeared from USB. The
reason is not known. The first drop of that case had one failed check and then passed,
11.4 s after the test began to check. The phone's log of it was not saved, so the
report does not count it. The five finished cases are in the report. The run is not
part of the scenario tables.
