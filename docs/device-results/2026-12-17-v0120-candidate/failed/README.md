# Attempts outside the success counts

## iPhone

- WireGuard WAN attempt 1 was interrupted during idle. Its partial events
  and the later cleanup-only launch are separate files. The latter
  had no usable test input. It removed the test VPN and supplies no
  traffic evidence.
- WireGuard WAN attempt 2 timed out while waiting for a cellular change
  (code 6). Attempt 3 completed both network changes, lock/wake, the
  420-second idle interval and the fresh handshake check.
- The AsIs FakeDNS control intentionally ended with a failed network
  exchange. The [negative run](../ios/ios-fakedns-negative-result.json)
  and [recovery](../ios/ios-fakedns-recovery-result.json) are both part
  of the IP-on-demand check.
- In the supplementary TLS `stream-up` trial at MTU 4000 with two workers,
  the peer closed the first exchange before upload on attempt 1
  (network code 1). The next run with those settings completed.
- In the TLS `stream-one` trial at MTU 1500 with six workers, the first
  96-way download ended with a partial response after about 34 seconds
  (network code 3). A loaded exchange took over seven seconds. The
  tunnel recorded zero drops. Two further sessions at that setting
  and one at 4000/2 completed. These runs do not identify the cause.
- All nine REALITY batches completed. One latency probe failed during
  a transfer. See the [supplementary records](../trials/measurements.json)
  for that sample series and the two TLS attempts above.
