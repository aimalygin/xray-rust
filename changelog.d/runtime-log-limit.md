- Runtime log files no longer grow without bound. `xray-access.log` and
  `xray-error.log` each hold up to 32 MiB. A longer file, including one left
  by an earlier version, keeps its newest 16 MiB under the same name, so a host
  that collects the logs needs no change. `xray-error.log` notes every such cut
  as `Debug runtimeLog trimmed`.
- The runtime log writes tunnel statistics every five seconds only while there
  is traffic or a new failure, otherwise once a minute, and once more when the
  core stops. QUIC flows that Vision refuses no longer add an error line each.
  They stay in the `udpVisionUDP443Rejections` counter and in
  `xray-access.log`. On one phone's log of 23 days this would have halved the
  size of `xray-error.log`.
