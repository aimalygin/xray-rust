- WireGuard handshake timestamps use wireguard-go's TAI64N base, 2^62 + 10,
  in place of boringtun's 2^62 + 37, which ran 27 s ahead of it. A server
  accepts an initiation only with a timestamp newer than the peer's last
  one, so Xray-core's client, the official WireGuard apps and the Linux
  module were refused for about 27 s when they took over a key this client
  had just used: against Xray-core v26.11.9 on one key, Xray-core's client
  passed traffic 31 s after this one stopped, and now in 0.1 s. The other
  way round there was no delay and is none. The cost moves to clients of
  the old base: for 27 s after the last handshake of an older xray-rust (or
  another boringtun or GotaTun client) with the same key, this version's
  initiations are refused, and WireGuard's retries every 5 s get through
  after that, so a tunnel restarted on the new version within that window
  waits up to about 33 s for its first handshake (32.7 s measured).
  The GotaTun fork is still `xray-gotatun` 0.9.101, which waits for its
  upload to crates.io.
