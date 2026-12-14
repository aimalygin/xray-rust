- The performance gate, the release comparison and the migration benchmark
  give every engine its own WireGuard key and server peer. xray-rust now
  stamps WireGuard handshakes on wireguard-go's TAI64N base, 27 s behind
  the 0.9.0 and 0.11.0 builds the gate compares it with, and a server
  refuses an initiation older than the last one on that key: with one key
  for all of them, a candidate run that followed an anchor run failed.
