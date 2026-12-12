- The GotaTun fork is `xray-gotatun` 0.9.101: it carries upstream's fix for
  RUSTSEC-2026-0663 (commit `891e2137`, GotaTun 0.10.0), under which one
  oversized UDP datagram on Windows stopped all inbound WireGuard traffic.
  The changed code is Windows-only and outside this build, which also brings
  its own UDP transport. 0.9.101 waits for its upload to crates.io.
