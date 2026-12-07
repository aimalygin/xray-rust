- A TUN over a file descriptor no longer drops what the host sends when the
  core's inbound queue is full: the core stops reading the descriptor until
  the queue has room, and the packets wait in the kernel's TUN queue. The
  queue is bounded in bytes, so at an MTU above 1500 it filled with uploads
  before its packet slots did, and on the `Mobile` profile 64 uploads lost
  70 to 130 segments per 512 MiB and ran at 480 MiB/s at MTU 4000 and 9000
  against 1,370 at 1500. `xray_tun_push_packet` still drops, counts and
  reports a packet that finds the queue full.
