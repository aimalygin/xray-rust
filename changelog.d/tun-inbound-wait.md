- A TUN over a file descriptor no longer drops what the host sends when the
  core's inbound queue is full, by bytes or by packets: the core stops
  reading the descriptor until the queue has room, and the packets wait in
  the kernel's TUN queue. The queue is bounded in bytes, so at an MTU above
  1500 uploads filled it before its packet slots, and on the `Mobile`
  profile 64 uploads on the host harness lost 70 to 125 segments per
  512 MiB and ran at about 475 MiB/s at MTU 4000 and 9000; they now lose
  none and run at 2,300 and 2,790 MiB/s. `xray_tun_push_packet` still
  drops, counts and reports a packet that finds the queue full.
