- ABI 1.19: `XrayTunStats` gains five counters of the TUN packet path,
  always on in release builds: `tun_loop_turns` (wakeups of the loop that
  owns the packet stack), `tun_stack_polls` (passes of the stack over its
  sockets), and the file-descriptor pump's `tun_fd_read_calls`,
  `tun_fd_read_would_block` (reads that found no packet) and
  `tun_fd_write_calls`. With the packet counts already there they give
  packets per loop turn and system calls per packet on a phone. They wrap
  modulo 2^64; subtract two snapshots. Each task adds its counts once per
  turn, measured at no cost in instructions. The struct grows from 592 to
  632 bytes on 64-bit targets; older callers keep working. Kotlin
  `XrayTunStats` and Swift `XrayTunStatsSnapshot` carry them as
  `tunLoopTurns`, `tunStackPolls`, `tunFdReadCalls`, `tunFdReadWouldBlock`
  and `tunFdWriteCalls`.
