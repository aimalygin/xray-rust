- The Hysteria TCP stream limit that a host sets before config load now goes up
  to 1024 instead of 256, in `xray_core_set_hysteria_stream_limits`, Kotlin and
  Swift (ABI 1.20). The default stays 64 streams, and the UDP range is
  unchanged. A phone whose whole traffic runs through one Hysteria outbound can
  hold more than 256 connections at once.
