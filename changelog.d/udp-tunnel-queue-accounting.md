- When a WireGuard or MASQUE UDP socket's send queue fills, TUN now counts
  each dropped datagram in `udp_remote_write_errors` and excludes its bytes
  from `udp_remote_written_bytes`. TUN and SOCKS exclude these drops from
  outbound uplink totals. The UDP flow stays open as before.
