- WireGuard and MASQUE wait for space in a full UDP send buffer within the
  existing send timeout, preserving datagram order on each flow.
