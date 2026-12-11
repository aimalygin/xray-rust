- A stale UDP forget for an old joined TUN destination no longer removes
  the destination that replaced it, including one that rejoined the same
  live full-cone leg. The forget carries the generation recorded with the
  queued datagram. A forget for the generation still registered removes
  that destination and its connection. The generation counts in the joined
  datagram's queue bytes. A flow's own datagrams are unchanged.
