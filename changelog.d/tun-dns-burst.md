- A burst of DNS lookups that the TUN answers through the managed
  `dns.servers` no longer gets SERVFAIL for the part past the 64th query (the
  32nd on `LowMemory`): the limit is now half the profile's UDP flows, at most
  128, and the queue behind the exchanges has eight places for each of them
  instead of four. With 0.12.0 on a phone, sixty names asked for at once, each
  for A and AAAA, left 18 to 26 of them without an address. `LowMemory` now
  admits 64 such queries at once, so a burst of that size still gets SERVFAIL
  for the rest there: 56 of 120 queries instead of 88.
