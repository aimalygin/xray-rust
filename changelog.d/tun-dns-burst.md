- A burst of DNS lookups through the TUN no longer gets SERVFAIL for the part
  past the 64th query (the 32nd on `LowMemory`): the limit is now half the
  profile's UDP flows, at most 256, and the queue behind the managed exchanges
  has sixteen places for each of them instead of four. With 0.12.0 on a phone,
  sixty names asked for at once, each for A and AAAA, left 18 to 26 of them
  without an address.
