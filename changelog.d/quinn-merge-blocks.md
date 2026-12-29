- A QUIC stream that waits for a lost packet with more than about 2.5 MB
  behind it no longer copies all of that into one new buffer, unless what it
  holds is in about a thousand separate pieces. A Hysteria download over a
  lossy 120 ms path peaked at 13 to 14 MB instead of 15 to 21.
