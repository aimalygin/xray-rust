- A burst of DNS queries that routing sends to a `dns` outbound now waits for a
  place instead of getting SERVFAIL for the part past the 8 to 64 the profile
  runs at once. A system resolver keeps a SERVFAIL for the name, so sites did
  not open right after the tunnel started or the network changed: of 24 names
  asked for at once on `Mobile`, 8 failed. The wait is part of the query's
  five-second limit, up to eight queries wait for every one that runs, and TUN,
  SOCKS and HTTP clients share the queue. Direct queries and `dns.servers`
  exchanges through freedom also wait for one of the UDP sockets they share.
  Answers from the fake IP pool no longer take a place.
