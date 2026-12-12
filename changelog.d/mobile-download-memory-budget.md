- On the mobile TUN profiles, which include the default profile on Android
  and iOS, the memory that downloads hold no longer grows with the number
  of flows. Flows that are downloading, whose reads fill what they may
  take, share a budget in the TUN: 4 MiB on `Mobile`, 8 MiB on
  `MobilePlus`, 2 MiB on `LowMemory`. Up to 16 of them keep their whole
  256 KiB read-ahead as before; any other flow (opening, waiting on its
  remote, or idle) reads 16 KiB at a time outside the budget.
- On a constrained host an XHTTP HTTP/2 connection's receive window is
  8 MiB split over xmux's `maxConnections` (2.7 MiB each over the default
  three; with `maxConcurrency`, 2.7 MiB per connection) instead of 16 MiB
  per connection, and its stream windows grow to 2 MiB rather than 4 MiB.
  The HTTP/2 CONNECT outbound gets the same windows. A configured
  `h2StreamReceiveWindow` keeps the previous windows. A speed test with
  many flows through VLESS, REALITY and XHTTP used to push an iOS packet
  tunnel past its 50 MB limit: on a Mac with the `Mobile` profile and an
  app reading 40 MiB/s, 110–256 flows peaked at 101–134 MiB through XHTTP
  and 55–101 MiB through freedom, and now peak at 35–44 MiB and 24–32 MiB.
- The price is XHTTP download speed over long fast paths on phones. On a
  simulated link of unlimited rate one stream gets 38 MiB/s at 50 ms and
  10 MiB/s at 200 ms (was 69 and 17), and eight or more streams together
  122–135 MiB/s at 50 ms and 31–34 MiB/s at 200 ms (was 366–512 and
  91–128).
