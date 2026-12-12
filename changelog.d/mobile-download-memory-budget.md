- On the mobile TUN profiles the memory that downloads hold no longer
  grows with the number of flows. On Android and iOS this includes the
  default profile. Flows that are downloading, whose reads fill what they
  may take, share a budget in the TUN: 4 MiB on `Mobile`, 8 MiB on
  `MobilePlus`, 2 MiB on `LowMemory`. Up to 16 of them keep their whole
  256 KiB read-ahead as before. Any other flow (opening, waiting on its
  remote, or idle) reads 16 KiB at a time outside the budget.
- On a constrained host an XHTTP HTTP/2 connection's receive window is
  8 MiB split over xmux's `maxConnections` (2.7 MiB each over the default
  three; with `maxConcurrency`, 8 MiB per three connections). Its stream
  windows grow to 2 MiB rather than 4 MiB. The HTTP/2 CONNECT outbound gets
  the same windows. A configured `h2StreamReceiveWindow` keeps the
  previous windows.
- Before, each connection could hold 16 MiB unread. A speed test with many
  flows through VLESS, REALITY and XHTTP pushed an iOS packet tunnel past
  its 50 MB limit.
- Measured on a Mac with the `Mobile` profile and an app reading 40 MiB/s,
  110–256 flows:
  | outbound | before | now |
  |---|---|---|
  | XHTTP | 101–134 MiB | 35–44 MiB |
  | freedom | 55–101 MiB | 24–32 MiB |
- The cost is download speed over long paths through XHTTP on phones.
  Measured with a simulated link of unlimited rate:
  | | before | now |
  |---|---|---|
  | one stream, 50 ms | 69 MiB/s | 38 MiB/s |
  | one stream, 200 ms | 17 MiB/s | 10 MiB/s |
  | eight or more streams, 50 ms | 366–512 MiB/s | 122–135 MiB/s |
  | eight or more streams, 200 ms | 91–128 MiB/s | 31–34 MiB/s |
