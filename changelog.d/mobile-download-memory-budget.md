- On the mobile TUN profiles, which include the default profile on Android
  and iOS, the memory that downloads hold no longer grows with the number
  of flows. Flows that are downloading, whose reads fill what they may
  take, share a budget in the TUN: 4 MiB on `Mobile`, 8 MiB on
  `MobilePlus`, 2 MiB on `LowMemory`. Up to 16 of them keep their whole
  256 KiB read-ahead as before; any other flow (opening, waiting on its
  remote, or idle) reads 16 KiB at a time outside the budget.
- On a constrained host (the mobile profiles; the default on Android and
  iOS) the HTTP/2 connections of XHTTP and of the HTTP/2 CONNECT outbound
  together hold at most 8 MiB of response data unread. At that mark they stop reading their sockets, and
  read again once readers have taken an eighth of it; what the server sends
  meanwhile waits in the kernel. Receive windows do not change, so one
  download is as fast as before. A configured `h2StreamReceiveWindow`
  keeps its connections outside this bound, as before.
- A speed test with many flows through VLESS, REALITY and XHTTP used to
  push an iOS packet tunnel past its 50 MB limit. On a Mac with the
  `Mobile` profile and an app reading 40 MiB/s, 110 and 256 flows peaked
  at 101 and 128 MiB through XHTTP and at 55 and 99 MiB through freedom,
  and now peak at about 31 and 37–47 MiB, and at 24 and 32 MiB.
- On a constrained host a download whose app has read nothing for 5 s can
  now be reset when it leaves the others no room: the reads have stayed
  paused for 5 s, or such downloads hold more than half of the 8 MiB when
  the reads pause. The app sees that connection closed. A download that
  stalls while the others have room is left alone, as before.
- Costs: with a hundred flows through XHTTP at once, about 6 % more
  instructions per byte at the same throughput; while the reads are paused,
  the response headers of new streams wait as well.
