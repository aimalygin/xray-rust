- On mobile profiles, XHTTP over HTTP/2 and the HTTP/2 CONNECT outbound
  adjust each download's receive window as its application reads. This
  keeps queues for slow readers small and leaves room for other downloads
  on the same connection. On a Mac with the `Mobile` profile, a 100 ms
  round trip and 64 or 110 downloads read at 50 MiB/s in aggregate, the
  median time for a small request fell from about 124 ms on 0.11.0 to
  102 ms.
- These connections advertise a 65,535-byte stream window and send no BDP
  pings. When response headers arrive, each download gets enough credit to
  bring its window to its share of a 4 MiB opening budget, between 64 KiB
  and 1 MiB. A fast reader can grow its window to 4 MiB. A slow reader's
  queue target is 16–128 KiB.
- At 8 MiB of unread response data across these connections, the core
  pauses socket reads after finishing any frame in progress. Reads resume
  at 7 MiB or sooner if stopped readers hold most of the data. Streams
  with unread data and no progress for 5 seconds can be reset if they
  together hold more than 4 MiB or reads have stayed paused for 5 seconds.
- In comparisons with 0.11.0 on a Mac, CPU cost depended on the size of
  the application's reads. At 40 MiB/s, with reads of at least 16 KiB,
  instructions per byte stayed within 3.5% for 16–110 downloads and rose
  8.5% for 256. With a minimum read of 1,400 bytes, the increase was 3%
  for 16 downloads and 31–46% for 64–256.
- On a path with a 100 ms round trip, eight fast downloads alongside eight
  slow ones could fill the shared buffer in bursts. A small request then
  took about 160 ms (0.11.0 measured about 110 ms). With 16 fast downloads,
  it took about 160 ms (0.11.0 measured 135 ms).
- A response larger than 64 KiB sent at once on a new stream can take one
  extra round trip while the sender waits for credit. Over the same path,
  a 1 MiB response took about 715 ms, up from 611 ms. Twelve concurrent
  downloads of 256 KiB finished as fast as on 0.11.0.
- Standard hosts keep their existing windows. An explicit
  `h2StreamReceiveWindow`, including `4194304`, keeps that XHTTP carrier's
  window fixed and excludes it from the shared read limit.
