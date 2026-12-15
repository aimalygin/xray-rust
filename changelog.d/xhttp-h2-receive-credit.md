- On a constrained host (the mobile profiles; the default on Android and
  iOS) each download over an HTTP/2 connection of XHTTP or of the HTTP/2
  CONNECT outbound now gets a receive window that follows its own reader,
  so that the 8 MiB bound on unread response data is reached only while a
  burst of new downloads starts. Before, with many downloads whose app read
  less than the server sent, as in a speed test, the connections held the
  bound almost all the time, and a stopped socket read held every stream
  behind a full socket: a small request through the same connection took
  300–500 ms instead of a round trip, and the connection's speed swung.
  On a Mac with the `Mobile` profile, with 64 and 110 downloads read at
  50 MiB/s over a 100 ms round trip, such a request takes about 102 ms
  (median; 0.11.0: 124 ms).
- Each download opens with HTTP/2's own 65,535-byte window plus a share of
  a 4 MiB opening budget, split among the downloads waiting for theirs: a
  lone download gets 1 MiB, a dozen started together about a third of a
  MiB each, a hundred 64 KiB each. Its window then doubles while its reader
  takes what arrives, up to 4 MiB. A download the app reads slowly keeps a
  queue of 16–128 KiB instead of its whole window and no longer holds the
  downloads next to it on the same connection to its pace; one whose app
  stops reading holds what its window had left. A download is reset, as
  before, only once the app has read nothing for 5 s and such downloads
  together hold more than half of the 8 MiB. The SETTINGS frame of these
  connections now carries an initial window of 65,535 bytes instead of
  1 MiB, and they no longer send BDP pings.
- The 8 MiB bound now reopens once half the room above what downloads
  whose app stopped reading hold is free, not only at 7 MiB, and downloads
  that come to count as stalled while it holds are looked at when they do.
- Costs, measured on a Mac against 0.11.0:
  - CPU per byte with many downloads read at 40 MiB/s depends on how the
    app reads: in 16 KiB reads, within 3.5 % for 16–110 downloads and
    8.5 % more for 256; in reads of one segment (1400 bytes), 3 % more for
    16 downloads and 31–46 % more for 64–256.
  - Next to downloads read slower than they arrive, downloads that keep up
    grow to the 4 MiB window and can refill the 8 MiB bound in bursts: with
    8 of each over a 100 ms round trip, in some runs the reads stop about
    20 times a second (2.5 % of the time) and a small request takes about
    160 ms instead of about 110.
  - With 16 downloads read as fast as they arrive over a 100 ms round
    trip, a small request takes about 160 ms (0.11.0: 135 ms).
  - A response of more than 64 KiB sent at once on a new stream takes one
    round trip longer, since the opening share goes out after the response
    headers: 1 MiB over a 100 ms round trip takes about 715 ms instead of
    611. Twelve downloads of 256 KiB started together finish as fast as on
    0.11.0.
- A configured `h2StreamReceiveWindow`, and every host that is not
  constrained, keep the windows they had.
