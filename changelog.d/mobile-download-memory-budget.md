- Active TCP downloads now share a TUN read-ahead budget of 4 MiB on
  `Mobile`, 8 MiB on `MobilePlus` and 2 MiB on `LowMemory`. Each flow can
  prefetch up to 256 KiB. A flow with an empty queue can still read 16 KiB
  when the budget is full. For example, on `Mobile` the read-ahead bound
  for 256 flows is 8 MiB, including those extra reads.
- On a Mac with the `Mobile` profile and an application reading 40 MiB/s,
  110 and 256 downloads through freedom peaked at 24 and 32 MiB, down from
  55 and 99 MiB. An iOS packet tunnel also needs memory for the extension
  and its buffers.
