- A Shadowsocks connection with a classic AEAD method (`aes-128-gcm`,
  `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305`) costs up to a
  third less CPU in bulk. A write sealed one record of at most 8,158 bytes
  and sent it alone, and a read handed over one record; a write now seals
  up to four records, 32 KiB, for one send, and a read opens every record
  that has arrived, up to 64 KiB, in the caller's buffer, so the plaintext
  needs no buffer of its own. The records on the wire are unchanged, and a
  write of 1 KiB still leaves as one record at once. Measured on macOS
  against Xray-core v26.11.9 by the instructions the CLI retires, against
  the same binary under another name (-2.9 to +3.9%), medians of five runs
  of 256 MiB: with `aes-128-gcm` 34% fewer per GiB downloading, 30% fewer
  both ways at once and downloading on 8 flows, 17% fewer uploading and 21%
  fewer uploading on 8 flows, with 63 to 83% fewer system calls; with
  `chacha20-poly1305` 14% fewer downloading and 9% fewer uploading. A 1 KiB
  request answered with 1 KiB costs what it cost (+0.3%). It costs memory
  while data moves: a batch's 32 KiB is held from the write to the flush
  that sends it, then waits on its thread for the next batch, so a process
  keeps one per thread that has sent one, and a read now fills up to 64 KiB
  of the relay's buffer. In `phys_footprint`, 8 flows peaked 0.2 to 0.4 MiB
  higher uploading or downloading, and 15 seconds after an 8-flow upload,
  with the connections open, the process held 0.2 to 0.3 MiB more; one flow
  and downloads came back to within 0.1 MiB. An idle connection holds no
  batch. Shadowsocks 2022, UDP and other protocols are unchanged.
