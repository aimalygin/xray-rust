- A WireGuard outbound that stops now resets the TCP flows it carries:
  WireGuard has no close of its own, and the server used to learn nothing,
  so the far end of each flow stayed open until the server's own timeout
  (no EOF in 20 s in the 0.11.0 device run `android-cancel-v07`). Before
  its device stops, each synchronized TCP flow to a peer it has a session
  with sends one RST, which waits for no answer; the client waits until
  the device has sent everything it was handed, the resets last. The resets
  add at most 250 ms to a stop, and the core's stop (`xray_core_stop`, and
  the CLI on SIGTERM) waits at most 1 s for each WireGuard device it
  closed. Without a live session (the handshake never completed, or the
  session is older than 170 s) no reset is sent and no handshake started.
  Against Xray-core v26.11.9 with 1, 4 and 64 flows, idle, uploading or
  downloading at the SIGTERM, the target saw every flow end within 15 ms in
  each of 20 stops. Flows that carry data both ways at the stop are not
  always ended at once: with an echoing target, 4 of 20 stops with one flow
  and 5 of 20 with four flows left a flow that the server ended only after
  about 5 s.
