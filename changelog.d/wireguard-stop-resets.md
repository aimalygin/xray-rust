- A WireGuard outbound that stops now resets the TCP flows it carries:
  WireGuard has no close of its own, and the server used to learn nothing,
  so the far end of each flow stayed open until the server's own timeout
  (no EOF in 20 s in the 0.11.0 device run `android-cancel-v07`). Before
  its device stops, each synchronized TCP flow to a peer it has a session
  with sends one RST, encrypted and sent without waiting for an answer;
  the core's stop (`xray_core_stop`, and the CLI on SIGTERM) waits for
  them. This adds at most 250 ms to a stop, and about 1 ms with 64 open
  flows on a Mac. Against Xray-core v26.11.9, the target of 64 flows saw
  each of them end within 2 ms of SIGTERM, where it saw none end in 5 s
  before. Without a live session (the handshake never completed, or the
  session is older than 170 s) no reset is sent and no handshake started.
