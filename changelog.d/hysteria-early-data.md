- A Hysteria TCP stream takes the application's bytes as soon as its request
  is written, as Xray-core's client does, instead of a round trip later when
  the server has answered. A refusal, a malformed answer or a missing one now
  fails the stream's first read instead of the open.
