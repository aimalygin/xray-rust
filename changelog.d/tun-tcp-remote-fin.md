- A TUN TCP flow no longer drops the rest of an upload when the server
  finishes its response. The last downloaded bytes and the server FIN still
  reach the application, and the upload continues until the application
  finishes it, the flow is cancelled, or `uplinkOnly` elapses. A failed
  read of the server still ends the flow instead of half-closing it.
  `tcp_remote_closed_events` still counts each clean server EOF, which no
  longer means that the flow ended with it. Until the upload ends, such a
  flow keeps its relay and outbound connection, about 4 KiB more than before.
