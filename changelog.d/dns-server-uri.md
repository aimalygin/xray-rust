- Reject unsupported `dns.servers` URL schemes such as `h2c://`,
  `h2c+local://` and `udp://` at configuration load time. Some string URLs
  previously reached runtime as classic DNS hostnames.
