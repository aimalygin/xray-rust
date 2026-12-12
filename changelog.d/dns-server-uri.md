- Reject unsupported `dns.servers` URL schemes such as `udp://` at configuration
  load time. Some string URLs previously reached runtime as classic DNS
  hostnames.
