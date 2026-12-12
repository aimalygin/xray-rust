- Support Xray-core's `h2c://` and `h2c+local://` DNS servers in the built-in
  resolver, TUN DNS proxy and mobile profile checks. Both schemes explicitly
  select HTTP/2 without TLS. HTTPS keeps a separate encrypted connection.
