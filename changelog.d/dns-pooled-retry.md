- Keep fresh HTTPS, h2c and DoQ queries running when a stalled connection
  returns a malformed or truncated DNS reply, a server error or a stream
  failure. A fresh reply still returns without waiting for the stalled connection.
