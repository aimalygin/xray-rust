- The `http` crate is updated to 1.6.0. Its string conversions now refuse a
  header value with a byte above 0x7f, so a gRPC `user_agent`, a MASQUE or
  XDRIVE header, an HTTP outbound header over HTTP/2 or a REALITY crawl
  `Referer` that is not ASCII would have been refused where Xray-core sends
  it unchanged. Those values are now built from their bytes, which keeps the
  rule they had before: any byte but a control character other than tab
  goes out as written, and CR, LF, NUL and DEL are still refused.
