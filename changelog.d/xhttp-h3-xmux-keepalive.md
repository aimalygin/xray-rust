- Honor positive XHTTP Xmux keepalive periods on HTTP/3 when QUIC parameters
  do not specify an interval. As in quic-go, an HTTP/3 keepalive is at most
  half the idle timeout, so a very large `hKeepAlivePeriod` no longer reaches
  the QUIC connection unbounded.
