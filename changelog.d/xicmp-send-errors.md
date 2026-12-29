- Fix Hysteria, XHTTP over HTTP/3 and MASQUE through the `xicmp` mask hanging
  after a moment without a route, as when a phone changes networks. One failed
  ICMP send stopped the QUIC connection without closing it, and new connections
  waited on it until the tunnel was restarted. A failed send is now a lost
  packet, as on the ordinary UDP path.
