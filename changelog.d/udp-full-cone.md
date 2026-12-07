- TUN UDP is full cone, as in Xray-core: the destinations one app port sends
  to through one outbound, each at the address it is dialed at, share one
  leg, so they meet one socket at the server, and a reply from an address the
  port never sent to reaches the app from that address. It covers freedom,
  Trojan, Shadowsocks, SOCKS, Hysteria2, and VLESS and VMess over XUDP;
  native VLESS and VMess UDP, Mux, WireGuard, MASQUE and freedom with
  `redirect`, `proxyProtocol`, `noises` or `finalmask.udp` keep a flow per
  destination, and so does a destination dialed at another address than the
  app's (a fake IP or a sniffed name): it behaves as before. Unlike
  Xray-core, each destination is still restored from FakeDNS, sniffed and
  routed on its own. One destination's send error leaves the others of its
  port. The XUDP Global ID is a keyed BLAKE3 of the app port and the
  outbound. A port's destinations count against the profile's UDP flow limit
  as flows did; a joined destination idles out after a quiet period, keeps
  its access line and its connection, and the host can close it alone; a leg
  idles out after 60 seconds, as a flow did. One port talking to 64
  destinations through freedom holds 90 KiB of heap and one socket instead
  of 924 KiB and 64 sockets. A port with one destination holds what a flow
  did, 14.4 KiB.
