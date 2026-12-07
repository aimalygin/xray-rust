- TUN UDP is full cone, as in Xray-core: the destinations one app port sends
  to through one outbound share one leg, so they meet one socket at the
  server, and a reply from an address the port never sent to reaches the app
  from that address. It covers freedom, Trojan, Shadowsocks, SOCKS,
  Hysteria2, and VLESS and VMess over XUDP; native VLESS and VMess UDP, Mux,
  WireGuard, MASQUE and freedom with `redirect`, `proxyProtocol`, `noises` or
  `finalmask.udp` keep a flow per destination, and so does a destination a
  proxy outbound gets as a name (a fake IP or a sniffed name): its replies
  come from an address only the server knows. On such a flow a reply the
  server names by another address than the destination's is dropped; before,
  it came as the destination, or through VLESS XUDP as itself. Unlike
  Xray-core, each destination is still restored from FakeDNS, sniffed and
  routed on its own.
  The XUDP Global ID is a keyed BLAKE3 of the app port and the outbound. A
  port holds at most 64 destinations; a leg idles out after 60 seconds, as a
  flow did. One port talking to 64 destinations through freedom holds
  44 KiB of heap and one socket instead of 924 KiB and 64 sockets; one that
  sprays 1,000 holds 64 KiB and one socket. A port with one destination holds
  what a flow did, 14.4 KiB.
