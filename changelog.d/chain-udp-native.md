- Shadowsocks without Mux and SOCKS now carry UDP through a
  `streamSettings.sockopt.dialerProxy` chain, as in Xray-core: their datagrams
  ride the hop's own UDP to their server over a VLESS, VMess, Trojan,
  Shadowsocks or SOCKS hop, and longer chains in turn, where every such flow
  failed by name. A SOCKS outbound opens its association through the chain.
  No socket of this side carries those datagrams, and nothing changes for an
  outbound without a chain. A datagram is carried whole up to what the hop
  takes (8192 bytes over VLESS and Trojan, a whole IP datagram over SOCKS),
  where Xray-core cuts every datagram at 8192 bytes. A freedom or HTTP hop
  cannot carry them: the flow fails by name before any lookup or socket.
