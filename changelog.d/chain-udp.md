- UDP now goes through a `streamSettings.sockopt.dialerProxy` chain when the
  outbound carries it inside its own stream, as in Xray-core: VLESS, Trojan
  and VMess, and any outbound whose UDP rides Mux or XUDP, over any hop that
  carries TCP, HTTP and freedom included. Before, every UDP flow of a chained
  outbound failed ("outbound chaining does not support UDP"), so QUIC, calls
  and games did not work on a double-hop profile. A UDP name server routed to
  such an outbound is answered through the chain too. A Mux or XUDP pool
  stays with its outbound and always dials through that outbound's chain.
  Where datagrams would leave beside the chain, the flow fails by name and
  opens no socket: Shadowsocks without Mux, SOCKS, and UDP through a freedom
  outbound's `dialerProxy`. Nothing changes for an outbound without a chain.
