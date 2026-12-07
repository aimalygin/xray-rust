- A REALITY outbound now works in a `streamSettings.sockopt.dialerProxy`
  chain (or the legacy `proxySettings` form), as in Xray-core, where the
  parser refused "outbound chaining over REALITY" and the core "REALITY over
  a preconnected stream". It can be the outbound that has `dialerProxy`,
  whose handshake now runs over the stream the next hop returns, after that
  carrier's masks and fragment, each applied once; it can be the hop that
  carries another outbound, a freedom target included; and it can sit in
  the middle of a longer chain. The ClientHello, the crawl of a server that
  answers with a real certificate and the verification are the same as over
  a socket, and nothing changes for an outbound without a chain. A
  third-party REALITY engine that can only dial its own socket fails with
  "REALITY cannot use a chained TCP carrier" rather than leave the chain.
  UDP and DNS through a chain are still refused.
