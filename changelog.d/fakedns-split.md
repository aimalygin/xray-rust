- A `fakedns` DNS server that Xray-core asks for some names only, the
  split FakeDNS of v2rayNG-style templates, now starts instead of failing
  parsing: with `domains`, after another server, beside a server with
  `domains` or `localhost`, with `skipFallback`, `finalQuery`,
  `queryStrategy` or `expectIPs`, and several times in one list. Each entry
  stays a server in its place, as in Xray-core v26.11.9: an A query through
  the TUN DNS anchor (UDP or TCP) or a DNS outbound walks the name's plan,
  asks the real servers ahead of `fakedns` first and gets a fake address
  when none of them answers; a name the plan does not send to `fakedns` gets
  a real answer, and the core's own lookups for routing and dialing never
  get a fake one. An AAAA query `fakedns` would answer is answered empty, as
  fake addresses stay IPv4 only. Such a `fakedns` fails beside
  `dns.fakeIp`, with `enableParallelQuery`, without another server or
  without an IPv4 pool. The every-name `fakedns` first in the list still
  maps onto `dns.fakeIp` unchanged, and a config without `fakedns` builds
  the same resolvers as before.
