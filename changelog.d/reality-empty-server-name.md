- An empty or absent REALITY `serverName` no longer refuses the whole
  configuration. As in Xray-core, the client presents the server's address in
  its place: the domain, or no SNI when the address is an IP. `vless://`,
  `trojan://` and `vmess://` links with an empty `sni=`, and `trojan://`
  REALITY links without `sni`, import with the host as the server name
  instead of failing.
