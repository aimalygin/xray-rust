- The Swift `XrayVlessURLImporter` and Kotlin `XrayVlessUrlImporter` accept a
  `vless://` link with an empty `sni=` and use the server's address as the
  TLS or REALITY server name, as the core importer does. A RAW REALITY link
  without `sni` now imports too, where both importers refused it.
- The Swift `XrayVlessURLImporter` no longer keeps the URL's brackets in the
  server address of an IPv6 link; the packet tunnel provider refused to start
  on such an address.
