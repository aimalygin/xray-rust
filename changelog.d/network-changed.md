- ABI 1.20: `xray_core_network_changed(handle, wireguard_accepted,
  quic_accepted, error)` and capability bit 32, `NETWORK_CHANGE`: one call by
  which the host reports that the OS network changed, Wi-Fi to cellular or
  back. It makes the WireGuard and Hysteria/QUIC rebind requests and returns
  their counts, and it retires what the core kept of the old network and
  cannot move, which until now was handed to the next flow and failed there
  after a timeout: the pooled connections of Mux.Cool and XUDP, gRPC, XHTTP
  over HTTP/1.1 and HTTP/2, an HTTP outbound's HTTP/2 connection, MASQUE
  tunnels over HTTP/2 and XDRIVE storages over HTTP/1.1 and HTTP/2, the VLESS
  `testpre` connections, the cached DNS answers (name errors and `serveStale`
  answers included) and the persistent DNS connections over TCP, TLS, HTTPS
  and QUIC. An idle connection closes; one that carries flows takes no new
  flow and closes with its last one. No flow is closed, nothing is dialed or
  warmed up, and FakeDNS mappings stay. The call is nonblocking, safe to
  repeat for every path update, and returns zero counts without a loaded
  configuration, before start and after stop. Swift and Kotlin
  `XrayCore.networkChanged()` return `XrayNetworkChangeResult`; the Apple
  packet-tunnel provider and Android's `XrayNetworkChangeCoordinator` make
  this one call when the library has it and the two rebind calls otherwise.
  `xray_core_rebind_wireguard` and `xray_core_rebind_hysteria` are unchanged.
