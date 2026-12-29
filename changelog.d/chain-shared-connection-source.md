- A `dialerProxy` hop no longer names the first client on a connection that
  Mux.Cool, `testpre` or gRPC shares between many. Freedom's `proxyProtocol`
  writes the connection's own address there, and `{{.Source}}` in the headers
  of an HTTP hop is `tcp:0.0.0.0:0`, as in Xray-core. A freedom connection that
  no client opened, such as a probe's, also names its own address now instead
  of none.
