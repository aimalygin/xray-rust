- XHTTP `downloadSettings` outbounds of every protocol can now be used in
  transport-layer chains, as the entry or as a `dialerProxy` target. The upload
  leg uses the outbound's chain; the download leg uses it under
  `sockopt.penetrate` and otherwise dials with its own `sockopt`, as in
  Xray-core. Nested downloads and HTTP/3 on a leg that dials through a chain
  are still refused.
