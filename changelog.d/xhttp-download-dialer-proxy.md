- XHTTP `downloadSettings.sockopt.dialerProxy` now selects an independent
  transport-layer chain for the download leg when upload `penetrate` is false.
  Upload and download legs can use distinct proxy targets, and upload
  `penetrate: true` still replaces the download leg's socket options as in
  Xray-core. Download chain edges participate in graph target, cycle, carrier
  and H3 validation; `domainStrategy` and `addressPortStrategy` combinations
  remain refused.
