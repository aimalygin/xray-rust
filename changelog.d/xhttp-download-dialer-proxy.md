- XHTTP `downloadSettings.sockopt.dialerProxy` now gives the download leg a
  chain of its own, separate from the upload's, for TCP and UDP. Upload
  `sockopt.penetrate` still replaces the download leg's whole `sockopt`, as in
  Xray-core. A `domainStrategy` or `addressPortStrategy` next to it is still
  refused.
