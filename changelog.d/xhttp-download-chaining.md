- XHTTP `downloadSettings` outbounds can now be used in transport-layer chains:
  the upload leg always uses the outbound's chain, while the download leg uses
  it under `sockopt.penetrate` and otherwise dials directly, as in Xray-core.
  The graph no longer rejects split-download entries or proxy targets; cycle
  checks, nested-download, `dialerProxy`-inside-download and penetrated H3
  download refusals remain.
