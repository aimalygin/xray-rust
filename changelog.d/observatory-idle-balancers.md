- The observatory skips scheduled checks for members of idle balancers
  after the initial round. The first flow through a skipped balancer
  uses the last known results and triggers fresh checks, up to four at
  a time even with `enableConcurrency: false`. A failed check on resume
  needs confirmation ten seconds later before a previously healthy
  outbound is marked unhealthy. Failure checks and their follow-ups
  still run. Outbounds outside all balancers and the burst observatory
  keep their schedules. Thanks to Loretiks for #316.
