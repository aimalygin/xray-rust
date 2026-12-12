- Keep regular `burstObservatory` pings out of the settling interval after
  a network change. A premature failure could suppress the new network's
  probes and leave a balancer using stale results.
