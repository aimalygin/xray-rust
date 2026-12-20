- Select the TUN outbound once per TCP or UDP flow after sniffing. Domain and
  protocol rules can now take precedence over a DNS route, and subsequent UDP
  datagrams keep the same balancer selection.
  Routed UDP DNS queries use per-query permits and a separate, bounded cache
  of route choices. DNS bursts can no longer evict ordinary UDP relays.
  Each UDP query that the TUN routes to a `dns` outbound is now a connection
  in the registry for as long as it is in flight: the outbound's accounting
  counts it and its bytes, and closing it cancels the query.
