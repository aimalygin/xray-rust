- Select the TUN outbound once per TCP or UDP flow after sniffing. Domain and
  protocol rules can now take precedence over a DNS route, and subsequent UDP
  datagrams keep the same balancer selection.
  Routed UDP DNS queries use per-query permits and a separate, bounded cache
  of route choices. DNS bursts can no longer evict ordinary UDP relays.
