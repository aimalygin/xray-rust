- Honor domain-specific FakeDNS clients ahead of a plain first `fakedns`.
  TUN and DNS outbound A queries return an empty answer when the selected
  clients exclude IPv4 or reject the pool address, including in fake-only
  configurations. Rejected addresses no longer consume or renew a lease in
  the shared FakeDNS pool in split configurations.
