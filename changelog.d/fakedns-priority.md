- With a plain `fakedns` first in `dns.servers`, TUN and DNS outbounds now
  honor later domain matches that restrict IPv4 answers. Rejected answers
  leave the fake address pool unchanged.
