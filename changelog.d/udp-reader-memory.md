- A Shadowsocks or SOCKS outbound's UDP flow no longer keeps a 64 KiB
  receive buffer for as long as it is open: each datagram is read into an
  uninitialized buffer on the stack of the poll that receives it and decoded
  there. Measured on macOS against Xray-core v26.11.9, 100 idle UDP flows
  through the SOCKS inbound: Shadowsocks 2022 153,539 to 87,843 bytes of heap
  per flow, SOCKS 149,811 to 84,275; an open TUN UDP flow through
  Shadowsocks 78.4 to 14.3 KiB, as much as through freedom. A UDP round trip
  through TUN and Shadowsocks costs what it cost (135,754 against 136,300 and
  136,296 instructions for the same binary twice). The largest datagram
  read is unchanged, and nothing else changes.
