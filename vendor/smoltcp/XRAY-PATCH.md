# smoltcp 0.14.0: bounded WireGuard TCP and loss recovery

Upstream archive: https://static.crates.io/crates/smoltcp/smoltcp-0.14.0.crate

SHA256: `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`

The default Reno initial-window behavior remains unchanged. `Socket::set_reno_initial_window`
permits 1–10 segments only on a closed Reno socket. The opt-in initial window
follows the negotiated MSS and the byte bound in experimental RFC 6928. The
first acknowledgement of new data, fast loss recovery, or retransmission timeout
disables initial-window recalculation; later MSS changes cannot reinflate it.
RTO still collapses the congestion window to one MSS.

WireGuard opts into ten segments before connect. The wire-level regression test
observes 2048 bytes with upstream and 13800 bytes after this patch for MSS 1380,
without receiving another ACK. Controller tests cover MSS negotiation, the byte
cap, zero-length ACKs, and preserving the post-loss window.

TCP also accepts valid reverse-direction data carrying an ACK older than
SND.UNA, as specified in RFC 9293 section 3.10.7.4. The old ACK and window are
ignored: they cannot rewind the send sequence, dequeue additional bytes, alter
the congestion window, or enter a zero-window probe. Previously the entire
data segment was discarded. A wire regression sends an old ACK with new data
after a newer ACK and verifies delivery and preserved sender state. It fails
before the fix.

`Interface::set_round_robin_egress` opts into resuming at the socket that could
not obtain a device transmit slot. Fixed-order iteration remains the upstream
default. WireGuard enables this because its bounded packet channel otherwise
allows early sockets to starve later sockets' data and acknowledgements. The
wire test uses one transmit slot, checks alternation, removed slots, an empty
set, and the unchanged disabled behavior. No per-poll allocation is introduced.

Out-of-order input receives a duplicate ACK even when the bounded assembler
cannot retain another disjoint range, following RFC 5681 section 3.2. SACK
reports up to three distinct retained ranges, with the triggering range first
and then the lowest remaining ranges (RFC 2018 section 4). Range matching is
half-open and handles sequence wrap. No rejected payload is falsely SACKed.
Tests verify overflow feedback and three-block reporting across sequence wrap;
both fail before the fix. Exact selected-feature test counts are recorded in the
performance report for each measured source revision.

WireGuard also opts into RFC 3465 Appropriate Byte Counting on its closed Reno
sockets. Slow start counts newly acknowledged bytes with a two-MSS cap; the
entire slow-start phase after RTO keeps a one-MSS cap. Congestion avoidance
adds one MSS per acknowledged window, avoiding delayed-ACK undergrowth and
ACK-division overgrowth. Credit is cleared on loss. Upstream defaults remain
unchanged. Four regression tests fail before the implementation and pass after.

Apply `XRAY-PATCH.diff` to the checksum-verified published archive with zero fuzz.
Upstream's licenses are unchanged.

## Package

The copy is the package `xray-smoltcp` 0.14.4: smoltcp 0.14.0, fork release 4
(`docs/vendored-forks.md`). The library is still named `smoltcp`.
`XRAY-PATCH.diff` carries that in three more files: the manifest, the root
entry of `Cargo.lock`, and a notice above upstream's README. The manifest
changes the name, description, `documentation` and `repository`, drops
`homepage`, and excludes `Cargo.toml.orig` and `.cargo_vcs_info.json`: both
came with upstream's archive, and cargo writes its own into every package.


## Shared receive budgets without retracting advertised credit

`Socket::set_receive_window_limit` lets the WireGuard adapter share a bounded
receive budget among active flows. A socket remembers the right edge actually
advertised to its peer. Shrinking its current allocation cannot retract that
previous promise: still-valid arriving bytes remain acceptable within physical
buffer capacity. Windows are rounded for scaling only when the rounded credit
fits, and SYN advertisements use their unscaled wire value. Connection reset
clears the remembered edge. The default unset budget retains upstream behavior.
Wire tests cover an arriving previously advertised flight, sequence wrap,
non-aligned scaled budgets, SYN scaling and out-of-order credit.

The adapter shares its transmit/receive allowance among flows carrying data,
rather than dividing it by every open socket. Newly active transmitters receive
a bounded initial allowance and queued data is never discarded; receive activity
uses a bounded threshold and grace interval. A benchmark holds 15 echo-verified
idle connections open while the sixteenth transfers data, and compares it with
the identical engine without the idle connections. This exposed and then removed
an eightfold WAN throughput collapse. Physical per-socket storage and active
budgets are documented separately in the performance report.

## Bounded TCP egress bursts

`Interface::set_tcp_egress_burst` permits one to 32 consecutive TCP dispatches per
socket, with an upstream-compatible default of one. The WireGuard adapter uses
32, bounded by its existing 32-packet device queue and each socket's congestion
and receive windows. This gives a receiver a chance to coalesce acknowledgments
without enlarging flight or disabling congestion control. When the device fills
after a partial burst, round-robin iteration resumes at the next socket; with
no progress it retries the current socket. A one-packet device still alternates
active sockets. Tests exercise burst sizes 1, 8, 16 and 32, removed socket slots,
per-scan bounds and progress of both senders.

## Reuse drained receive storage

Before placing payload, an empty readable ring resets its storage position only
when the out-of-order assembler is also empty. Repeated small exchanges then
reuse already touched pages instead of gradually faulting in the full backing
allocation. Capacity, sequence accounting and advertised receive credit are
unchanged. Resetting a readable-empty queue while its assembler still holds
bytes beyond a hole would corrupt payload and is explicitly forbidden.
Tests cover repeated prefix reuse, partial reads, a remaining out-of-order
range after draining readable bytes, hole completion, and subsequent reuse.
The unsafe queue-only variant fails the reassembly test. The focused full
default-feature suite passed 685 tests; final selected-feature reconstruction
tests and workload-specific memory measurements are recorded separately.

## A fast retransmit survives a device without a transmit slot

Upstream clears `pending_fast_retransmit` while it builds the segment, before
`emit`. A device with no transmit slot refuses that segment, and nothing
brings it back: the retransmit timer went idle when the fast retransmit was
taken up, the whole flight is outstanding, and the halved congestion window
admits no new data whose transmission would start the timer again. The socket
then reports `PollAt::Ingress` with data in flight, and waits for a peer that
has nothing more to say. The flag is now cleared only after `emit` succeeds.
Until then the socket keeps reporting `PollAt::Now`, the segment leaves with
the next slot, and sending it starts the retransmit timer as upstream does.
The bounded adapters hit this under upload: a MASQUE flow through Xray-core's
server, which drops bursts of tunnel packets, stopped for good. A wire test
refuses the emit of a fast retransmit and checks that it is still owed and
then sent; it fails before the fix.

## A burst loss is repaired without the retransmission timer

Upstream resends one segment for three duplicate ACKs, and its fast recovery
ends with the first ACK of new data. A flight that lost several segments has
the first one repaired; the others wait for the retransmission timer, unless
three more duplicate ACKs happen to arrive, and those halve the Reno window
again. The timer waits at least a second. A peer that drops bursts, as
Xray-core's MASQUE server does with more than 32 datagrams queued for a
stream, made every such flight pay that second: a 64 MiB upload over a
loopback waited for it nine times and more.

The sender now follows NewReno (RFC 6582) and reads the SACK blocks the peer
already sends. It keeps no table of what the peer holds: every decision is
taken from the segment that arrives.

All of it is behind `Socket::set_loss_recovery` and off by default. A socket
that does not ask for it treats a loss as upstream does: none of the state
below is set and none of the rules applies. The adapter's sockets ask for it,
for WireGuard and for a CONNECT-IP tunnel alike. The sockets that terminate
the TUN link in `xray-core-rs` do not.

- `recover` is the end of what had been sent when a fast retransmit
  started. An ACK of new data short of it is a partial ACK:
  the segment that now leads the flight was lost with the one just repaired,
  and is resent at once, a FIN included. `Controller::on_partial_ack` (by
  default `on_ack`) lets Reno take the acknowledged octets off its inflated
  window, give one segment back, and stay in fast recovery, so one loss event
  halves the window once. Duplicate ACKs that arrive meanwhile start no second
  fast retransmit. An ACK that reaches `recover` ends the recovery as before.
- A segment whose SACK blocks report more than two segments' worth beyond its
  cumulative ACK starts a fast retransmit like a third duplicate ACK (RFC 6675
  section 4, `IsLost`, applied to the blocks of that one segment). It is what
  finds a hole in the data sent during a recovery: the ACK that ends the
  recovery reports it, the deflated window admits nothing new, and no
  duplicate ACK would follow. Blocks at or below the ACK (RFC 2883), blocks
  that reach past what was sent, and blocks from a peer that did not offer
  SACK count for nothing.
- `resent_at` is the end of what had been sent when the leading segment was
  last resent. SACK blocks that report more than two segments' worth beyond
  it are of data sent after that retransmission, which was therefore lost,
  and it is resent. Before, duplicate ACKs went on opening the window for new
  data, up to the peer's whole receive window, while the segment it waited
  for was left to the timer.
- After a retransmission timeout the flight is sent again from its start, and
  the peer answers what it already had with duplicate ACKs and SACK blocks.
  Neither starts a fast retransmit until an ACK passes `timeout_recover`, the
  end of what had been sent before the timeout (RFC 6582 section 3.2, steps 2
  and 4). Upstream had no such bound; with the SACK rule above it would have
  halved a window measured on the one segment just resent.

`Socket::set_retransmission_timeout_floor` replaces the one-second lower
bound of RFC 6298 (2.4), which stays the default. With a floor the timeout is
the smoothed round-trip time plus the larger of four times its variance and
the floor, which is how Linux applies its 200 ms: the timer never fires
sooner than the floor after an ACK was expected, so a peer that delays its
ACK by less causes no retransmission. A connection without a round-trip
sample still waits the initial second, and the setting outlives `reset`. The
adapter sets 200 ms on the sockets of a CONNECT-IP tunnel (MASQUE) only.
WireGuard's keep the default until the shorter timer is measured on a real
network: a timeout that turns out spurious is not undone here, it rewinds the
flight and collapses the Reno window. The timer remains the only answer where
the peer has nothing to say: a flight lost whole or at its tail, a FIN lost
on its own, a retransmission lost with nothing sent after it. A tail loss
probe (RFC 8985) would cover those and is not implemented; nor are limited
transmit and early retransmit, and holes are still repaired one per round
trip.

`reset` now also clears a pending fast retransmit together with the new
state, so a socket that is opened again does not start with a retransmission
owed by its previous connection. It is the one change here that reaches a
socket whatever its settings.

Wire tests cover a burst of three lost segments and two separate holes
repaired by partial ACKs, a lost FIN, a recovery that ends and a later one
that starts, the Reno window across a recovery, the timeout taking over, the
SACK threshold and the blocks that do not count, the hole behind a finished
recovery, a retransmission lost again, the bound after a timeout, and the
floor. Those of the new behavior fail without it. Three more run a burst
loss, SACK blocks, and duplicate ACKs with only a FIN in flight on a socket
that did not ask for the recovery, and find what upstream does: the next hole
waits for the timer, duplicate ACKs after a timeout start a fast retransmit,
SACK blocks start none, and no FIN is resent for duplicates. Controller tests
cover the partial ACK. With the adapter's features the library suite runs 471
tests.

## Buffers that grow and shrink with use

`Socket::grow_recv_buffer` and `Socket::grow_send_buffer` replace a socket's
buffer with a larger one, and `RingBuffer::grow` moves a ring's contents into
the larger storage. Every byte keeps its offset from the read position, the
unallocated ones too: the receive ring holds out-of-order data there until
reassembly. A smaller storage is refused and changes nothing. A socket that
has not taken a SYN derives its window scale from the new receive capacity,
as `Socket::new` does; afterwards the negotiated scale stays, and a window
beyond what it expresses is advertised as the largest one it can. The grown
window is announced as any window update is, through `window_to_update`.

`Socket::shrink_send_buffer` goes the other way for the transmit buffer: it
replaces an empty one with smaller storage, possibly none. It refuses, changing
nothing, while the buffer holds a byte, sent or not, since a byte's sequence
number is its offset from the acknowledged edge, and refuses storage larger
than the current buffer. A FIN takes no room in the buffer, so one in flight is
retransmitted and acknowledged as before. A socket left without room cannot
send until it grows again, like one created with an empty transmit buffer.
There is no counterpart for the receive buffer: the window it advertised is a
promise to the peer that a smaller buffer could not keep.

The TUN stack in `xray-core-rs` uses this so that a socket holds its full
buffers only while it carries data: a listening socket starts with an 8 KiB
receive buffer and an empty send buffer, the receive buffer grows once the
flow's bridge reads the client's data, and the send buffer with the remote's
first bytes. A flow whose remote has had nothing for it for about five
seconds, and whose bytes the client has all acknowledged, gives the send buffer
back. Nothing changes for a socket that never grows or shrinks.

Tests cover a wrapped ring with out-of-order bytes beyond its data, a refused
smaller storage and an empty ring; a receive buffer that grows while
reassembly waits on a hole, the window it then advertises and the scale before
and after the SYN; a send buffer that grows from nothing with data in
flight, which is then retransmitted from the new storage; and one that is
shrunk only once its data is acknowledged, refuses larger storage, sends from
where the stream left off once grown again, and keeps a FIN in flight working.
The selected-feature library suite runs 477 tests and the default-feature suite
707.

## An ACK without delay in a gap the assembler dropped

The assembler records a bounded number of out-of-order ranges: four by
default, `assembler-max-segment-count-32` at most. A segment that would need
one more is dropped and answered with a duplicate ACK (see above), and the gap
in front of it is forgotten with it. Upstream acknowledges at once a segment
that fills a gap the assembler shows, as RFC 5681 section 4.2 asks. It does
not for the forgotten one: the peer resends into it, each of those segments
arrives in order with the assembler empty, and its ACK waits for the delayed
ACK timer, 10 ms by default, unless more than a segment's worth of data
arrives first. A peer that resends one segment for each ACK that moves
forward, as a NewReno sender does on a partial ACK and as Xray-core's own TCP
does, therefore refills the gap at one segment per delay: about 110 KiB/s on a
loopback, and one segment per round trip plus the delay on a real path.
Xray-core's MASQUE server drops the tail of a 512-packet queue, which leaves
hundreds of small holes; one download flow through it stopped for 1.5 to 3
seconds at every such loss.

`Socket::set_quick_ack` is off by default, and then nothing here applies: the
socket keeps no state for it and delays its ACKs as upstream does. A socket
that asks for it remembers `rx_high`, the end of the highest data the peer was
seen to send inside the window, whether the assembler kept that segment or
dropped it. A segment that arrives while the data in order ends short of
`rx_high` fills all or part of a gap, recorded or not, and is answered with an
ACK at once, by the same reply upstream gives for a recorded gap. The segment
that closes the gap is answered that way too; what follows it in order is
delayed again. `rx_high` never passes the right edge of the window, so a peer
can make the socket acknowledge without delay for one window of data at most.
The setting outlives `reset`; `rx_high` does not. It costs eight bytes per
socket.

The adapter's sockets ask for it, for WireGuard and for a CONNECT-IP tunnel
alike, and the adapter builds this crate with 32 ranges, so that less is
dropped and resent to begin with. The sockets that terminate the TUN link in
`xray-core-rs` do not ask for it.

Tests cover a gap past the assembler's ranges refilled one segment at a time,
with the sequence numbers taken across both wraps, the delayed ACK of data in
order before and after such a gap, a gap the assembler records, which is
answered as without the setting, the setting disabled and a reset. One more
runs the forgotten gap on a socket that did not ask and finds what upstream
does: one segment per delay. The crate's own tests are built with four ranges
whatever the feature (`config` is fixed under `cfg(test)`), so the adapter
has a wire test of its own with 32. The selected-feature library suite runs
482 tests and the default-feature suite 712.

## FIN retransmission without fast recovery

When only a FIN remains in flight, a socket with loss recovery disabled
retries it on the retransmission timer. A third duplicate ACK used to replace
that timer with a fast retransmit that had no buffered data to send. TUN
sockets now keep the original deadline. The regression test checks that the
FIN goes out again at that deadline and that duplicate ACKs send nothing
earlier. Fast recovery on WireGuard and MASQUE sockets is unchanged.

## ICMPv6 Parameter Problem replies

For an unrecognized Next Header, RFC 8200 section 4 specifies the offset
of the field containing the unrecognized value. The base header carries
this field at byte 6. With a Hop-by-Hop header, the field is at byte 40.
The ICMPv6 quote keeps the Hop-by-Hop header so the pointer identifies
the same byte in the original packet and in the reply.

## Asking for data beyond a gap

`Socket::has_out_of_order_data` says whether the receive buffer holds octets
past a gap, which `recv_queue` does not count. The WireGuard adapter gives the
pages under an idle receive buffer back to the system, and may do that only
while neither kind of data is in it. The method reads the assembler and changes
nothing. One test covers a gap behind an empty queue, before and after it is
filled.
