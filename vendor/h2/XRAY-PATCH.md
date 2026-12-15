# h2 0.4.20: Go's stream WINDOW_UPDATE policy, Xray's MASQUE client, Go's request headers and stream window grants

Source: the complete unchanged-version crates.io `h2` **0.4.20** archive,
SHA256 `7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.
Upstream licenses remain intact, and so does the published lockfile apart
from its root entry. `XRAY-PATCH.diff` reconstructs the local source from that
archive with zero fuzz. Run
`scripts/check-vendored-sources.sh` to verify the archive, exact reconstruction,
and the library tests from an isolated copy.

## Package

The copy is the package `xray-h2` 0.4.2001: h2 0.4.20, fork
release 1 (`docs/vendored-forks.md`). The library is still named `h2`.
`XRAY-PATCH.diff` carries that in three more files: the manifest, the root
entry of `Cargo.lock`, and a notice above upstream's README. The manifest
changes the name, version, description, `documentation` and `repository`, and
excludes `Cargo.toml.orig` and `.cargo_vcs_info.json`: both came with
upstream's archive, and cargo writes its own into every package.

## Stream window update threshold

`client::Builder::stream_window_update_threshold(size)` makes a stream's
WINDOW_UPDATE due once `size` bytes of released capacity have accumulated, or
once the update would at least double the window the peer sees. This is the
policy of Go's `x/net/http2` (`inflow.add`, `inflowMinRefresh` = 4 KiB).

Upstream waits until released capacity reaches half of the remaining window.
With a reader that keeps up, that returns about a third of the initial window
at a time: 1.4 MB of a 4 MiB window. At an added 113 ms the sender then runs
short of credit while each update crosses the link, and XHTTP H2 downloads
measured 28% slower than Go's client (`docs/issue28-client-comparison.md`).

The XHTTP H2 client sets a sixteenth of its opening stream window, at least
4 KiB: an update for every read cost a fast download 16% of its throughput.
Connection-level updates, the server, and every caller that leaves the option
unset keep upstream behavior. Unit tests in
`proto/streams/flow_control.rs` cover the threshold, the doubling rule and the
unchanged default.

## Waiting for the server's SETTINGS

`client::SendRequest::poll_remote_settings` is ready once the server's first
SETTINGS frame has been applied, or fails once the connection did first.
Xray-core's MASQUE HTTP/2 client sends its extended CONNECT only after that
frame and refuses a server that did not enable the protocol in it; before
it, `is_extended_connect_protocol_enabled` reports `false` for any server.
A waiting task is woken by that frame, a connection error, GOAWAY or EOF.

## Xray-core's MASQUE request header block

Two `client::Builder` options let the MASQUE client write the header block
Xray-core v26.10.31's own HTTP/2 client writes:

- `send_header_table_size_limit(size)` caps the HPACK encoder's dynamic table
  below what the server allows, announcing the smaller table in the first
  header block, as Go's `hpack.Encoder.SetMaxDynamicTableSizeLimit`. Xray
  sets zero: a size update, then every field without indexing.
- `authority_after_method(true)` writes `:authority` right after `:method`,
  before `:scheme` and `:path`, the order of Chrome and of Go's writers.

Callers that leave them unset keep upstream behavior. Unit tests in
`hpack/encoder.rs` and `frame/headers.rs` cover both.

## Go's `net/http` request header block

XDRIVE reaches an HTTP storage the way Xray-core v26.10.31 does, through Go's
`net/http` HTTP/2 client, which writes a request's pseudo-headers as
`:authority`, `:method`, `:path`, `:scheme` (`internal/httpcommon`
`encodeHeaders`). `go_request_pseudo_order(true)` writes that order; it takes
precedence over `authority_after_method`. `go_hpack_choices(true)` now also
indexes as Go's `hpack.Encoder` does: a field goes into the dynamic table
whenever it fits, where upstream never indexes `:path`, `authorization`,
`content-length` and a few other names, nor a field larger than three quarters
of the table. With both, the block is the one Go's encoder writes; with a table
of size zero, as the MASQUE client sets, nothing is indexed either way. Callers
that leave them unset keep upstream behavior; unit tests in `frame/headers.rs`
and `hpack/encoder.rs` cover them.

## Stream receive window grants

`FlowControl::grant_capacity(size)` raises one stream's receive window by
`size` beyond what the stream has received, without touching the connection
window. A WINDOW_UPDATE may raise a window at any time (RFC 9113 section
6.9); upstream offers only `release_capacity`, which returns what a reader
took and releases it at both levels, so every stream keeps the window it
opened with. With the grant a stream can open with a small window and be
given more as its reader shows it uses it. The XHTTP H2 client on
memory-constrained hosts opens streams at the protocol's 65,535 bytes and
grows each one this way.

The update is queued as `release_capacity` queues one, under the stream
window update threshold above; a grant that would take the window the peer
sees past 2^31 - 1 is refused, and a stream that no longer receives sends no
update. Callers that never call it keep upstream behavior. Unit tests in
`proto/streams/recv.rs` cover the announced window and what it admits, the
refusal, the untouched connection window and a closed stream.

## Fuzzing build

`lib.rs` allows `missing_docs` on the `cfg(fuzzing)` bridge module
unconditionally; upstream allows it only with the `unstable` feature. Cargo caps
the lints of registry crates, but this copy is a path dependency, so its
`deny(missing_docs)` applies, and cargo-fuzz's `--cfg fuzzing` build failed on
the undocumented bridge. Behavior is unchanged.
