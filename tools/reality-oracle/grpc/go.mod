// A module of its own, deliberately, for the reason the masquerade oracle next
// door is one: the root module holds exactly the uTLS graph Xray-core builds
// its ClientHellos with, and both requirements below would move it through
// their own graphs. Keeping this oracle out of the root module keeps the two
// dependency graphs from colliding.
//
// Separate from the masquerade module as well as from the root one, because
// that module's graph is minimal on purpose: it imports only
// xray-core/common/utils, so module-graph pruning leaves it three entries in
// go.sum. Adding gRPC there would grow it to this one's size for no benefit to
// either.
//
// Run it from anywhere in the repo with `go run -C`:
//
//	go run -C tools/reality-oracle/grpc -tags reality_oracle_grpc_wire . -wire request_headers
//
// `go mod tidy` drops the requirements below, because the only file that needs
// them sits behind a build tag. Edit this file by hand.
//
// The Xray-core requirement is release v26.12.22, commit
// cb0b20ee851d7fd68a903756b0c6ae3cd6486349.
module xray-rust-tools/grpc-oracle

go 1.27

require (
	github.com/xtls/xray-core v1.260327.1-0.20261222153708-cb0b20ee851d
	golang.org/x/net v0.65.0
	google.golang.org/grpc v1.86.0
)

require (
	github.com/vishvananda/netlink v1.3.1 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	github.com/yuin/gopher-lua v1.1.2 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
