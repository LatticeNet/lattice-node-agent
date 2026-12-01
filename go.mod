module github.com/LatticeNet/lattice-node-agent

go 1.26.0

toolchain go1.26.10

require github.com/LatticeNet/lattice-sdk v0.2.24-0.20261201070026-e11ce95c4f24

require github.com/creack/pty v1.1.24

require (
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	golang.org/x/net v0.60.0
	golang.org/x/sys v0.48.0
	google.golang.org/grpc v1.83.1
	google.golang.org/protobuf v1.36.11
)

require (
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
)
