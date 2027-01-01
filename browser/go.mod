module viakelso.com/kelso/browser

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/coder/websocket v1.8.15
	go.etcd.io/bbolt v1.4.3
	golang.org/x/sys v0.50.0
	google.golang.org/protobuf v1.36.12
	viakelso.com/kelso/api v0.0.0
	viakelso.com/kelso/conformance v0.0.0
	viakelso.com/kelso/pkg v0.0.0
)

require (
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
)

replace viakelso.com/kelso/pkg => ../pkg

replace viakelso.com/kelso/api => ../api

replace viakelso.com/kelso/conformance => ../conformance

replace viakelso.com/kelso/sdk/go => ../sdk/go
