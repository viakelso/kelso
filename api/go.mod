module viakelso.com/kelso/api

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	go.yaml.in/yaml/v3 v3.0.6
	google.golang.org/protobuf v1.36.12
	viakelso.com/kelso/pkg v0.0.0
)

require (
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace viakelso.com/kelso/pkg => ../pkg
