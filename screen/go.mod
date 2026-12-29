module viakelso.com/kelso/screen

go 1.27.0

toolchain go1.27.5

require (
	golang.org/x/net v0.64.0
	golang.org/x/text v0.44.0
	pgregory.net/rapid v1.3.0
	viakelso.com/kelso/conformance v0.0.0
	viakelso.com/kelso/pkg v0.0.0
)

require (
	github.com/emersion/go-imap/v2 v2.0.0-beta.9 // indirect
	github.com/emersion/go-message v0.18.2 // indirect
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6 // indirect
	github.com/emersion/go-smtp v0.26.0 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
)

replace viakelso.com/kelso/pkg => ../pkg

replace viakelso.com/kelso/conformance => ../conformance

replace viakelso.com/kelso/api => ../api
