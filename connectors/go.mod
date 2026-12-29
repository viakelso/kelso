module viakelso.com/kelso/connectors

go 1.27.0

toolchain go1.27.5

replace viakelso.com/kelso/pkg => ../pkg

replace viakelso.com/kelso/api => ../api

replace viakelso.com/kelso/conformance => ../conformance

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	pgregory.net/rapid v1.3.0
	viakelso.com/kelso/api v0.0.0
	viakelso.com/kelso/conformance v0.0.0
	viakelso.com/kelso/pkg v0.0.0
	viakelso.com/kelso/screen v0.0.0
)

require (
	github.com/emersion/go-imap/v2 v2.0.0-beta.9 // indirect
	github.com/emersion/go-message v0.18.2 // indirect
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6 // indirect
	github.com/emersion/go-smtp v0.26.0 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.13.0 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace viakelso.com/kelso/screen => ../screen
