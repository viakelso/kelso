// Package httpapi holds the public API handlers. The generated strict-server interface in gen is a contract derived
// from api/openapi/kelso.v1.yaml; never edit gen by hand, run `make generate`.
package httpapi

//go:generate ../../../.bin/oapi-codegen -config oapi-codegen.yaml ../../../api/openapi/kelso.v1.yaml
//go:generate go -C ../../../api run ./internal/cmd/splitgen ../gateway/internal/httpapi/gen/api.gen.go
