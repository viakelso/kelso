// Package api holds the Go types and HTTP client generated from the public OpenAPI document
// (api/openapi/kelso.v1.yaml). Do not edit the .gen.go files: change the document and run
// `go generate ./...` in sdk/go. TestGeneratedUpToDate fails when the committed code no longer matches the document.
package api

//go:generate ../../../.bin/oapi-codegen -config oapi-codegen.models.yaml ../../../api/openapi/kelso.v1.yaml
//go:generate ../../../.bin/oapi-codegen -config oapi-codegen.client.yaml ../../../api/openapi/kelso.v1.yaml
//go:generate go -C ../../../api run ./internal/cmd/splitgen ../sdk/go/api/client.gen.go
