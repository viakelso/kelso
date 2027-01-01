package gen

//go:generate ../../../../.bin/oapi-codegen -config oapi-codegen.yaml ../../../../api/openapi/kelso.v1.yaml
//go:generate go -C ../../../../api run ./internal/cmd/splitgen ../cli/internal/fakegw/gen/api.gen.go
