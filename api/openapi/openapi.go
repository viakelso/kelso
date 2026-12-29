// Package openapi embeds the public API description (docs/design/13). This file set is a public contract
// (docs/design/36-contracts.md): kelso.v1.yaml changes only additively within /v1.
//
// Generated from it by `make generate`:
//   - gateway/internal/httpapi/gen (oapi-codegen strict server, models, embedded spec);
//   - web/packages/sdk-ts/src/gen (openapi-typescript).
package openapi

import _ "embed"

// Spec is the OpenAPI 3.1 document as YAML.
//
//go:embed kelso.v1.yaml
var Spec []byte
