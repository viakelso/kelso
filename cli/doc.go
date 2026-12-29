// Package cli is the root of the kelso CLI module: cmd/kelso is the binary and internal/app holds the
// commands. The CLI talks to the gateway only through the public API (api/openapi) and maps errors with the
// api/problem registry; it never imports gateway or broker code.
package cli
