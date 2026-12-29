// Package view is the gateway's side of the Kelso-View header (docs/design/24-agent-interface.md, The view). HTTP
// middleware in gateway/internal/httpapi decodes the header once for /v1 and /mcp and puts the view in the request
// context; handlers and the MCP server only read it from there, with FromContext.
//
// It holds the type, the context accessors and what applies a view: validation beyond the wire form, cleaning the note
// as connector text, narrowing a catalog and the account rules 5 and 6 of 24.
package view

import (
	"context"

	sdkview "viakelso.com/kelso/sdk/go/view"
)

// View is a decoded view (sdk/go/view): it only narrows what the token allows.
type View = sdkview.View

type ctxKey struct{}

// NewContext returns ctx carrying v.
func NewContext(ctx context.Context, v View) context.Context {
	return context.WithValue(ctx, ctxKey{}, v)
}

// FromContext returns the request's view, and false when the request carried none: no narrowing then applies.
func FromContext(ctx context.Context) (View, bool) {
	v, ok := ctx.Value(ctxKey{}).(View)
	return v, ok
}
