package content

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// Lifted and Stricter expose lifted and stricter to the external tests.
var (
	Lifted   = lifted
	Stricter = stricter
)

// Open exposes open (a stored value's decryption) to the external tests.
func (s *Service) Open(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.WithheldItem) ([]byte, error) {
	return s.open(ctx, q, wsp, row)
}
