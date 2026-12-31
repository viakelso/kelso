package tokens

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Seen is what a caller may know of the workspace's connections (14 Shared and personal connections): the ones their
// person may use, for an auditor also every shared one, whose log entries they read, and for an owner or admin every
// one. Its zero value sees nothing.
type Seen struct {
	all    bool
	shared bool
	limits core.Constraints
	usable map[string]bool
}

// SeenBy reads what p sees, removed connections too, of ids, or of all of them with nil.
func SeenBy(ctx context.Context, q *store.Queries, p core.Principal, ids []string) (Seen, error) {
	rows, err := q.ListUsableConnections(ctx, string(p.Workspace), true, ids, string(p.Root()))
	if err != nil {
		return Seen{}, kelso.Wrap(problem.Internal, err, "")
	}
	s := Seen{all: slices.Contains(p.Roles, store.RoleOwner) || slices.Contains(p.Roles, store.RoleAdmin), limits: p.Constraints,
		shared: slices.Contains(p.Roles, store.RoleAuditor), usable: make(map[string]bool, len(rows))}
	for _, r := range rows {
		s.usable[r.ID] = true
	}
	return s, nil
}

// Has reports whether the caller may know of the connection id with this scope ("" when it isn't known), within the
// limits of their token.
func (s Seen) Has(id, scope string) bool {
	return (s.all || s.usable[id] || s.shared && scope == "shared") && ConnectionAllowed(s.limits, core.ConnectionID(id))
}

// Usable reports whether the caller's person may use connection id, as far as membership goes.
func (s Seen) Usable(id string) bool { return s.usable[id] }
