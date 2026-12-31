package tokens

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Seen is what a caller may know of the workspace's connections (14 Shared and personal connections): the ones their
// person may use, for an auditor also every shared one, whose log entries they read, and for an owner or admin every
// one. Their agents and apps don't get the wider view with the role (oversees). Its zero value sees nothing.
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
	s := Seen{limits: p.Constraints, usable: make(map[string]bool, len(rows))}
	if oversees(p) {
		s.all = slices.Contains(p.Roles, store.RoleOwner) || slices.Contains(p.Roles, store.RoleAdmin)
		s.shared = slices.Contains(p.Roles, store.RoleAuditor)
	}
	for _, r := range rows {
		s.usable[r.ID] = true
	}
	return s, nil
}

// oversees reports whether p's roles show them connections they can't use: for the person themselves, in a web session or
// with their own CLI, as for the log (12 API), and for an agent that was given the right to propose changes to them. Any
// other agent or app has the names of its person's roles too, but only uses connections.
func oversees(p core.Principal) bool {
	return p.App == "" && (p.Kind == ids.KindUser || p.Kind == ids.KindDevice || p.HasScope(core.ScopeAdminPropose))
}

// Has reports whether the caller may know of the connection id with this scope ("" when it isn't known), within the
// limits of their token.
func (s Seen) Has(id, scope string) bool {
	return (s.all || s.usable[id] || s.shared && scope == "shared") && ConnectionAllowed(s.limits, core.ConnectionID(id))
}

// Usable reports whether the caller's person may use connection id, as far as membership goes.
func (s Seen) Usable(id string) bool { return s.usable[id] }
