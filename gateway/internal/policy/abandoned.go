package policy

import (
	"context"
	"errors"
	"maps"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

var errNoAbandonedPolicy = errors.New("policy: no abandoned entries")

// ReconcileAbandoned removes the entries and locks of never-published abandoned proposals. The connection marker
// and the active entry are the retry record, independent of Connect session retention and broker confirmation.
func (s *Store) ReconcileAbandoned(ctx context.Context, wsp core.WorkspaceID) error {
	var abandoned []store.ConnectionAbandonedPoliciesRow
	var base *Document
	_, err := s.insertWith(ctx, wsp, core.PrincipalID("system"), true, "policy.abandoned_connections_removed", insertOpts{
		prepare: func(q *store.Queries, prev *Document) error {
			if prev == nil || len(prev.Connections) == 0 {
				return errNoAbandonedPolicy
			}
			ids := slices.Sorted(maps.Keys(prev.Connections))
			var err error
			abandoned, err = q.ConnectionAbandonedPolicies(ctx, string(wsp), ids)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			if len(abandoned) == 0 {
				return errNoAbandonedPolicy
			}
			var owners, cons []string
			for _, c := range abandoned {
				cons = append(cons, c.ID)
				if c.OwnerUserID != nil {
					owners = append(owners, *c.OwnerUserID)
				}
			}
			if _, err = q.UserHoldAll(ctx, string(wsp), owners); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			if _, err = q.ConnectionLockAll(ctx, string(wsp), cons); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			abandoned, err = q.ConnectionAbandonedPolicies(ctx, string(wsp), cons)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			for _, c := range abandoned {
				if c.OwnerUserID != nil && !slices.Contains(owners, *c.OwnerUserID) {
					return kelso.New(problem.Conflict, "connection owner changed")
				}
			}
			return nil
		},
		// These locked rows never became accounts; removing their entries cannot widen a live connection.
		gateBase: func() *Document { return base },
	}, func(prev *Document) (*Document, *Policy, string, bool, error) {
		if len(abandoned) == 0 {
			return nil, nil, "", true, nil
		}
		doc, err := cloneDocument(prev)
		if err != nil {
			return nil, nil, "", false, err
		}
		gone := map[string]bool{}
		for _, c := range abandoned {
			gone[c.ID] = true
			delete(doc.Connections, c.ID)
			if doc.Permissions != nil {
				delete(doc.Permissions.Services, c.ID)
			}
		}
		if doc.Masking != nil {
			doc.Masking.Locks = slices.DeleteFunc(doc.Masking.Locks, func(l Lock) bool { return gone[l.Connection] })
		}
		ndoc, p, source, skip, err := s.regenerated(wsp, doc)
		base = ndoc
		return ndoc, p, source, skip, err
	})
	if errors.Is(err, errNoAbandonedPolicy) {
		return nil
	}
	return err
}
