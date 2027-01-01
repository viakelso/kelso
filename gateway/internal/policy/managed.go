package policy

import (
	"bytes"
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// SetCategories sets the four permissions of a managed workspace for the app that runs it, by, and nothing else of its
// settings (37 Policy within the ceiling). A loosening asks nobody: the operator's ceiling holds every decision, whatever
// stands here. follow runs in the same transaction, under the policy lock, and its error undoes the change.
func (s *Store) SetCategories(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, to CategoryPermissions,
	follow func(ctx context.Context, q *store.Queries) error) error {
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return err
	}
	own, err := s.ownLocksOf(ctx, wsp)
	if err != nil {
		return err
	}
	var before, after json.RawMessage
	_, err = s.insertWith(ctx, wsp, by, true, "policy.created", insertOpts{
		fromDefaults: true,
		within: func(q *store.Queries, v core.PolicyVersion) error {
			if err := follow(ctx, q); err != nil {
				return err
			}
			if bytes.Equal(before, after) {
				return nil
			}
			return s.appendAudit(ctx, q, wsp, "permissions.changed", by, map[string]any{"version": v.Version, "old": before, "new": after})
		},
	}, func(prev *Document) (*Document, *Policy, string, bool, error) {
		none := func(err error) (*Document, *Policy, string, bool, error) { return nil, nil, "", false, err }
		perms := *documentPermissions(prev)
		if before, err = json.Marshal(&perms); err != nil {
			return none(kelso.Wrap(problem.Internal, err, ""))
		}
		perms.CategoryPermissions = to
		if after, err = json.Marshal(&perms); err != nil {
			return none(kelso.Wrap(problem.Internal, err, ""))
		}
		d, p, src, err := s.withPermissions(wsp, prev, after, ix, own)
		if err != nil {
			return none(err)
		}
		return d, p, string(src), false, nil
	})
	return err
}
