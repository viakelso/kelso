package policy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// The step-up screen shows everything a loosening loosens (05 Step-up, 30 Rules 6): the lines below follow the
// request's summary, in full. A request that can't be judged (a stale If-Match, a bad document) gets no step-up.

// LooseningHeading heads the list of what a change loosens on the step-up screen.
const LooseningHeading = "This loosens what agents may do:"

// looseningLines is the heading and one line per reason; none when nothing loosens.
func looseningLines(reasons []string) []string {
	if len(reasons) == 0 {
		return nil
	}
	out := []string{LooseningHeading}
	for _, r := range reasons {
		out = append(out, "- "+r)
	}
	return out
}

// activeFor reads the active version's document, which must be the one ifMatch names (conflict otherwise; an empty
// ifMatch takes the active one).
func (s *Store) activeFor(ctx context.Context, wsp core.WorkspaceID, ifMatch string) (*Document, error) {
	var prev *Document
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		if ifMatch != "" && (!found || subtle.ConstantTimeCompare([]byte(etag(act.Hash)), []byte(ifMatch)) != 1) {
			return kelso.New(problem.Conflict, "If-Match does not match the active policy version")
		}
		if !found {
			return nil
		}
		p, err := s.compiled(act)
		if err != nil {
			return err
		}
		prev = p.Document()
		return nil
	})
	return prev, err
}

// PermissionsStepUpDetails lists what PUT /v1/admin/permissions with settings over the active version ifMatch
// names would loosen, as PutPermissions judges it, for the step-up screen.
func (s *Store) PermissionsStepUpDetails(ctx context.Context, wsp core.WorkspaceID, settings json.RawMessage, ifMatch string) ([]string, error) {
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return nil, err
	}
	prev, err := s.activeFor(ctx, wsp, ifMatch)
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, kelso.New(problem.NotFound, "no active policy")
	}
	next, _, _, err := s.withPermissions(wsp, prev, settings, ix)
	if err != nil {
		return nil, err
	}
	return looseningLines(wideningReasons(prev, next, ix)), nil
}

// ActivationStepUpDetails lists what activating version over the active version ifMatch names would loosen, as
// Activate judges it, for the step-up screen.
func (s *Store) ActivationStepUpDetails(ctx context.Context, wsp core.WorkspaceID, version string, ifMatch string) ([]string, error) {
	n, err := strconv.Atoi(version)
	if err != nil {
		return nil, kelso.New(problem.NotFound, "policy version")
	}
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return nil, err
	}
	prev, err := s.activeFor(ctx, wsp, ifMatch)
	if err != nil {
		return nil, err
	}
	var next *Policy
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := byNumber(ctx, q, wsp, n)
		if err != nil {
			return err
		}
		next, err = s.compiled(row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return looseningLines(wideningReasons(prev, next.Document(), ix)), nil
}

// DraftWidening says what storing and activating source in place of the active version would loosen, for a change
// set's diff (30 A proposed change set): the reasons, as Activate judges them. A draft that doesn't parse is
// invalid_input naming the problem.
func (s *Store) DraftWidening(ctx context.Context, wsp core.WorkspaceID, source string) ([]string, error) {
	doc, _, err := parse([]byte(source), s.opts...)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, "source")
	}
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return nil, err
	}
	prev, err := s.activeFor(ctx, wsp, "")
	if err != nil {
		return nil, err
	}
	return wideningReasons(prev, doc, ix), nil
}

// ActivationWidening is what activating version over the active one would loosen, as Activate judges it.
func (s *Store) ActivationWidening(ctx context.Context, wsp core.WorkspaceID, version int) ([]string, error) {
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return nil, err
	}
	prev, err := s.activeFor(ctx, wsp, "")
	if err != nil {
		return nil, err
	}
	var next *Policy
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := byNumber(ctx, q, wsp, version)
		if err != nil {
			return err
		}
		next, err = s.compiled(row)
		return err
	}); err != nil {
		return nil, err
	}
	return wideningReasons(prev, next.Document(), ix), nil
}
