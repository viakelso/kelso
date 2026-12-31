package policy

import (
	"context"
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

// activationLines is what the step-up screen lists for activating next in place of prev: why it loosens the workspace,
// and the personal connections of the person behind ctx's request that it loosens; then which ones of others keep their
// settings, and what loosens for others too. Nothing when it loosens nothing.
func (s *Store) activationLines(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, prev, next *Document, ix OpIndex) ([]string, error) {
	e, err := s.personalEffect(ctx, q, wsp, prev, next, ix)
	if err != nil {
		return nil, err
	}
	if len(e.refused) > 0 {
		return nil, kelso.New(problem.PersonalConnection, refusedDetail(e.refused, newTrust(prev, next)))
	}
	out := looseningLines(e.reasonsFor(wideningReasons(prev, next, ix)))
	if len(out) > 0 {
		for _, l := range e.keeps {
			out = append(out, "personal connection "+l+" of another member keeps its permission settings until they follow the workspace again")
		}
		for _, l := range e.loosened {
			out = append(out, "it holds for another member's connection too: "+l)
		}
	}
	return out, nil
}

// linesFor is activationLines in a transaction of its own.
func (s *Store) linesFor(ctx context.Context, wsp core.WorkspaceID, prev, next *Document, ix OpIndex) (lines []string, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		lines, err = s.activationLines(ctx, q, wsp, prev, next, ix)
		return err
	})
	return lines, err
}

// setReasons is what next in place of prev would loosen, for a change set's diff: who confirms the set isn't known
// yet, so it lists every personal connection next widens, whoever owns it.
func (s *Store) setReasons(ctx context.Context, wsp core.WorkspaceID, prev, next *Document, ix OpIndex) ([]string, error) {
	var e personalEffect
	if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		e, err = s.personalEffect(ctx, q, wsp, prev, next, ix)
		return err
	}); err != nil {
		return nil, err
	}
	return withPersonalReasons(wideningReasons(prev, next, ix), e.lines), nil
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
		if ifMatch != "" && !activeIs(act, found, ifMatch) {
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
		if prev, err = cloneDocument(nil); err != nil {
			return nil, err
		}
	}
	own, err := s.ownLocksOf(ctx, wsp)
	if err != nil {
		return nil, err
	}
	next, _, _, err := s.withPermissions(wsp, prev, settings, ix, own)
	if err != nil {
		return nil, err
	}
	return s.linesFor(ctx, wsp, prev, next, ix)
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
	return s.linesFor(ctx, wsp, prev, next.Document(), ix)
}

// DraftWidening says what storing and activating source in place of the active version would loosen, for a change
// set's diff (30 A proposed change set): the reasons, as Activate judges them. A draft that doesn't parse is
// invalid_input naming the problem.
func (s *Store) DraftWidening(ctx context.Context, wsp core.WorkspaceID, source string) ([]string, error) {
	_, doc, _, err := s.parseSource(ctx, wsp, source)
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
	return s.setReasons(ctx, wsp, prev, doc, ix)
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
	return s.setReasons(ctx, wsp, prev, next.Document(), ix)
}
