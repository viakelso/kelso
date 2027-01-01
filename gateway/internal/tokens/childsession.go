package tokens

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Child sessions (23 Taint: "Agents get child sessions tainted by what they were handed"; ADR-0030 §3). An app with
// agents:mint mints an agent with kelso_session=child and kelso_taint_from=<refs>; the token exchange checks the
// request's shape (only a non-agent subject, at most core.MaxTaintFrom references, each evt_, itm_ or fh_) and calls
// Mint in its transaction. The child is a new work session under the parent (the minting family's session), in its
// lineage, whose taint is the highest of:
//
//   - the parent's taint (the stored one, or the TaintTracker's when it says more);
//   - the app's mint_taint_floor, when an app is in the subject's lineage;
//   - the taint of every named reference, as TaintTracker.TaintOf reports it for the subject's owner key.
//
// A reference the owner wasn't given (unknown, another chain's, or older than core.ReadTaintTTL) refuses the mint
// with taint_source_unknown: it never silently starts clean. Without a TaintTracker no reference can be checked,
// so any reference refuses the mint the same way. The child never starts below any of the three (a property test
// holds that).

// ChildConfig configures ChildSessions.
type ChildConfig struct {
	// Taints looks up the named references' taints and the parent's current taint. Nil: references are refused
	// (taint_source_unknown) and the parent's stored taint is used.
	Taints core.TaintTracker
	// Audit receives session.tainted when the child starts above its parent, in the exchange's transaction.
	Audit       core.AuditLog
	Clock       core.Clock
	SessionIdle time.Duration // a parent idle this long can't have children; default 24 h, as Config
	SessionMax  time.Duration // the child's longest life, capped at its parent's expiry; default 7 days
}

// ChildSessions implements core.ChildSessions.
type ChildSessions struct {
	cfg ChildConfig
}

var _ core.ChildSessions = (*ChildSessions)(nil)

// NewChildSessions returns the child-session minter for Deps.Children.
func NewChildSessions(c ChildConfig) *ChildSessions {
	if c.Clock == nil {
		c.Clock = core.SystemClock{}
	}
	if c.SessionIdle <= 0 {
		c.SessionIdle = 24 * time.Hour
	}
	if c.SessionMax <= 0 {
		c.SessionMax = 7 * 24 * time.Hour
	}
	return &ChildSessions{cfg: c}
}

// taintRank orders taints. Anything unknown ranks above high, so a corrupt value fails closed.
func taintRank(t core.Taint) int {
	switch t {
	case core.TaintNone, "":
		return 0
	case core.TaintBase:
		return 1
	case core.TaintHigh:
		return 2
	}
	return 3
}

// maxTaint returns the higher of two taints; an unknown value becomes high.
func maxTaint(a, b core.Taint) core.Taint {
	if taintRank(b) > taintRank(a) {
		a = b
	}
	switch taintRank(a) {
	case 0:
		return core.TaintNone
	case 3:
		return core.TaintHigh
	}
	return a
}

// Mint implements core.ChildSessions.
func (c *ChildSessions) Mint(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r core.ChildRequest) (core.WorkSession, error) {
	if q == nil || ids.Check(ids.PrefixSession, string(r.Parent)) != nil || len(r.Subject.IDs) == 0 {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session=child needs a session to inherit")
	}
	if len(r.TaintFrom) > core.MaxTaintFrom {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_taint_from")
	}
	refs := make([]core.Ref, 0, len(r.TaintFrom))
	for _, ref := range r.TaintFrom {
		if ids.CheckTaintSource(string(ref)) != nil {
			return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_taint_from")
		}
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	root := r.Subject.Root()
	if r.Owner.Root != root {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session=child: owner outside the chain")
	}
	now := c.cfg.Clock.Now()
	parent, err := q.ChildParentSession(ctx, string(wsp), string(r.Parent))
	if store.IsNotFound(err) {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session: outside the lineage")
	}
	if err != nil {
		return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
	}
	if parent.RootPrincipalID != string(root) || parent.ClosedAt != nil || !now.Before(parent.ExpiresAt) ||
		!now.Before(parent.LastActiveAt.Add(c.cfg.SessionIdle)) {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session: outside the lineage")
	}

	// The parent is locked FOR SHARE until the child commits: a raise of its stored taint either comes first and is
	// seen here, or waits and then reaches a session that already has its child. Taints.Current is the tracker's
	// own state and is read as of now.
	from := maxTaint(core.TaintNone, core.Taint(parent.Taint))
	if c.cfg.Taints != nil {
		cur, err := c.cfg.Taints.Current(store.Join(ctx, q), wsp, r.Parent)
		if err != nil {
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		from = maxTaint(from, cur)
	}
	taint := maxTaint(from, r.Floor)
	if r.App != "" {
		f, err := q.AppFloor(ctx, string(wsp), string(r.App))
		if store.IsNotFound(err) {
			return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session=child: unknown app")
		}
		if err != nil {
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		if f.Status != "active" {
			return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_session=child: the app is disabled")
		}
		taint = maxTaint(taint, core.Taint(f.MintTaintFloor))
	}
	if len(refs) > 0 {
		if c.cfg.Taints == nil {
			return core.WorkSession{}, kelso.New(problem.TaintSourceUnknown, "")
		}
		rt, err := c.cfg.Taints.TaintOf(store.Join(ctx, q), wsp, r.Owner, refs)
		switch {
		case kelso.CodeOf(err) == problem.TaintSourceUnknown:
			return core.WorkSession{}, kelso.New(problem.TaintSourceUnknown, "")
		case err != nil:
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		taint = maxTaint(taint, rt)
	}

	exp := now.Add(c.cfg.SessionMax)
	if parent.ExpiresAt.Before(exp) {
		exp = parent.ExpiresAt
	}
	// The child is created by whoever created its parent: it is in the same lineage (05 Work sessions), so the
	// minted agent, a descendant of that family, can join it later and its revocation closes it. Managed work instead
	// selects the shared session: ending one token never forgets what the user's other agents read.
	var ws store.WorkSession
	if r.Existing != "" {
		ws, err = q.LockWorkSession(ctx, string(wsp), string(r.Existing))
		if err != nil {
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		if ws.RootPrincipalID != string(root) || ws.ClosedAt != nil || ws.ContinuedBy != nil || !now.Before(ws.ExpiresAt) {
			return core.WorkSession{}, kelso.New(problem.SessionEnded, "")
		}
		ws, err = q.MergeManagedSessionState(ctx, string(taint), parent.ConfMax, string(wsp), ws.ID)
	} else {
		ws, err = q.InsertWorkSession(ctx, store.InsertWorkSessionParams{
			WorkspaceID: string(wsp), ID: ids.New(ids.PrefixSession), RootPrincipalID: parent.RootPrincipalID,
			CreatorFamilyID: parent.CreatorFamilyID, CreatorPrincipalID: parent.CreatorPrincipalID,
			ParentSessionID: &parent.ID, Taint: string(taint), ConfMax: parent.ConfMax, CreatedAt: now, ExpiresAt: exp,
		})
	}
	if err != nil {
		return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
	}
	if taintRank(taint) > taintRank(from) && c.cfg.Audit != nil {
		refList := make([]string, len(refs))
		for i, ref := range refs {
			refList[i] = string(ref)
		}
		fields := map[string]any{"session": ws.ID, "parent": parent.ID, "from": string(from), "to": string(taint),
			"cause": "child", "refs": refList}
		if r.App != "" {
			fields["app"] = string(r.App)
		}
		if err := c.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
			Event: core.EventSessionTainted, Time: now, Fields: fields}); err != nil {
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
	}
	return core.WorkSession{ID: core.SessionID(ws.ID), Taint: core.Taint(ws.Taint), ConfMax: ws.ConfMax, CreatedAt: ws.CreatedAt,
		ExpiresAt: ws.ExpiresAt}, nil
}
