package taint

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/inject"
)

// TxFunc runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type TxFunc func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Config wires a Tracker. Tx is required.
type Config struct {
	Tx    TxFunc
	Audit core.AuditLog    // session.tainted; nil logs nothing (tests)
	Apps  core.AppRegistry // an app's automation; nil: every app counts as automated (fails closed)
	Clock core.Clock       // nil: the system clock
	// ReaderSessionTTL bounds a reader session when its family has no end; default 400 days.
	ReaderSessionTTL time.Duration
}

// Tracker implements core.TaintTracker over the store (10 Taint, 23 Taint: who read what):
//
//   - a read's taint is the highest level of its fields' injection entries (blocked counts as high), or high when
//     anything went unscreened; fields whose connection has its taint switch off don't count;
//   - session taint is the work session's, persisted and monotonic (RaiseWorkSessionTaint); every rise is a
//     session.tainted audit entry in the same transaction, with its cause (references, never content);
//   - Observe raises the session the read ran under, except for an interactive app's own token, whose reads raise the
//     family's reader session and never the user-action session; agents, PATs and automated apps taint the session they
//     run under (and an app whose registration can't be read counts as automated);
//   - for app chains, Observe records every read item's reference with that item's taint in the read-taint record,
//     which ChildSessions reads (TaintOf) to start an agent at the taint of what it was handed.
type Tracker struct {
	cfg Config
}

var _ core.TaintTracker = (*Tracker)(nil)

// New returns a Tracker.
func New(cfg Config) (*Tracker, error) {
	if cfg.Tx == nil {
		return nil, errors.New("taint: Tx is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.ReaderSessionTTL <= 0 {
		cfg.ReaderSessionTTL = 400 * 24 * time.Hour
	}
	return &Tracker{cfg: cfg}, nil
}

// Rank orders taints: none 0, base 1, high 2; anything else ranks as high (fails closed).
func Rank(t core.Taint) int {
	switch t {
	case core.TaintNone, "":
		return 0
	case core.TaintBase:
		return 1
	}
	return 2
}

// Max returns the higher of two taints.
func Max(a, b core.Taint) core.Taint {
	if Rank(b) > Rank(a) {
		a = b
	}
	return normal(a)
}

func normal(t core.Taint) core.Taint {
	switch Rank(t) {
	case 0:
		return core.TaintNone
	case 1:
		return core.TaintBase
	}
	return core.TaintHigh
}

// fromLevel maps a field's injection level to the taint it causes.
func fromLevel(l string) core.Taint {
	switch inject.Level(l) {
	case inject.LevelNone:
		return core.TaintNone
	case inject.LevelBase:
		return core.TaintBase
	}
	return core.TaintHigh
}

// Of returns the taint a screening carries (10 Taint): the highest of its fields' levels, blocked as high, and high
// when anything is unscreened. Fields marked taint_off don't count.
func Of(sc *screen.Screening) core.Taint {
	if sc == nil {
		return core.TaintNone
	}
	t := core.TaintNone
	if len(sc.Unscreened) > 0 {
		return core.TaintHigh
	}
	for _, f := range sc.Fields {
		if f.Injection == nil || slices.Contains(f.Injection.Reasons, ReasonTaintOff) {
			continue
		}
		t = Max(t, fromLevel(f.Injection.Level))
	}
	return t
}

// ItemTaints returns each item reference's taint in a screening: the highest level of the fields under the item,
// and of the fields under no item (they could belong to any). Unscreened content taints every item high.
func ItemTaints(sc *screen.Screening) map[core.Ref]core.Taint {
	if sc == nil || len(sc.Items) == 0 {
		return nil
	}
	out := make(map[core.Ref]core.Taint, len(sc.Items))
	paths := make([]string, len(sc.Items))
	for i, it := range sc.Items {
		paths[i] = pointerToPath(it.Path)
		out[core.Ref(it.Ref)] = core.TaintNone
	}
	stray := core.TaintNone
	if len(sc.Unscreened) > 0 {
		stray = core.TaintHigh
	}
	for _, f := range sc.Fields {
		if f.Injection == nil || slices.Contains(f.Injection.Reasons, ReasonTaintOff) {
			continue
		}
		t := fromLevel(f.Injection.Level)
		owned := false
		for i, p := range paths {
			if under(f.Path, p) {
				ref := core.Ref(sc.Items[i].Ref)
				out[ref] = Max(out[ref], t)
				owned = true
			}
		}
		if !owned {
			stray = Max(stray, t)
		}
	}
	for r, t := range out {
		out[r] = Max(t, stray)
	}
	return out
}

// pointerToPath spells a JSON pointer as a concrete path, reading all-digit tokens as array indexes. Item pointers
// end in an index; a list pointer whose keys are digits is misread, which only makes ItemTaints count its fields as
// stray: over-tainting, never under.
func pointerToPath(ptr string) string {
	if ptr == "" || !strings.HasPrefix(ptr, "/") {
		return ""
	}
	path := ""
	for _, tok := range strings.Split(ptr[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		if n, err := strconv.Atoi(tok); err == nil && n >= 0 && tok == strconv.Itoa(n) {
			path = childIndex(path, n)
		} else {
			path = childKey(path, tok)
		}
	}
	return path
}

// Classify implements core.TaintTracker.
func (t *Tracker) Classify(_ context.Context, _ core.WorkspaceID, sc *screen.Screening) (core.Taint, error) {
	return Of(sc), nil
}

// Observe implements core.TaintTracker.
func (t *Tracker) Observe(ctx context.Context, p core.Principal, session core.SessionID, sc *screen.Screening) (core.Taint, error) {
	taint := Of(sc)
	target, err := t.readTarget(ctx, p, session)
	if err != nil {
		return "", err
	}
	var refs []string
	if sc != nil {
		for _, it := range sc.Items {
			refs = append(refs, it.Ref)
		}
	}
	err = t.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		if target != "" && taint != core.TaintNone {
			if err := t.raiseShared(ctx, q, p.Workspace, target, taint, "read", refs); err != nil {
				return err
			}
			if err := t.raise(ctx, q, p.Workspace, target, taint, "read", refs); err != nil {
				return err
			}
		}
		if err := t.showSession(ctx, q, p.Workspace, session, sc); err != nil {
			return err
		}
		if p.App != "" && sc != nil && len(sc.Items) > 0 {
			byTaint := map[core.Taint][]core.Ref{}
			for r, it := range ItemTaints(sc) {
				byTaint[it] = append(byTaint[it], r)
			}
			for it, rs := range byTaint {
				if err := t.Record(ctx, q, p.Workspace, core.OwnerOf(p), rs, it); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return taint, nil
}

// showSession sets the screening block's session taint to the session's taint after this read (10 The screening
// block): the caller sees the taint its next decision will be made under. For an interactive app's own read that is
// the user-action session the call ran under, which the read leaves clean; the reader session is not shown.
func (t *Tracker) showSession(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, sc *screen.Screening) error {
	if sc == nil || sc.Session == nil || session == "" || sc.Session.ID != string(session) {
		return nil
	}
	now, err := current(ctx, q, wsp, session)
	if err != nil {
		return err
	}
	sc.Session.Taint = string(Max(core.Taint(sc.Session.Taint), now))
	return nil
}

// readTarget is the session that a read of p under session raises. An interactive app's own reads raise its family's
// reader session. Without a family there is no reader session to raise, so the read taints the session it ran under
// (fail closed).
func (t *Tracker) readTarget(ctx context.Context, p core.Principal, session core.SessionID) (core.SessionID, error) {
	if p.Family == "" || !core.InteractiveApp(ctx, p, t.cfg.Apps) {
		return session, nil
	}
	return t.ReaderSession(ctx, p.Workspace, p.Family)
}

// RaiseRead implements core.TaintTracker.
func (t *Tracker) RaiseRead(ctx context.Context, p core.Principal, session core.SessionID, to core.Taint) error {
	if session == "" || Rank(to) == 0 {
		return nil
	}
	target, err := t.readTarget(ctx, p, session)
	if err != nil {
		return err
	}
	return t.RaiseTo(ctx, p.Workspace, target, to)
}

// RaiseTo implements core.TaintTracker.
func (t *Tracker) RaiseTo(ctx context.Context, wsp core.WorkspaceID, session core.SessionID, to core.Taint) error {
	if session == "" || Rank(to) == 0 {
		return nil
	}
	return t.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := t.raiseShared(ctx, q, wsp, session, to, "raise", nil); err != nil {
			return err
		}
		return t.raise(ctx, q, wsp, session, to, "raise", nil)
	})
}

// RaiseIn is RaiseTo in q's transaction: a caller that holds a transaction raises the session in it, so the raise
// commits or rolls back with what it guards and takes no second pool connection.
func (t *Tracker) RaiseIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, to core.Taint) error {
	if session == "" || Rank(to) == 0 {
		return nil
	}
	return t.raise(ctx, q, wsp, session, to, "raise", nil)
}

// raise raises a session in q's transaction and logs session.tainted when the taint rose. A call that began before an
// app's session went on in another one (work_sessions.continued_by) still names the old one: the raise goes to both, or
// the app would write untainted after what it read. The old row's lock is taken first, so a renewal that is continuing
// the session either copies the raised taint or has named the new session by the time it is read here.
func (t *Tracker) raise(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, to core.Taint,
	cause string, refs []string) error {
	for next := string(session); next != ""; {
		before, err := q.LockWorkSessionTaint(ctx, string(wsp), next)
		if err != nil {
			return sessionErr(err)
		}
		if err := t.raiseOne(ctx, q, wsp, next, normal(core.Taint(before.Taint)), to, cause, refs); err != nil {
			return err
		}
		next = ""
		if before.ContinuedBy != nil {
			next = *before.ContinuedBy
		}
	}
	return nil
}

// raiseShared raises the session that all own tokens of an automated app share, when a user's own token reads under that of a work
// key (37 Which work session a token has). Only a token from before the app became automated does: an interactive app's own
// reads go to its reader session. The shared session's taint meets every agent of the user. It is called before raise, in the
// order in which every request locks these rows.
func (t *Tracker) raiseShared(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, to core.Taint,
	cause string, refs []string) error {
	shared, err := q.RaiseSharedWork(ctx, string(normal(to)), string(wsp), string(session))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "raise taint")
	}
	for _, s := range shared {
		if s != nil {
			if err := t.raise(ctx, q, wsp, core.SessionID(*s), to, cause, refs); err != nil {
				return err
			}
		}
	}
	return nil
}

func sessionErr(err error) error {
	if store.IsNotFound(err) {
		return kelso.New(problem.NotFound, "work session")
	}
	return kelso.Wrap(problem.Internal, err, "work session")
}

// raiseOne raises one session, whose row is locked and tainted from.
func (t *Tracker) raiseOne(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session string, from, to core.Taint,
	cause string, refs []string) error {
	if Rank(to) <= Rank(from) {
		return nil
	}
	after, err := q.RaiseWorkSessionTaint(ctx, string(normal(to)), string(wsp), session)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "raise taint")
	}
	if t.cfg.Audit == nil || after.Taint == string(from) {
		return nil
	}
	fields := map[string]any{"session": session, "from": string(from), "to": after.Taint, "cause": cause}
	if len(refs) > 0 {
		if len(refs) > 100 {
			refs = refs[:100]
		}
		fields["refs"] = refs
	}
	return t.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent, Event: core.EventSessionTainted,
		Time: t.cfg.Clock.Now(), Fields: fields})
}

// current returns a session's taint: that of the session it went on in, if it did, which is never lower.
func current(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID) (core.Taint, error) {
	for id := string(session); ; {
		ws, err := q.GetWorkSession(ctx, string(wsp), id)
		if err != nil {
			return "", sessionErr(err)
		}
		if ws.ContinuedBy == nil {
			return normal(core.Taint(ws.Taint)), nil
		}
		id = *ws.ContinuedBy
	}
}

// Current implements core.TaintTracker.
func (t *Tracker) Current(ctx context.Context, wsp core.WorkspaceID, session core.SessionID) (core.Taint, error) {
	if session == "" {
		return core.TaintNone, nil
	}
	var out core.Taint
	err := t.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		out, err = current(ctx, q, wsp, session)
		return err
	})
	return out, err
}

// ReaderSession implements core.TaintTracker: the family's reader session, created on first use as a work session
// of the family's root, with no parent, that ends when the family does.
func (t *Tracker) ReaderSession(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID) (core.SessionID, error) {
	if family == "" {
		return "", kelso.New(problem.InvalidInput, "family")
	}
	var out core.SessionID
	err := t.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.LockReaderSession(ctx, string(wsp), string(family)); err != nil {
			return kelso.Wrap(problem.Internal, err, "reader session")
		}
		id, err := q.GetReaderSession(ctx, string(wsp), string(family))
		if err == nil {
			out = core.SessionID(id)
			return nil
		}
		if !store.IsNotFound(err) {
			return kelso.Wrap(problem.Internal, err, "reader session")
		}
		fam, err := q.GetTokenFamily(ctx, string(wsp), string(family))
		if err != nil {
			if store.IsNotFound(err) {
				return kelso.New(problem.NotFound, "token family")
			}
			return kelso.Wrap(problem.Internal, err, "token family")
		}
		now := t.cfg.Clock.Now()
		exp := now.Add(t.cfg.ReaderSessionTTL)
		if fam.NotAfter != nil { // by the database's clock (05 The clock), and the session's end by this one
			at, err := q.DatabaseClock(ctx, string(wsp))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "reader session")
			}
			exp = now.Add(min(t.cfg.ReaderSessionTTL, fam.NotAfter.Sub(at)))
		}
		root := fam.PrincipalID // a root family's principal is the root
		if fam.RootPrincipalID != nil && *fam.RootPrincipalID != "" {
			root = *fam.RootPrincipalID
		}
		ws := ids.New(ids.PrefixSession)
		fid := string(family)
		if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ws,
			RootPrincipalID: root, CreatorFamilyID: &fid, Taint: string(core.TaintNone),
			ConfMax: "public", CreatedAt: now, ExpiresAt: exp}); err != nil {
			return kelso.Wrap(problem.Internal, err, "reader session")
		}
		if err := q.InsertReaderSession(ctx, string(wsp), fid, ws, now); err != nil {
			return kelso.Wrap(problem.Internal, err, "reader session")
		}
		out = core.SessionID(ws)
		return nil
	})
	return out, err
}

// Record implements core.TaintTracker. A nil q runs in a transaction of its own.
func (t *Tracker) Record(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, owner core.OwnerKey, refs []core.Ref, to core.Taint) error {
	if len(refs) == 0 {
		return nil
	}
	rs := make([]string, 0, len(refs))
	for _, r := range refs {
		if ids.CheckTaintSource(string(r)) != nil {
			return kelso.New(problem.InvalidInput, "reference")
		}
		rs = append(rs, string(r))
	}
	slices.Sort(rs)
	rs = slices.Compact(rs)
	h := owner.Hash()
	now := t.cfg.Clock.Now()
	rec := func(q *store.Queries) error {
		n, err := q.RecordReadTaints(ctx, store.RecordReadTaintsParams{WorkspaceID: string(wsp), ChainHash: h[:], Refs: rs,
			Taint: string(normal(to)), ExpiresAt: now.Add(core.ReadTaintTTL), Now: now})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "read taints")
		}
		if n != int64(len(rs)) {
			// The workspace row was out of sight (another workspace's transaction): nothing was kept.
			return kelso.New(problem.Internal, "read taints")
		}
		return nil
	}
	if q != nil {
		return rec(q)
	}
	return t.cfg.Tx(ctx, wsp, rec)
}

// TaintOf implements core.TaintTracker: taint_source_unknown when any reference is malformed, unknown to the owner
// or expired; a reference never silently counts as clean.
func (t *Tracker) TaintOf(ctx context.Context, wsp core.WorkspaceID, owner core.OwnerKey, refs []core.Ref) (core.Taint, error) {
	if len(refs) == 0 {
		return core.TaintNone, nil
	}
	if len(refs) > core.MaxTaintFrom {
		return "", kelso.New(problem.InvalidInput, "kelso_taint_from")
	}
	rs := make([]string, 0, len(refs))
	for _, r := range refs {
		if ids.CheckTaintSource(string(r)) != nil {
			return "", kelso.New(problem.TaintSourceUnknown, "")
		}
		rs = append(rs, string(r))
	}
	slices.Sort(rs)
	rs = slices.Compact(rs)
	h := owner.Hash()
	out := core.TaintNone
	err := t.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ReadTaintsOf(ctx, string(wsp), h[:], rs, t.cfg.Clock.Now())
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "read taints")
		}
		if len(rows) != len(rs) {
			return kelso.New(problem.TaintSourceUnknown, "")
		}
		for _, r := range rows {
			out = Max(out, core.Taint(r.Taint))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

// Sweep deletes a workspace's expired read taints and returns how many went.
func (t *Tracker) Sweep(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	err := t.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n, err = q.SweepReadTaints(ctx, string(wsp), t.cfg.Clock.Now())
		return err
	})
	return n, err
}
