package tokens

import (
	"context"
	"crypto/sha256"
	"encoding/binary"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Work keys (37 Which work session a token has). The managing app names a piece of work beside its assertion, and what that
// work has read is kept for the key: by the work session while its row is there, and by the key's own row after that
// (WorkSweep). Work without a key is one piece of work too, with the empty key.

// The length of a key, in characters.
const (
	minWorkKey = 16
	maxWorkKey = 128
)

// checkWorkKey checks a key's length and characters, A-Z a-z 0-9 . _ ~ -. The refusal names the parameter and never the key.
func checkWorkKey(key string) error {
	ok := len(key) >= minWorkKey && len(key) <= maxWorkKey
	for i := 0; ok && i < len(key); i++ {
		switch c := key[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '.', c == '_', c == '~', c == '-':
		default:
			ok = false
		}
	}
	if !ok {
		return kelso.New(problem.InvalidInput, "kelso_work")
	}
	return nil
}

// noWork is the key of the work without one.
var noWork = []byte{}

// hashWorkKey is all that kelso keeps of a key. Workspace, app and user are in it, so the same key elsewhere leaves another hash.
func hashWorkKey(wsp core.WorkspaceID, app core.AppID, user core.PrincipalID, key string) []byte {
	h := sha256.New()
	for _, part := range []string{"kelso-work-v1", string(wsp), string(app), string(user), key} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(part))) // a hash never fails
		_, _ = h.Write([]byte(part))
	}
	return h.Sum(nil)
}

// pieceOfWork is the work of a request, locked until its transaction ends, and the same user's work without a key, whose own
// session all own tokens of an automated app share. Without a key both are that one.
type pieceOfWork struct {
	wsp          core.WorkspaceID
	user         core.PrincipalID
	app          core.AppID
	row, unkeyed store.ManagedWork
}

// lockWork finds or begins a piece of work. Requests for one user's work run one after the other, so several that name a new
// key at once begin it once. While kelso may have forgotten keys with taint, one that it doesn't know begins at high.
func (s *Service) lockWork(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.PrincipalID, app core.AppID, key []byte) (w pieceOfWork, err error) {
	w = pieceOfWork{wsp: wsp, user: user, app: app}
	known, err := q.LockManagedWorkUser(ctx, string(wsp), string(user), string(app))
	if err != nil {
		return w, kelso.Wrap(problem.Internal, err, "")
	}
	lock := func(key []byte, begins core.Taint) (store.ManagedWork, error) {
		row, err := q.LockManagedWork(ctx, store.LockManagedWorkParams{WorkspaceID: string(wsp), UserID: string(user), AppID: string(app),
			WorkKey: key, Begins: string(begins), Now: s.now()})
		if err != nil {
			return row, kelso.Wrap(problem.Internal, err, "")
		}
		return row, nil
	}
	if w.unkeyed, err = lock(noWork, core.TaintNone); err != nil || len(key) == 0 {
		w.row = w.unkeyed
		return w, err
	}
	begins := core.TaintNone
	if known.UnknownUntil != nil {
		begins = core.TaintHigh
	}
	w.row, err = lock(key, begins)
	return w, err
}

// state says whether the product begins this work: until an agent's token was derived for it.
func (w pieceOfWork) state() core.WorkState {
	if w.row.AgentsBegun {
		return core.WorkContinued
	}
	return core.WorkNew
}

// ownSession is the work session of a user's own token. The own tokens of an automated app share one, whatever the key: a model
// reads with them, and could carry what it read from one piece of work to the next.
func (s *Service) ownSession(ctx context.Context, q *store.Queries, w pieceOfWork, automation core.AppAutomation) (store.WorkSession, error) {
	row := w.row
	if automation != core.AutomationInteractive {
		row = w.unkeyed
	}
	ws, err := s.workSession(ctx, q, w, workPart{session: row.OwnSession, taint: row.OwnTaint, mark: row.OwnConf, kind: "reader", keyed: len(row.WorkKey) > 0})
	if err != nil || deref(row.OwnSession) == ws.ID {
		return ws, err
	}
	if err := q.SetManagedOwnSession(ctx, store.SetManagedOwnSessionParams{SessionID: ws.ID, WorkspaceID: string(w.wsp), UserID: string(w.user),
		AppID: string(w.app), WorkKey: row.WorkKey}); err != nil {
		return ws, kelso.Wrap(problem.Internal, err, "")
	}
	return ws, nil
}

// agentsSession is the work session of all agents of a piece of work, for an agent's token that is derived from one of parent's.
// It holds what the own tokens of an automated app have read, whatever the key, and keeps that when the app becomes interactive.
func (s *Service) agentsSession(ctx context.Context, q *store.Queries, w pieceOfWork, parent string) (store.WorkSession, core.Taint, error) {
	fail := func(err error) (store.WorkSession, core.Taint, error) {
		return store.WorkSession{}, "", kelso.Wrap(problem.Internal, err, "")
	}
	taint, mark := core.Taint(w.unkeyed.OwnTaint), w.unkeyed.OwnConf
	if id := w.unkeyed.OwnSession; id != nil {
		// Locked, and before the agents' session: a read that raises it is either seen here or comes after this token.
		own, err := q.LockWorkSession(ctx, string(w.wsp), *id)
		if err != nil {
			return fail(err)
		}
		taint, mark = maxTaint(taint, core.Taint(own.Taint)), maxConf(mark, own.ConfMax)
	}
	ws, err := s.workSession(ctx, q, w, workPart{session: w.row.AgentsSession, taint: w.row.AgentsTaint, mark: w.row.AgentsConf, kind: "agents",
		keyed: len(w.row.WorkKey) > 0, parent: parent})
	if err != nil {
		return ws, "", err
	}
	if err := q.SetManagedAgentsSession(ctx, store.SetManagedAgentsSessionParams{SessionID: ws.ID, WorkspaceID: string(w.wsp), UserID: string(w.user),
		AppID: string(w.app), WorkKey: w.row.WorkKey}); err != nil {
		return fail(err)
	}
	// The taint is the caller's to raise, which logs it (ChildSessions.Mint).
	if ws, err = q.MergeManagedSessionState(ctx, ws.Taint, mark, string(w.wsp), ws.ID); err != nil {
		return fail(err)
	}
	return ws, taint, nil
}

// workPart is the own or the agents' side of a piece of work: its latest session, and what is kept without one.
type workPart struct {
	session     *string
	taint, mark string
	kind        string
	keyed       bool
	parent      string
}

// workSession returns the session a side of the work goes on in. Time or a close starts a new one with the old taint and mark;
// only a new assertion or exchange may use it. The old session's tokens and waiting approvals stay ended, and what a call that
// began in it still reads raises the new one too (continued_by).
func (s *Service) workSession(ctx context.Context, q *store.Queries, w pieceOfWork, p workPart) (store.WorkSession, error) {
	fail := func(err error) (store.WorkSession, error) {
		return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
	}
	taint, mark := core.Taint(p.taint), p.mark
	var old store.WorkSession
	if p.session != nil {
		var err error
		if old, err = q.LockWorkSession(ctx, string(w.wsp), *p.session); err != nil {
			return fail(err)
		}
		if s.sessionUsable(old, w.user) && s.lasts(old, s.cfg.AccessTTL) {
			return old, nil
		}
		taint, mark = maxTaint(taint, core.Taint(old.Taint)), maxConf(mark, old.ConfMax)
	}
	now := s.now()
	ws, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixSession), RootPrincipalID: string(w.user),
		CreatorPrincipalID: strPtr(string(w.user)), ParentSessionID: strPtr(p.parent), Taint: string(taint), ConfMax: mark, CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionMax)})
	if err != nil {
		return fail(err)
	}
	if old.ID != "" {
		n, err := q.ContinueManagedWorkSession(ctx, ws.ID, string(w.wsp), old.ID)
		if err != nil {
			return fail(err)
		}
		if n != 1 {
			return store.WorkSession{}, kelso.New(problem.Internal, "")
		}
	}
	return ws, s.appendAudit(ctx, q, w.wsp, "session.created", map[string]any{"session": ws.ID, "continues": old.ID, "app": string(w.app),
		"user": string(w.user), "taint": string(taint), "conf_max": mark, "work": p.kind, "keyed": p.keyed})
}

var confRanks = map[string]int{"public": 0, "org": 1, "private": 2, "restricted": 3}

// maxConf returns the higher of two confidentiality marks.
func maxConf(a, b string) string {
	if confRanks[b] > confRanks[a] {
		return b
	}
	return a
}
