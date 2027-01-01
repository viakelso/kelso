package managed

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

func connectAAD(wsp core.WorkspaceID, id string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "connect_sessions", id, "private_enc", "1")
}
func (s *ConnectSessions) seal(ctx context.Context, q *store.Queries, r *store.ConnectSession, p connectPrivate) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	defer clear(raw)
	aad := connectAAD(core.WorkspaceID(r.WorkspaceID), r.ID)
	dek, w, err := s.cfg.Keys.NewDEKIn(ctx, q, core.WorkspaceID(r.WorkspaceID), aad)
	if err != nil {
		return err
	}
	defer clear(dek)
	enc, err := aead.SealWithKey(dek, raw, aad)
	if err != nil {
		return err
	}
	r.PrivateEnc, r.PrivateWdek, r.PrivateKref = enc, w.DEK, w.KeyRef
	return nil
}
func (s *ConnectSessions) open(ctx context.Context, q *store.Queries, r store.ConnectSession) (p connectPrivate, err error) {
	aad := connectAAD(core.WorkspaceID(r.WorkspaceID), r.ID)
	dek, err := s.cfg.Keys.OpenDEKIn(ctx, q, core.WorkspaceID(r.WorkspaceID), keys.Wrapped{DEK: r.PrivateWdek, KeyRef: r.PrivateKref}, aad)
	if err != nil {
		return p, errors.New("managed: connect state cannot be opened")
	}
	defer clear(dek)
	raw, err := aead.OpenWithKey(dek, r.PrivateEnc, aad)
	if err != nil {
		return p, errors.New("managed: connect state cannot be opened")
	}
	defer clear(raw)
	err = json.Unmarshal(raw, &p)
	return
}
func connectSave(ctx context.Context, q *store.Queries, r store.ConnectSession) error {
	return q.ConnectSessionSave(ctx, store.ConnectSessionSaveParams{WorkspaceID: r.WorkspaceID, ID: r.ID, State: r.State, Reason: r.Reason,
		Deadline: r.Deadline, EndedAt: r.EndedAt, Generation: r.Generation, CookieHash: r.CookieHash, CodeHash: r.CodeHash, AcceptedUser: r.AcceptedUser,
		Canonical: r.Canonical, AccountHash: r.AccountHash, Action: r.Action, LeaseUntil: r.LeaseUntil, Attempt: r.Attempt, RetryAt: r.RetryAt, Failures: r.Failures,
		PrivateEnc: r.PrivateEnc, PrivateWdek: r.PrivateWdek, PrivateKref: r.PrivateKref})
}

// edit obtains identity standing before the workspace transaction. A failed check neither activates nor ends healthy work.
func (s *ConnectSessions) edit(ctx context.Context, wsp core.WorkspaceID, id string, fn func(*store.Queries, *store.ConnectSession, *connectPrivate) error) error {
	return s.change(ctx, wsp, id, false, "", fn)
}
func (s *ConnectSessions) change(ctx context.Context, wsp core.WorkspaceID, id string, work bool, extra string, fn func(*store.Queries, *store.ConnectSession, *connectPrivate) error) error {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code == problem.CheckUnavailable {
		return st.Refusal
	}
	return s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		// Leave takes the user, connections and sessions in that order. Broker results do too: a disconnect must never
		// hold a connection while an activation holds its session and waits for that connection.
		before, e := q.ConnectSessionGet(ctx, string(wsp), id)
		if store.IsNotFound(e) {
			return kelso.New(problem.NotFound, "")
		}
		if e != nil {
			return e
		}
		if _, e = q.UserHoldForReading(ctx, string(wsp), before.UserID); e != nil {
			return e
		}
		b, e := connectBinding(before)
		if e != nil {
			return e
		}
		cons := []string{string(b.Connection), string(b.Reconnect), before.Canonical}
		if extra != "" {
			cons = append(cons, extra)
		}
		if _, e = q.ConnectionLockAll(ctx, string(wsp), cons); e != nil {
			return e
		}
		r, err := q.ConnectSessionLock(ctx, string(wsp), id)
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "")
		}
		if err != nil {
			return err
		}
		if !work && r.EndedAt != nil && s.now().After(r.EndedAt.Add(connectRetention)) {
			return kelso.New(problem.NotFound, "")
		}
		p, err := s.open(ctx, q, r)
		if err != nil {
			return err
		}
		if err = s.enforce(ctx, q, st, &r); err != nil {
			return err
		}
		if err = fn(q, &r, &p); err != nil {
			return err
		}
		if err = s.seal(ctx, q, &r, p); err != nil {
			return err
		}
		if err = connectSave(ctx, q, r); err != nil {
			return err
		}
		if before.State != r.State || before.Reason != r.Reason {
			return s.audit(ctx, q, r, "connect_session.state")
		}
		return nil
	})
}
func (s *ConnectSessions) enforce(ctx context.Context, q *store.Queries, st core.Standing, r *store.ConnectSession) error {
	if connectFinal(r) {
		return nil
	}
	side, err := q.GetManagedSide(ctx, r.WorkspaceID)
	if err != nil {
		return core.CheckUnavailable(err)
	}
	_, refusal := st.Check(core.ManagedSide{App: core.AppID(side.Manager), History: side.History, NoToken: true})
	if refusal != nil && refusal.Code == problem.CheckUnavailable {
		return refusal
	}
	if st.App != core.AppID(r.AppID) || r.Epoch != st.Epoch || r.Narrowings != st.Narrowings ||
		refusal != nil && (r.State != "created" || refusal.Code != problem.WorkspaceCreating) {
		connectEnd(r, "cancelled", "access_ended", s.now())
		return nil
	}
	u, err := q.GetUser(ctx, r.WorkspaceID, r.UserID)
	if err != nil && !store.IsNotFound(err) {
		return err
	}
	if store.IsNotFound(err) || u.Status != "active" {
		connectEnd(r, "cancelled", "access_ended", s.now())
		return nil
	}
	if r.State != "completing" && !s.now().Before(r.Deadline) {
		connectEnd(r, "expired", "", s.now())
	}
	return nil
}

// ConnectSessionKeys keeps the engine's private callback material readable across data-key rotation.
type ConnectSessionKeys struct{}

func (ConnectSessionKeys) Name() string             { return "connect_sessions.private" }
func (ConnectSessionKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }
func (ConnectSessionKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapConnectSessions(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.PrivateWdek, KeyRef: r.PrivateKref}, AAD: connectAAD(wsp, r.ID)})
	}
	return out, err
}
func (ConnectSessionKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapConnectSessionSwap(ctx, store.RewrapConnectSessionSwapParams{WorkspaceID: string(wsp), ID: it.ID, Wdek: to.DEK, Kref: to.KeyRef,
		OldWdek: it.Wrapped.DEK, OldKref: it.Wrapped.KeyRef})
	return n == 1, err
}
func (ConnectSessionKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapConnectSessionsLeft(ctx, string(wsp), keep)
}

// EndConnectSessionsForRestore durably ends open sessions and records their drops without contacting a broker.
// It reads the directory first: neither database role is opened inside the other's transaction.
func EndConnectSessionsForRestore(ctx context.Context, st *store.Store, idn *store.Identity) (int64, error) {
	all, err := idn.Workspaces(ctx)
	if err != nil {
		return 0, err
	}
	var count int64
	for _, wsp := range all {
		var ended int64
		err = st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			now := time.Now().UTC()
			n, e := q.ConnectSessionsEnd(ctx, store.ConnectSessionsEndParams{WorkspaceID: string(wsp), Now: &now})
			ended = n
			return e
		})
		if err != nil {
			return count, err
		}
		count += ended
	}
	return count, nil
}
