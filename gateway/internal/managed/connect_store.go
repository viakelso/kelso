package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

func connectAAD(wsp core.WorkspaceID, id string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "connect_sessions", id, "private_enc", "1")
}

type connectSnapshot struct {
	state   string
	private connectPrivate
}
type connectTransient struct {
	AuthorizeURL   string          `json:"authorize_url,omitempty"`
	OAuthState     string          `json:"oauth_state,omitempty"`
	CallbackCode   string          `json:"callback_code,omitempty"`
	CallbackIssuer string          `json:"callback_issuer,omitempty"`
	Account        *StagingAccount `json:"account,omitempty"`
	Input          *connectInput   `json:"input,omitempty"`
}

func connectParts(state string, p connectPrivate) (connectPrivate, connectTransient) {
	t := connectTransient{p.AuthorizeURL, p.OAuthState, p.CallbackCode, p.CallbackIssuer, p.Account, p.Input}
	p.AuthorizeURL, p.OAuthState, p.CallbackCode, p.CallbackIssuer, p.Input = "", "", "", "", nil
	if state != "completed" {
		p.Account = nil
	}
	if state == "completed" || state == "cancelled" || state == "failed" || state == "expired" {
		t = connectTransient{}
	}
	return p, t
}
func connectTransientAAD(wsp core.WorkspaceID, id string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "connect_sessions", id, "transient_enc", "1")
}
func (s *ConnectSessions) seal(ctx context.Context, q *store.Queries, r *store.ConnectSession, p connectPrivate, old ...connectSnapshot) error {
	ret, trans := connectParts(r.State, p)
	raw, err := json.Marshal(ret)
	if err != nil {
		return err
	}
	defer clear(raw)
	var previous []byte
	if len(old) > 0 {
		prior, _ := connectParts(old[0].state, old[0].private)
		previous, err = json.Marshal(prior)
		if err != nil {
			return err
		}
		defer clear(previous)
	}
	if len(old) == 0 || !bytes.Equal(raw, previous) {
		enc, w, err := s.sealPart(ctx, q, *r, raw, connectAAD(core.WorkspaceID(r.WorkspaceID), r.ID))
		if err != nil {
			return err
		}
		r.PrivateEnc, r.PrivateWdek, r.PrivateKref = enc, w.DEK, w.KeyRef
	}
	if trans == (connectTransient{}) {
		r.TransientEnc, r.TransientWdek, r.TransientKref = nil, nil, nil
		return nil
	}
	rawTrans, err := json.Marshal(trans)
	if err != nil {
		return err
	}
	defer clear(rawTrans)
	if len(old) > 0 {
		_, prior := connectParts(old[0].state, old[0].private)
		prev, err := json.Marshal(prior)
		if err != nil {
			return err
		}
		defer clear(prev)
		if bytes.Equal(prev, rawTrans) {
			return nil
		}
	}
	enc, w, err := s.sealPart(ctx, q, *r, rawTrans, connectTransientAAD(core.WorkspaceID(r.WorkspaceID), r.ID))
	if err != nil {
		return err
	}
	r.TransientEnc, r.TransientWdek, r.TransientKref = enc, w.DEK, &w.KeyRef
	return nil
}
func (s *ConnectSessions) sealPart(ctx context.Context, q *store.Queries, r store.ConnectSession, raw, aad []byte) ([]byte, keys.Wrapped, error) {
	dek, w, err := s.cfg.Keys.NewDEKIn(ctx, q, core.WorkspaceID(r.WorkspaceID), aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(dek)
	enc, err := aead.SealWithKey(dek, raw, aad)
	return enc, w, err
}
func (s *ConnectSessions) openPart(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, wrapped keys.Wrapped, enc, aad []byte, out any) error {
	dek, err := s.cfg.Keys.OpenDEKIn(ctx, q, wsp, wrapped, aad)
	if err != nil {
		return errors.New("managed: connect state cannot be opened")
	}
	defer clear(dek)
	raw, err := aead.OpenWithKey(dek, enc, aad)
	if err != nil {
		return errors.New("managed: connect state cannot be opened")
	}
	defer clear(raw)
	return json.Unmarshal(raw, out)
}
func (s *ConnectSessions) open(ctx context.Context, q *store.Queries, r store.ConnectSession) (p connectPrivate, err error) {
	wsp := core.WorkspaceID(r.WorkspaceID)
	if err = s.openPart(ctx, q, wsp, keys.Wrapped{DEK: r.PrivateWdek, KeyRef: r.PrivateKref}, r.PrivateEnc, connectAAD(wsp, r.ID), &p); err != nil {
		return p, err
	}
	if r.TransientKref != nil {
		var trans connectTransient
		if err = s.openPart(ctx, q, wsp, keys.Wrapped{DEK: r.TransientWdek, KeyRef: *r.TransientKref}, r.TransientEnc, connectTransientAAD(wsp, r.ID), &trans); err != nil {
			return p, err
		}
		p.AuthorizeURL, p.OAuthState, p.CallbackCode, p.CallbackIssuer, p.Account, p.Input = trans.AuthorizeURL, trans.OAuthState, trans.CallbackCode, trans.CallbackIssuer, trans.Account, trans.Input
	}
	return p, nil
}
func connectScrub(r *store.ConnectSession) {
	if !connectFinal(r) {
		return
	}
	r.TransientEnc, r.TransientWdek, r.TransientKref = nil, nil, nil
	if r.State != "completed" {
		r.AccountHash = nil
		r.Canonical = ""
	}
}
func connectSave(ctx context.Context, q *store.Queries, r store.ConnectSession) error {
	return q.ConnectSessionSave(ctx, store.ConnectSessionSaveParams{WorkspaceID: r.WorkspaceID, ID: r.ID, State: r.State, Reason: r.Reason,
		Deadline: r.Deadline, EndedAt: r.EndedAt, Generation: r.Generation, CookieHash: r.CookieHash, CodeHash: r.CodeHash, AcceptedUser: r.AcceptedUser,
		Canonical: r.Canonical, AccountHash: r.AccountHash, Action: r.Action, LeaseUntil: r.LeaseUntil, Attempt: r.Attempt, RetryAt: r.RetryAt, Failures: r.Failures,
		PrivateEnc: r.PrivateEnc, PrivateWdek: r.PrivateWdek, PrivateKref: r.PrivateKref,
		TransientEnc: r.TransientEnc, TransientWdek: r.TransientWdek, TransientKref: r.TransientKref})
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
		locked := r
		prior := connectSnapshot{r.State, p}
		if p.Input != nil { // the snapshot keeps what was read
			in := *p.Input
			p.Input = &in
		}
		if err = s.enforce(ctx, q, st, &r); err != nil {
			return err
		}
		if err = fn(q, &r, &p); err != nil {
			return err
		}
		if err = s.abandonProposal(ctx, q, &r); err != nil {
			return err
		}
		connectScrub(&r)
		if err = s.seal(ctx, q, &r, p, prior); err != nil {
			return err
		}
		if reflect.DeepEqual(locked, r) {
			return nil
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

// abandonProposal runs only after the remote outcome is final, or before any begin could have left the gateway.
// Its caller already holds the original connection before the session. Keeper debt survives session pruning.
func (s *ConnectSessions) abandonProposal(ctx context.Context, q *store.Queries, r *store.ConnectSession) error {
	if !connectFinal(r) || r.Action != "" {
		return nil
	}
	b, err := connectBinding(*r)
	if err != nil {
		return err
	}
	ids, err := q.ConnectProposalAbandon(ctx, s.now(), r.Attempt > 0, r.WorkspaceID, string(b.Connection))
	if err != nil || len(ids) == 0 || r.Attempt == 0 {
		return err
	}
	return keeper.MarkEnding(ctx, q, core.WorkspaceID(r.WorkspaceID), ids, s.now())
}

func (s *ConnectSessions) enforce(ctx context.Context, q *store.Queries, st core.Standing, r *store.ConnectSession) error {
	if connectFinal(r) {
		// Bulk endings can precede the first begin claim. No broker authority left the gateway in that case.
		if r.Generation == "0" && r.Attempt == 0 {
			r.Action = ""
		}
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

// ConnectSessionKeys keeps the return data and accepted account readable across data-key rotation.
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
// The owner supplies the surviving managed workspaces from both sides, without holding their table locks.
func EndConnectSessionsForRestore(ctx context.Context, st *store.Store, all []core.WorkspaceID) (int64, error) {
	var count int64
	for _, wsp := range all {
		var ended int64
		err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			now := time.Now().UTC()
			n, e := q.ConnectSessionsEnd(ctx, store.ConnectSessionsEndParams{WorkspaceID: string(wsp), Now: &now})
			ended = n
			return e
		})
		if store.IsDeleting(err) {
			// The inventory can still include a workspace whose main seal already refuses every write, even an empty update.
			// Its sessions cannot run and its rows belong to deletion; never lift that seal for cleanup.
			continue
		}
		if err != nil {
			return count, err
		}
		count += ended
	}
	return count, nil
}

// ConnectTransientKeys moves only the still-needed disposable envelope. NULL ends its lifetime immediately.
type ConnectTransientKeys struct{}

func (ConnectTransientKeys) Name() string             { return "connect_sessions.transient" }
func (ConnectTransientKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }
func (ConnectTransientKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapConnectTransient(ctx, string(wsp), &keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.TransientWdek, KeyRef: *r.TransientKref}, AAD: connectTransientAAD(wsp, r.ID)})
	}
	return out, err
}
func (ConnectTransientKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapConnectTransientSwap(ctx, store.RewrapConnectTransientSwapParams{WorkspaceID: string(wsp), ID: it.ID, Wdek: to.DEK, Kref: &to.KeyRef, OldWdek: it.Wrapped.DEK, OldKref: &it.Wrapped.KeyRef})
	return n == 1, err
}
func (ConnectTransientKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapConnectTransientLeft(ctx, string(wsp), &keep)
}
