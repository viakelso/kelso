package managed_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap"
)

type stagedConnect struct {
	binding    managed.StagingBinding
	generation uint64
	phase      string
	account    *managed.StagingAccount
	deadline   time.Time
	state      string
}

// connectPool is a durable-outcome stand-in: an answer may be lost after the effect, while a repeat reads that effect.
// Prepare and Activated use the workspace transaction; Action runs with no transaction open.
type connectPool struct {
	unreported         int // activations answered before the record's report
	group              string
	mu                 sync.Mutex
	clock              *fakes.Clock
	sessions           map[string]*stagedConnect
	calls              []managed.StagingAction
	next               uint64
	unavailable        bool
	lose               string
	known              bool
	offers             []managed.SignInOffer
	newAccounts        string
	blocked            func(managed.StagingAction)
	blockedContext     func(context.Context, managed.StagingAction)
	answer             func(*managed.StagingResult)
	published, retired int
	activating         func() // in the transaction that records an activation
	sealedPool
}

func (p *connectPool) Offers(context.Context, core.WorkspaceID) (managed.SignInOffers, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := slices.Clone(p.offers)
	for i := range list {
		if list[i].Method == "" {
			list[i].Method = managed.MethodOAuth
		}
	}
	return managed.SignInOffers{Known: p.known, List: list, NewAccounts: p.newAccounts}, nil
}
func (p *connectPool) Service(connector string) string { return strings.ToUpper(connector) }
func (p *connectPool) Prepare(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b *managed.StagingBinding) (map[string]string, error) {
	b.Broker = core.BrokerID(ids.New(ids.PrefixBroker))
	owner := string(b.Owner)
	_, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(wsp), ID: string(b.Connection), Label: string(b.Connection),
		Connector: b.Connector, ConnectorMajor: 1, Scope: "personal", BrokerGroupID: &p.group, OwnerUserID: &owner, Config: json.RawMessage(`{}`), Status: "pending", Health: "unknown", Origin: "tunnel", Now: p.clock.Now()})
	return p.fixed, err
}
func (p *connectPool) Activated(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b managed.StagingBinding, v managed.StagingResult) error {
	p.mu.Lock()
	p.published++
	unreported := p.unreported > 0
	p.unreported--
	activating := p.activating
	p.mu.Unlock()
	if activating != nil {
		activating()
	}
	if unreported {
		return managed.ErrUnreported
	}
	return q.ConnectionSetStatus(ctx, "active", p.clock.Now(), string(wsp), string(v.Connection))
}
func (p *connectPool) RetireActivated(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, _ managed.StagingBinding, v managed.StagingResult) error {
	p.mu.Lock()
	p.retired++
	p.mu.Unlock()
	// Retirement records destruction; session settlement decides the gateway row's status.
	return nil
}
func (p *connectPool) Action(ctx context.Context, wsp core.WorkspaceID, a managed.StagingAction) (managed.StagingResult, error) {
	p.mu.Lock()
	p.calls = append(p.calls, a)
	blocked := p.blocked
	blockedContext := p.blockedContext
	p.mu.Unlock()
	if blocked != nil {
		blocked(a)
	}
	if blockedContext != nil {
		blockedContext(ctx, a)
	}
	if err := ctx.Err(); err != nil {
		return managed.StagingResult{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unavailable {
		return managed.StagingResult{}, errors.New(canary.New("private_broker_error"))
	}
	f := p.sessions[a.Binding.Session]
	if f == nil {
		if a.Op != "staging.begin" && (a.Op != "staging.drop" || a.Generation != 0) {
			return managed.StagingResult{}, errors.New("no reservation")
		}
		p.next++
		f = &stagedConnect{binding: a.Binding, generation: p.next, phase: "begun", state: canary.New("oauth_state") + "-" + a.Binding.Session, deadline: p.clock.Now().Add(10 * time.Minute)}
		p.sessions[a.Binding.Session] = f
	}
	one, _ := json.Marshal(f.binding)
	two, _ := json.Marshal(a.Binding)
	if string(one) != string(two) || a.Generation != 0 && a.Generation != f.generation {
		return managed.StagingResult{}, errors.New("binding changed")
	}
	if a.Input != nil {
		out := p.sealed(f, wsp, a)
		if p.lose == a.Op {
			p.lose = ""
			return managed.StagingResult{}, errors.New("answer lost")
		}
		return out, nil
	}
	switch a.Op {
	case "staging.stage":
		if f.phase == "begun" {
			f.phase = "staged"
			f.account = &managed.StagingAccount{ID: "account-1", Label: canary.New("account_label")}
			f.deadline = p.clock.Now().Add(5 * time.Minute)
		}
	case "staging.activate":
		if f.phase == "staged" {
			f.phase = "activated"
		}
	case "staging.drop":
		if f.phase != "activated" {
			f.phase = "dropped"
			f.account = nil
		}
	}
	out := managed.StagingResult{Session: a.Binding.Session, Generation: f.generation, Status: f.phase, Deadline: f.deadline, Connection: a.Binding.Connection, Account: f.account}
	if f.phase == "failed" {
		out.Code = "tries_exhausted"
	}
	if f.phase == "begun" {
		out.OAuthState = f.state
		out.AuthorizeURL = "https://service.test/authorize?state=" + url.QueryEscape(f.state)
	}
	if f.phase == "dropped" {
		out.Code = "cancelled"
	}
	if f.phase == "activated" && a.Op == "staging.drop" {
		out.Status = "already_activated"
	}
	if f.phase == "activated" && f.account == nil {
		out.AccessEnded = true
	}
	if p.answer != nil {
		p.answer(&out)
	}
	if p.lose == a.Op {
		p.lose = ""
		return managed.StagingResult{}, errors.New("answer lost")
	}
	return out, nil
}

type connectWorld struct {
	*making
	workspace managed.Workspace
	user      core.ExternalUser
	engine    *managed.ConnectSessions
	pool      *connectPool
	km        *keys.Manager
	audit     *fakes.AuditLog
	cfg       managed.ConnectConfig
}

func newConnectWorld(t *testing.T) *connectWorld {
	t.Helper()
	m, w := newPeople(t)
	m.fix.Exec(`UPDATE `+m.fix.Ident("managed_workspaces")+` SET state = 'active' WHERE workspace_id = $1`, string(w.ID))
	u, _, err := m.ws.AddUser(t.Context(), m.by, w.ID, "u1")
	if err != nil {
		t.Fatal(err)
	}
	km := keys.New(m.st, fakes.NewKeyWrapper(), keys.WithClock(m.clock.Now))
	if err = km.Ensure(t.Context(), w.ID); err != nil {
		t.Fatal(err)
	}
	live, err := managed.NewStandings(t.Context(), m.st, m.idn, core.WorkspaceID(ids.New(ids.PrefixWorkspace)), m.clock)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	group := ids.New(ids.PrefixBrokerGroup)
	m.fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'connect tests')`, string(w.ID), group)
	pool := &connectPool{group: group, clock: m.clock, sessions: map[string]*stagedConnect{}, known: true,
		sealedPool: sealedPool{key: key, servers: map[string]string{}, verdicts: map[string]string{}, tries: map[string]*sealedTry{}}, offers: []managed.SignInOffer{{Connector: "github", Major: 1, Authorization: "oauth_app", App: "shared"}}}
	alog := &fakes.AuditLog{}
	cfg := managed.ConnectConfig{Workspaces: m.ws, Keys: km, Standings: live, Port: pool, Audit: alog, Origin: "https://gateway.test"}
	engine, err := managed.NewConnectSessions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.reg.SetConnectSettings(t.Context(), m.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{"https://product.test/connected"}, Connectors: []string{"github"}}); err != nil {
		t.Fatal(err)
	}
	return &connectWorld{m, w, u, engine, pool, km, alog, cfg}
}
func (w *connectWorld) create() managed.ConnectSession {
	w.Helper()
	out, err := w.engine.Create(w.Context(), w.by, w.workspace.ID, managed.ConnectCreate{User: "u1", Connector: "github", ReturnURL: "https://product.test/connected", State: strings.Repeat("a", 24)})
	if err != nil {
		w.Fatal(err)
	}
	return out
}
func (w *connectWorld) run(id string) {
	w.Helper()
	if err := w.engine.Run(w.Context(), w.workspace.ID, id); err != nil {
		w.Fatal(err)
	}
}
func (w *connectWorld) get(id string) managed.ConnectSession {
	w.Helper()
	out, err := w.engine.Get(w.Context(), w.by, w.workspace.ID, id)
	if err != nil {
		w.Fatal(err)
	}
	return out
}
func (w *connectWorld) start(s managed.ConnectSession) (cookie, state string) {
	w.Helper()
	link := s.URL[strings.LastIndex(s.URL, "/")+1:]
	cookie = browserCookie()
	if err := w.engine.Start(w.Context(), w.workspace.ID, s.ID, link, cookie); err != nil {
		w.Fatal(err)
	}
	w.run(s.ID)
	w.pool.mu.Lock()
	state = w.pool.sessions[s.ID].state
	w.pool.mu.Unlock()
	return cookie, state
}

// browserCookie is a browser's own secret, as the page's adapter makes it.
func browserCookie() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func (w *connectWorld) stage(s managed.ConnectSession, cookie, state string) string {
	w.Helper()
	if err := w.engine.Callback(w.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("authorization_code"), "", ""); err != nil {
		w.Fatal(err)
	}
	w.run(s.ID)
	page, err := w.engine.Browser(w.Context(), w.workspace.ID, s.ID, cookie)
	if err != nil {
		w.Fatal(err)
	}
	u, err := url.Parse(page.ReturnURL)
	if err != nil {
		w.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		w.Fatal("no browser completion code")
	}
	return code
}

// A link preview writes nothing, each secret belongs to one session, and no product read exposes the staged account or code.
func TestConnectBrowserSecretsAndCompletion(t *testing.T) {
	w := newConnectWorld(t)
	ctx := t.Context()
	s := w.create()
	link := s.URL[strings.LastIndex(s.URL, "/")+1:]
	version := w.fix.Scalar(`SELECT xmin::text FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID)
	for range 2 {
		if _, err := w.engine.Page(ctx, w.workspace.ID, s.ID, link); err != nil {
			t.Fatal(err)
		}
	}
	if w.fix.Scalar(`SELECT xmin::text FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID) != version {
		t.Fatal("preview wrote the session")
	}
	if got := w.get(s.ID); got.State != "created" || got.URL != "" {
		t.Fatal("preview consumed the link or a read returned it")
	}
	cookie, state := w.start(s)
	if err := w.engine.Start(ctx, w.workspace.ID, s.ID, link, browserCookie()); err == nil {
		t.Fatal("another browser took the session over with the used link")
	}
	if err := w.engine.Start(ctx, w.workspace.ID, s.ID, link, cookie); err != nil {
		t.Fatal("the same browser couldn't repeat Start")
	}
	if err := w.engine.Callback(ctx, w.workspace.ID, s.ID, "wrong", state, "code", "", ""); err == nil {
		t.Fatal("callback without cookie")
	}
	if err := w.engine.Callback(ctx, w.workspace.ID, s.ID, cookie, "wrong", "code", "", ""); err == nil {
		t.Fatal("callback without exact state")
	}
	if got := w.get(s.ID); got.State != "started" {
		t.Fatal("bad callback changed the session")
	}
	code := w.stage(s, cookie, state)
	before := w.get(s.ID)
	if err := w.st.WithWorkspace(ctx, w.workspace.ID, func(q *store.Queries) error {
		r, err := q.ConnectSessionGet(ctx, string(w.workspace.ID), s.ID)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		canary.AssertAbsent(t, "stored connect session", raw)
		if strings.Contains(string(raw), cookie) || strings.Contains(string(raw), code) || strings.Contains(string(raw), link) {
			t.Fatal("browser secret stored in plaintext")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(before)
	if before.Connection != nil || before.Reconnected != nil || strings.Contains(string(raw), code) || strings.Contains(string(raw), "account-1") {
		t.Fatal("staged identity or code reached the product")
	}
	other := w.create()
	_, err := w.engine.Complete(ctx, w.by, w.workspace.ID, other.ID, code, "u1")
	want(t, err, problem.ConnectCodeInvalid)
	_, err = w.engine.Complete(ctx, w.by, w.workspace.ID, s.ID, "wrong", "u1")
	want(t, err, problem.ConnectCodeInvalid)
	if w.get(s.ID).State != "awaiting_completion" {
		t.Fatal("bad completion changed the session")
	}
	got, err := w.engine.Complete(ctx, w.by, w.workspace.ID, s.ID, code, "u1")
	if err != nil || got.State != "completing" {
		t.Fatalf("complete: %s %v", got.State, err)
	}
	w.run(s.ID)
	got = w.get(s.ID)
	if got.State != "completed" || got.Connection == nil || got.Connection.AccountID != "account-1" {
		t.Fatal("activation was not recorded")
	}
	w.clock.Advance(6 * time.Minute)
	again, err := w.engine.Complete(ctx, w.by, w.workspace.ID, s.ID, code, "u1")
	if err != nil || again.State != "completed" {
		t.Fatal("accepted completion wasn't repeatable")
	}
	_, err = w.engine.Complete(ctx, w.by, w.workspace.ID, s.ID, code, "u2")
	want(t, err, problem.ConnectCodeInvalid)
	w.pool.mu.Lock()
	b := w.pool.sessions[s.ID].binding
	w.pool.mu.Unlock()
	if b.Authorization != "" || len(b.Scopes) != 0 {
		t.Fatal("resolved authorization replaced original begin values")
	}
	for _, e := range w.audit.Entries() {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), code) || strings.Contains(string(raw), state) || strings.Contains(string(raw), "account-1") {
			t.Fatal("private data in audit")
		}
	}
}

// The first correct code fixes the completing person forever; a wrong person causes destruction, not activation.
func TestConnectWrongPersonAndRepeatedCompletion(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	got, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u2")
	if err != nil || got.State != "failed" || got.Reason != "other_person" {
		t.Fatal("wrong person did not fail closed")
	}
	w.run(s.ID)
	for _, a := range w.pool.calls {
		if a.Op == "staging.activate" {
			t.Fatal("wrong person's account activated")
		}
	}
	again, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u2")
	if err != nil || again.Reason != "other_person" {
		t.Fatal("accepted refusal was not repeatable")
	}
	_, err = w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1")
	want(t, err, problem.ConnectCodeInvalid)
}

// Deadlines expire each state without renewing it, while a cleanup failure survives a process restart and doesn't pause other sessions.
func TestConnectDeadlinesAndDurableCleanup(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	w.clock.Advance(10 * time.Minute)
	link := s.URL[strings.LastIndex(s.URL, "/")+1:]
	if _, err := w.engine.Page(t.Context(), w.workspace.ID, s.ID, link); err == nil {
		t.Fatal("expired link admitted")
	}
	w.run(s.ID)
	if w.get(s.ID).State != "expired" {
		t.Fatal("created deadline did not expire")
	}
	s = w.create()
	next := w.create()
	if next.ID < s.ID {
		s, next = next, s
	}
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	w.clock.Advance(5 * time.Minute)
	got, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1")
	if err != nil || got.State != "expired" {
		t.Fatal("expired code started an activation")
	}
	w.pool.unavailable = true
	if err = w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil || strings.Contains(err.Error(), "private_broker_error") {
		t.Fatal("cleanup failure missing or leaked")
	}
	w.clock.Advance(10 * time.Minute)
	if err = w.engine.Round(t.Context(), w.workspace.ID); err == nil {
		t.Fatal("persistent failure was not visible")
	}
	if w.fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), next.ID) != "expired" {
		t.Fatal("one failure held back other deadlines")
	}
	w.pool.unavailable = false
	w.clock.Advance(time.Minute)
	restarted, err := managed.NewConnectSessions(w.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = restarted.Round(t.Context(), w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	w.pool.mu.Lock()
	phase := w.pool.sessions[s.ID].phase
	w.pool.mu.Unlock()
	if phase != "dropped" {
		t.Fatal("restart lost cleanup")
	}
}

// An activation answer can be lost; the retry records the living account. Once access ended, no account is exposed.
func TestConnectLostActivationAnswer(t *testing.T) {
	for _, ended := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "ended"}[ended], func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			cookie, state := w.start(s)
			code := w.stage(s, cookie, state)
			if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
				t.Fatal(err)
			}
			w.pool.lose = "staging.activate"
			if err := w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil {
				t.Fatal("answer not lost")
			}
			if ended {
				w.pool.mu.Lock()
				w.pool.sessions[s.ID].account = nil
				w.pool.mu.Unlock()
			}
			w.clock.Advance(6 * time.Second)
			w.run(s.ID)
			got := w.get(s.ID)
			if ended {
				if got.State != "cancelled" || got.Reason != "access_ended" || got.Connection != nil {
					t.Fatal("ended access was called successful")
				}
			} else if got.State != "completed" {
				t.Fatal("lost activation answer didn't heal")
			}
		})
	}
}

// Cancelling while activation runs never waits for the broker, and the broker's committed outcome decides the race.
func TestConnectCancelDuringActivation(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	w.pool.blocked = func(a managed.StagingAction) {
		if a.Op == "staging.activate" {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- w.engine.Run(t.Context(), w.workspace.ID, s.ID) }()
	<-entered
	got, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID)
	if err != nil || got.State != "completing" {
		t.Fatal("cancel didn't leave the race to the broker")
	}
	close(release)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if w.get(s.ID).State != "completed" {
		t.Fatal("activation that won wasn't completed")
	}
	con := w.fix.Scalar(`SELECT canonical FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID)
	if got := w.fix.Scalar(`SELECT status='active' AND label<>'' AND stops=0 AND end_stop IS NULL FROM connections WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), con); got != true {
		t.Fatal("activation won but its accepted connection was abandoned")
	}

}

// User removal and a restore record the end before cleanup, and a late activation cannot change that final decision.
func TestConnectRemovalAndRestoreCancelOpenSessions(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(map[bool]string{false: "user", true: "restore"}[restore], func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			cookie, state := w.start(s)
			code := w.stage(s, cookie, state)
			if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			w.pool.blocked = func(a managed.StagingAction) {
				if a.Op == "staging.activate" {
					close(entered)
					<-release
				}
			}
			done := make(chan error, 1)
			go func() { done <- w.engine.Run(t.Context(), w.workspace.ID, s.ID) }()
			<-entered
			if restore {
				n, err := managed.EndConnectSessionsForRestore(t.Context(), w.st, []core.WorkspaceID{w.workspace.ID})
				if err != nil || n != 1 {
					t.Fatalf("restore: %d %v", n, err)
				}
			} else {
				if _, err := w.ws.RemoveUser(t.Context(), w.by, w.workspace.ID, "u1"); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			got := w.get(s.ID)
			if got.State != "cancelled" || got.Reason != "access_ended" || got.Connection != nil {
				t.Fatal("late activation revived ended access")
			}
			if w.pool.retired != 1 {
				t.Fatal("late live credential was not retired")
			}
		})
	}
}

// Publishing account metadata and the successful session is atomic, including when audit storage fails at the last step.
func TestConnectFailedFinalTransactionIsRetried(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	w.audit.Fail = func(e core.AuditEntry) error {
		if e.Event == "connect_session.state" && e.Fields["state"] == "completed" {
			return errors.New("audit unavailable")
		}
		return nil
	}
	if err := w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil {
		t.Fatal("failed transaction was called successful")
	}
	if w.get(s.ID).State != "completing" {
		t.Fatal("failed transaction changed session")
	}
	w.pool.mu.Lock()
	con := w.pool.sessions[s.ID].binding.Connection
	w.pool.mu.Unlock()
	if status := w.fix.Scalar(`SELECT status FROM connections WHERE workspace_id = $1 AND id = $2`, string(w.workspace.ID), string(con)); status != "pending" {
		t.Fatal("account publication escaped rollback")
	}
	w.audit.Fail = nil
	w.clock.Advance(31 * time.Second)
	w.run(s.ID)
	if w.get(s.ID).State != "completed" {
		t.Fatal("activation was not recovered after rollback")
	}
}

// A session's original epoch survives stop/start: a fresh link can begin again, but an old tab can't revive.
func TestConnectStopAndStartEndsOldTabs(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	w.start(s)
	if _, err := w.reg.Stop(t.Context(), w.by.App); err != nil {
		t.Fatal(err)
	}
	if _, err := w.reg.Start(t.Context(), w.by.App); err != nil {
		t.Fatal(err)
	}
	w.run(s.ID)
	got := w.get(s.ID)
	if got.State != "cancelled" || got.Reason != "access_ended" {
		t.Fatal("old tab revived after start")
	}
	next := w.create()
	if next.State != "created" {
		t.Fatal("new attempt blocked")
	}
}

// A product can make its link while the workspace is still creating; an unknown pool snapshot never permits a sign-in.
func TestConnectWaitsForCreatingWorkspace(t *testing.T) {
	w := newConnectWorld(t)
	w.fix.Exec(`UPDATE `+w.fix.Ident("managed_workspaces")+` SET state = 'creating' WHERE workspace_id = $1`, string(w.workspace.ID))
	w.pool.known = false
	s := w.create()
	link := s.URL[strings.LastIndex(s.URL, "/")+1:]
	page, err := w.engine.Page(t.Context(), w.workspace.ID, s.ID, link)
	if err != nil || !page.Waiting {
		t.Fatal("creating page didn't wait")
	}
	err = w.engine.Start(t.Context(), w.workspace.ID, s.ID, link, browserCookie())
	want(t, err, problem.WorkspaceCreating)
	w.fix.Exec(`UPDATE `+w.fix.Ident("managed_workspaces")+` SET state = 'active' WHERE workspace_id = $1`, string(w.workspace.ID))
	err = w.engine.Start(t.Context(), w.workspace.ID, s.ID, link, browserCookie())
	want(t, err, problem.CheckUnavailable)
	if w.get(s.ID).State != "created" {
		t.Fatal("unknown offering consumed the link")
	}
	w.pool.known = true
	if err = w.engine.Start(t.Context(), w.workspace.ID, s.ID, link, browserCookie()); err != nil {
		t.Fatal(err)
	}
}

// A lost begin answer still has to be retired after cancellation, using the same original values and assigned generation.
func TestConnectLostBeginIsDroppedAfterCancellation(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	link := s.URL[strings.LastIndex(s.URL, "/")+1:]
	if err := w.engine.Start(t.Context(), w.workspace.ID, s.ID, link, browserCookie()); err != nil {
		t.Fatal(err)
	}
	w.pool.lose = "staging.begin"
	if err := w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil {
		t.Fatal("begin answer wasn't lost")
	}
	if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(6 * time.Second)
	w.run(s.ID)
	w.run(s.ID)
	w.pool.mu.Lock()
	f := w.pool.sessions[s.ID]
	phase, gen := f.phase, f.generation
	w.pool.mu.Unlock()
	if phase != "dropped" || gen != 1 || w.get(s.ID).State != "cancelled" {
		t.Fatal("lost begin wasn't durably dropped")
	}
}

// A malformed success is retried rather than published or confused with access that actually ended.
func TestConnectIncompleteActivationAnswerIsRetried(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	w.pool.answer = func(v *managed.StagingResult) { v.Account = nil }
	if err := w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil {
		t.Fatal("incomplete activation was accepted")
	}
	if w.get(s.ID).State != "completing" {
		t.Fatal("incomplete answer ended the session")
	}
	w.pool.answer = nil
	w.clock.Advance(6 * time.Second)
	w.run(s.ID)
	if w.get(s.ID).State != "completed" {
		t.Fatal("valid repeat did not recover")
	}
}

// Read retention cannot abandon an offline broker's staged credential; pruning waits for durable cleanup.
func TestConnectRetentionWaitsForCleanup(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	w.stage(s, cookie, state)
	if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(8 * 24 * time.Hour)
	_, err := w.engine.Get(t.Context(), w.by, w.workspace.ID, s.ID)
	want(t, err, problem.NotFound)
	w.pool.unavailable = true
	if err = w.engine.Round(t.Context(), w.workspace.ID); err == nil {
		t.Fatal("cleanup failure missing")
	}
	if n := w.fix.Scalar(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID).(int64); n != 1 {
		t.Fatal("cleanup was pruned")
	}
	w.pool.unavailable = false
	w.clock.Advance(time.Minute)
	if err = w.engine.Round(t.Context(), w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	if n := w.fix.Scalar(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID).(int64); n != 0 {
		t.Fatal("settled final record was not pruned")
	}
	w.pool.mu.Lock()
	defer w.pool.mu.Unlock()
	if w.pool.sessions[s.ID].phase != "dropped" {
		t.Fatal("cleanup did not reach broker")
	}
}

// Rewrapping the session's stored key preserves its cookie and callback material after the former data key is retired.
func TestConnectDataKeyRotation(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	key, err := w.km.RotateKEK(t.Context(), w.workspace.ID, keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	err = w.st.WithWorkspace(t.Context(), w.workspace.ID, func(q *store.Queries) error {
		for _, source := range []rewrap.Source{managed.ConnectSessionKeys{}, managed.ConnectTransientKeys{}} {
			items, err := source.Scan(t.Context(), q, w.workspace.ID, keys.FormatRef(key.Ref), "", 100, w.clock.Now())
			if err != nil {
				return err
			}
			if len(items) != 1 {
				t.Fatal("session absent from key rotation")
			}
			for _, it := range items {
				to, moved, err := w.km.RewrapDEKIn(t.Context(), q, w.workspace.ID, keywrap.PurposeData, it.Wrapped, it.AAD)
				if err != nil {
					return err
				}
				ok, err := source.Swap(t.Context(), q, w.workspace.ID, it, to)
				if err != nil {
					return err
				}
				if !moved || !ok {
					t.Fatal("session key did not move")
				}
			}
			if n, err := source.Left(t.Context(), q, w.workspace.ID, keys.FormatRef(key.Ref), w.clock.Now()); err != nil || n != 0 {
				t.Fatal("session left under old key")
			}
		}
		_, err = w.km.RetireKEKIn(t.Context(), q, w.workspace.ID, keywrap.PurposeData, key.Version)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	code := w.stage(s, cookie, state)
	if _, err = w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	w.run(s.ID)
	if w.get(s.ID).State != "completed" {
		t.Fatal("rotation broke the session")
	}
}

// A stage result lost before access ended must not turn its repeat into a fresh browser completion.
func TestConnectLostStageAfterAccessEnded(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	if err := w.engine.Callback(t.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("authorization_code"), "", ""); err != nil {
		t.Fatal(err)
	}
	w.pool.lose = "staging.stage"
	if err := w.engine.Run(t.Context(), w.workspace.ID, s.ID); err == nil {
		t.Fatal("stage answer was not lost")
	}
	w.pool.answer = func(v *managed.StagingResult) { v.Account = nil; v.AccessEnded = true }
	w.clock.Advance(6 * time.Second)
	w.run(s.ID)
	if got := w.get(s.ID); got.State != "cancelled" || got.Reason != "access_ended" || got.Connection != nil {
		t.Fatal("ended stage was not cancelled")
	}
	page, err := w.engine.Browser(t.Context(), w.workspace.ID, s.ID, cookie)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(page.ReturnURL)
	if err != nil || u.Query().Get("code") != "" {
		t.Fatal("ended stage returned a completion code")
	}
}

// Broker generations use the full unsigned wire range, including values above PostgreSQL's signed bigint range.
func TestConnectUnsignedGeneration(t *testing.T) {
	w := newConnectWorld(t)
	w.pool.next = 1 << 63
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	w.run(s.ID)
	if w.get(s.ID).State != "completed" {
		t.Fatal("unsigned generation failed")
	}
}

// Suspending a workspace or narrowing its ceiling also ends a completion already recorded by the product.
func TestConnectCompletionEndsWithWorkspaceAccess(t *testing.T) {
	for _, how := range []string{"suspend", "narrow"} {
		t.Run(how, func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			cookie, state := w.start(s)
			code := w.stage(s, cookie, state)
			if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
				t.Fatal(err)
			}
			if how == "suspend" {
				if _, _, err := w.ws.Suspend(t.Context(), w.by, w.workspace.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := w.reg.SetCeiling(t.Context(), w.by.App, func(c *managed.Ceiling) { c.Connectors, c.Operations = nil, nil }); err != nil {
					t.Fatal(err)
				}
			}
			w.run(s.ID)
			if w.fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID) != "cancelled" {
				t.Fatal("completion survived ended access")
			}
			for _, a := range w.pool.calls {
				if a.Op == "staging.activate" {
					t.Fatal("activation sent after access ended")
				}
			}
		})
	}
}

// If cancellation reaches the broker before a delayed activation, the recorded cancellation remains final.
func TestConnectDropWinsDelayedActivation(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	w.pool.blocked = func(a managed.StagingAction) {
		if a.Op == "staging.activate" {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- w.engine.Run(t.Context(), w.workspace.ID, s.ID) }()
	<-entered
	if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID); err != nil {
		close(release)
		first := <-done
		t.Fatal(errors.Join(err, first))
	}
	w.clock.Advance(31 * time.Second)
	err := w.engine.Run(t.Context(), w.workspace.ID, s.ID)
	close(release)
	first := <-done
	if err != nil || first != nil {
		t.Fatal("cancellation race did not settle")
	}
	if got := w.get(s.ID); got.State != "cancelled" || got.Reason != "by_app" || got.Connection != nil {
		t.Fatal("delayed activation revived cancellation")
	}
}

// A person removed after the first lookup cannot get a new session from the stale user snapshot.
func TestConnectCreateRechecksRemovedUser(t *testing.T) {
	w := newConnectWorld(t)
	svc, err := team.New(team.Config{Store: w.st, Audit: &fakes.AuditLog{}})
	if err != nil {
		t.Fatal(err)
	}
	p := &people{People: svc}
	p.looked = func() {
		p.looked = nil
		if _, err := w.ws.RemoveUser(t.Context(), w.by, w.workspace.ID, "u1"); err != nil {
			t.Fatal(err)
		}
	}
	w.ws.UsePeople(p)
	_, err = w.engine.Create(t.Context(), w.by, w.workspace.ID, managed.ConnectCreate{User: "u1", Connector: "github", ReturnURL: "https://product.test/connected", State: strings.Repeat("a", 24)})
	want(t, err, problem.UserUnknown)
	if n := w.fix.Scalar(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1`, string(w.workspace.ID)).(int64); n != 0 {
		t.Fatal("session inserted for the removed person")
	}
}
