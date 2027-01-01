package tokens_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// managedEnv is an env whose workspace a managing app runs, with a user's token, an agent's below it, and both sides of
// the database as in production.
type managedEnv struct {
	*env
	reg     *managed.Registry
	live    *managed.Standings
	gap     *between // runs something while a grant has no transaction open
	mid     *halfway
	app     core.AppID
	history string
	user    ids.UserID
	dev     core.TokenResult
	dk      *tokenstest.Key
	p       core.Principal
	a       core.AgentRecord
	ak      *tokenstest.Key
	agt     core.TokenResult
	ap      core.Principal
}

// halfway runs then once after the identity side of a live check was read, before the workspace's.
type halfway struct {
	core.ManagedStandings
	then func()
}

func (h *halfway) Standing(ctx context.Context, wsp core.WorkspaceID) core.Standing {
	st := h.ManagedStandings.Standing(ctx, wsp)
	if then := h.then; then != nil {
		h.then = nil
		then()
	}
	return st
}

func setupManaged(t *testing.T, mod ...func(*tokens.Config)) *managedEnv {
	t.Helper()
	return setupManagedAfter(t, func(*managedEnv) {}, mod...)
}

// setupManagedAfter is setupManaged with what before does while the workspace isn't managed yet.
func setupManagedAfter(t *testing.T, before func(*managedEnv), mod ...func(*tokens.Config)) *managedEnv {
	t.Helper()
	m := &managedEnv{gap: &between{}}
	m.env = setupDeps(t, func(d *tokens.Deps) {
		// The home workspace is another one: it is never managed.
		s, err := managed.NewStandings(t.Context(), d.Store, d.Locators.(*store.Identity), core.WorkspaceID(ids.New(ids.PrefixWorkspace)), d.Clock)
		if err != nil {
			t.Fatal(err)
		}
		m.gap.Identity = d.Locators.(*store.Identity)
		m.mid = &halfway{ManagedStandings: s}
		m.live, d.Managed, d.Locators = s, m.mid, m.gap
	}, mod...)
	var err error
	if m.reg, err = managed.New(managed.Config{Identity: m.idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)),
		Connectors: []string{"github"}, Clock: m.clock, Log: slog.New(slog.DiscardHandler)}); err != nil {
		t.Fatal(err)
	}
	j := tokenstest.NewES256().JWK()
	j["kid"] = "act-1"
	raw, _ := json.Marshal(map[string]any{"keys": []any{j}})
	act, err := tokens.ParseClientJWKS(raw)
	if err != nil {
		t.Fatal(err)
	}
	app, err := m.reg.Add(t.Context(), "Board", managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone,
		Steering: "off", Scopes: []string{core.ScopeOpsRead}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
		Loosest:      managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAllow, Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk},
		UsersPerHour: managed.Unlimited, DestructionsPerHour: managed.Unlimited}, map[managed.Set]tokens.ClientKeys{managed.SetAct: act})
	if err != nil {
		t.Fatal(err)
	}
	m.app = app.ID
	if err := m.idn.WithIdentity(t.Context(), func(q *identitydb.Queries) error {
		var err error
		m.history, err = q.GetIdentityHistory(t.Context())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Tokens can't be issued for a managed workspace yet: these were, before the app took it over.
	m.user, m.dk = m.addUser("ann"), tokenstest.NewES256()
	m.dev = m.login(m.user, m.dk, "ops:read agents:mint")
	m.a, m.ak = m.agent(m.mustVerify(m.dev.AccessToken, m.dk), "a")
	m.agt = m.mustExchange(m.dev.AccessToken, m.a, m.ak, exch{})
	before(m)
	storetest.Manage(t, m.db, string(m.wsp), string(m.app))
	storetest.SetFamilyKey(t, m.db, string(m.wsp), "act-1")
	m.p, m.ap = m.mustVerify(m.dev.AccessToken, m.dk), m.mustVerify(m.agt.AccessToken, m.ak)
	return m
}

func (m *managedEnv) refresh() (core.TokenResult, error) {
	return m.svc.Token(m.ctx, m.wsp, m.tokenReq(m.dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
		RefreshToken: m.dev.RefreshToken, ClientID: "kelso-cli"}))
}

// resource exchanges the user's token for one of another resource.
func (m *managedEnv) resource() (core.TokenResult, error) {
	r := m.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: m.dev.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", ClientID: "kelso-cli"})
	r.DPoP = m.proof(m.dk, r.Method, r.URL, tokenstest.ProofOpts{AccessToken: m.dev.AccessToken})
	return m.svc.Token(m.ctx, m.wsp, r)
}

// uses are the ways to use a token of the workspace: with the token itself, and at the token endpoint.
func (m *managedEnv) uses() (requests, grants map[string]error) {
	last := func(_ any, err error) error { return err }
	_, _, list := m.svc.ListFamilies(m.ctx, m.p, core.TokenPage{Limit: 10})
	requests = map[string]error{
		"request":         last(m.verify(m.dev.AccessToken, m.dk, "/v1")),
		"agent's request": last(m.verify(m.agt.AccessToken, m.ak, "/v1")),
		"open stream":     last(m.svc.Current(m.ctx, m.p)),
		"approved call":   last(m.svc.CheckLineage(m.ctx, m.wsp, m.ap.Family, core.Descriptor{Workspace: m.wsp})),
		"list of tokens":  list,
		"grant":           m.svc.MaySign(m.ctx, m.p),
		"agent's grant":   m.svc.MaySign(m.ctx, m.ap),
	}
	grants = map[string]error{
		"agent":    last(m.exchange(m.dev.AccessToken, m.a, m.ak, exch{})),
		"resource": last(m.resource()),
		"refresh":  last(m.refresh()),
	}
	return requests, grants
}

// Every use of a token asks the live check, a refusal says its cause with the same code at both places, and what was
// refused works again once the cause is gone: no refused refresh spends its token.
func TestEveryUseOfATokenAsksTheLiveCheck(t *testing.T) {
	m := setupManaged(t)
	set := func(s string) func() func() {
		return func() func() {
			storetest.SetManaged(t, m.db, string(m.wsp), s)
			return func() {
				storetest.SetManaged(t, m.db, string(m.wsp), `state = 'active', external_id = 'customer', deleted_by = NULL, restorable_until = NULL,
					suspended_by_app = false, suspended_by_operator = false`)
			}
		}
	}
	const yes, no = true, false
	for _, c := range []struct {
		name   string
		begin  func() (undo func())
		code   problem.Code
		detail string
		can    bool
		oauth  string
		status int
	}{
		{"creating", set(`state = 'creating'`), problem.WorkspaceCreating, "", yes, "unauthorized_client", 400},
		{"suspended by the app", set(`suspended_by_app = true`), problem.WorkspaceSuspended, "by_app", yes, "unauthorized_client", 400},
		{"suspended by the operator", set(`suspended_by_operator = true`), problem.WorkspaceSuspended, "by_operator", yes, "unauthorized_client", 400},
		{"suspended by both", set(`suspended_by_app = true, suspended_by_operator = true`), problem.WorkspaceSuspended, "by_operator", yes, "unauthorized_client", 400},
		{"deleting", set(`state = 'deleting', deleted_by = 'by_app', restorable_until = '2200-01-01'`), problem.WorkspaceDeleting, "by_app", yes, "unauthorized_client", 400},
		{"deleting for good", set(`state = 'deleting', deleted_by = 'by_operator', restorable_until = '2000-01-01'`), problem.WorkspaceDeleting, "by_operator", no, "unauthorized_client", 400},
		{"deleting without grace", set(`state = 'deleting', deleted_by = 'by_app'`), problem.WorkspaceDeleting, "by_app", no, "unauthorized_client", 400},
		{"deleted", set(`state = 'deleted', deleted_by = 'by_app', external_id = NULL`), problem.WorkspaceDeleted, "", no, "invalid_grant", 400},
		{"user disabled", func() func() { m.status("disabled"); return func() { m.status("active") } }, problem.UserDisabled, "", yes, "unauthorized_client", 400},
		{"user removed", func() func() { m.status("deleted"); return func() { m.status("active") } }, problem.UserUnknown, "", no, "invalid_grant", 400},
		{"user removed, their tokens revoked with them", func() func() {
			m.status("deleted")
			families := func(set string) {
				t.Helper()
				if err := storetest.TryAdmin(t, m.db, `UPDATE token_families SET `+set+` WHERE root_principal_id = '`+string(m.user)+`'`); err != nil {
					t.Fatal(err)
				}
			}
			families(`revoked_at = now(), revoked_reason = 'user_removed'`)
			return func() { families(`revoked_at = NULL, revoked_reason = NULL`); m.status("active") }
		}, problem.UserUnknown, "", no, "invalid_grant", 400},
		{"suspended, user removed", func() func() {
			m.status("deleted")
			undo := set(`suspended_by_app = true`)()
			return func() { undo(); m.status("active") }
		}, problem.WorkspaceSuspended, "by_app", yes, "unauthorized_client", 400},
		{"unknown to the workspace", func() func() { return storetest.LoseManager(t, m.db, string(m.wsp), false) }, problem.CheckUnavailable, "", yes, "temporarily_unavailable", 503},
		{"unknown to the identity side", func() func() { return storetest.LoseManager(t, m.db, string(m.wsp), true) }, problem.CheckUnavailable, "", yes, "temporarily_unavailable", 503},
		{"the workspace side restored", func() func() {
			storetest.SetHistory(t, m.db, false, "hst_other")
			return func() { storetest.SetHistory(t, m.db, false, m.history) }
		}, problem.CheckUnavailable, "", yes, "temporarily_unavailable", 503},
		{"the identity side restored", func() func() {
			storetest.SetHistory(t, m.db, true, "hst_other")
			return func() { storetest.SetHistory(t, m.db, true, m.history) }
		}, problem.CheckUnavailable, "", yes, "temporarily_unavailable", 503},
		{"both restored under the gateway, user removed", func() func() {
			m.status("deleted")
			storetest.SetHistory(t, m.db, false, "hst_other")
			storetest.SetHistory(t, m.db, true, "hst_other")
			return func() {
				storetest.SetHistory(t, m.db, false, m.history)
				storetest.SetHistory(t, m.db, true, m.history)
				m.status("active")
			}
		}, problem.CheckUnavailable, "", yes, "temporarily_unavailable", 503},
	} {
		undo := c.begin()
		history := ""
		if c.code == problem.WorkspaceDeleted || c.code == problem.UserUnknown {
			history = m.history
		}
		requests, grants := m.uses()
		for use, err := range requests {
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != c.code || ke.Detail != c.detail || ke.History != history || ke.CanPass() == nil ||
				*ke.CanPass() != c.can || (ke.RetryAfter > 0) != (c.code == problem.CheckUnavailable) {
				t.Errorf("%s, %s: %#v", c.name, use, err)
			}
		}
		for use, err := range grants {
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Code != c.oauth || oe.Status != c.status || oe.Problem != c.code || oe.Detail != c.detail ||
				oe.History != history || oe.CanPass == nil || *oe.CanPass != c.can || (oe.RetryAfter > 0) != (c.status == 503) {
				t.Errorf("%s, %s: %#v", c.name, use, err)
			}
		}
		undo()
		m.mustVerify(m.dev.AccessToken, m.dk)
	}
	requests, grants := m.uses()
	for _, uses := range []map[string]error{requests, grants} {
		for use, err := range uses {
			if err != nil {
				t.Errorf("%s, with every cause gone: %v", use, err)
			}
		}
	}
}

// A workspace that no app runs refuses every use of its tokens too, from the moment its deletion is recorded: at the gateway,
// and before each grant that would go to a broker. Undone, the same tokens work again.
func TestAnOrdinaryWorkspaceBeingDeleted(t *testing.T) {
	m := setupManaged(t)
	storetest.LoseManager(t, m.db, string(m.wsp), true)
	storetest.LoseManager(t, m.db, string(m.wsp), false)
	works := func(when string) {
		t.Helper()
		requests, grants := m.uses()
		for _, uses := range []map[string]error{requests, grants} {
			for use, err := range uses {
				if err != nil {
					t.Errorf("%s, %s: %v", when, use, err)
				}
			}
		}
	}
	works("before")
	if err := m.idn.BeginRemoval(m.ctx, m.wsp, 1, time.Hour, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	requests, grants := m.uses()
	for use, err := range requests {
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.WorkspaceDeleting || ke.CanPass() == nil || !*ke.CanPass() {
			t.Errorf("being deleted, %s: %#v", use, err)
		}
	}
	for use, err := range grants {
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Problem != problem.WorkspaceDeleting || oe.Code != "unauthorized_client" {
			t.Errorf("being deleted, %s: %#v", use, err)
		}
	}
	if err := m.svc.MaySign(core.WithEnding(m.ctx), m.p); code(err) != problem.WorkspaceDeleting {
		t.Errorf("being deleted, the grant that ends a draft: %v", err)
	}
	if err := m.idn.UndoRemoval(m.ctx, m.wsp, 2, nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	works("restored")
}

func (m *managedEnv) status(s string) {
	m.t.Helper()
	if err := storetest.TryAdmin(m.t, m.db, `UPDATE users SET status = '`+s+`' WHERE id = '`+string(m.user)+`'`); err != nil {
		m.t.Fatal(err)
	}
}

// A stop is the operator's brake: it is said whatever else is wrong, it ends what was admitted before it for good, and a
// token works again after the start.
func TestStopAndStartOfAManagingApp(t *testing.T) {
	m := setupManaged(t)
	if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
		t.Fatal(err)
	}
	stopped := func(when string) {
		t.Helper()
		requests, grants := m.uses()
		for use, err := range requests {
			if code(err) != problem.AppStopped {
				t.Errorf("%s, %s: %v", when, use, err)
			}
		}
		for use, err := range grants {
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Code != "unauthorized_client" || oe.Problem != problem.AppStopped {
				t.Errorf("%s, %s: %+v", when, use, err)
			}
		}
	}
	stopped("stopped")
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = true`)
	m.status("deleted")
	undo := storetest.LoseManager(t, m.db, string(m.wsp), false)
	storetest.SetHistory(t, m.db, true, "hst_other")
	stopped("stopped, and everything else wrong")
	storetest.SetHistory(t, m.db, true, m.history)
	undo()
	m.status("active")
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = false`)
	if _, err := m.reg.Start(m.ctx, m.app); err != nil {
		t.Fatal(err)
	}
	if _, err := m.svc.Current(m.ctx, m.p); code(err) != problem.Unauthenticated {
		t.Fatalf("a stream from before the stop, after the start: %v", err)
	}
	now := m.mustVerify(m.dev.AccessToken, m.dk)
	if now.ManagedEpoch <= m.p.ManagedEpoch {
		t.Fatalf("the stop left no number: %d, before %d", now.ManagedEpoch, m.p.ManagedEpoch)
	}
	if _, err := m.svc.Current(m.ctx, now); err != nil {
		t.Fatalf("a stream begun after the start: %v", err)
	}
	// A run that began before the stop signs nothing more, one begun after the start does.
	if err := m.svc.MaySign(m.ctx, m.p); code(err) != problem.Conflict || !strings.Contains(err.Error(), core.StoppedSince) {
		t.Fatalf("a run from before the stop, after the start: %v", err)
	}
	if err := m.svc.MaySign(m.ctx, now); err != nil {
		t.Fatalf("a run begun after the start: %v", err)
	}
	if _, err := m.reg.SetCeiling(m.ctx, m.app, func(c *managed.Ceiling) { c.Loosest.Write = core.OutcomeAsk }); err != nil {
		t.Fatal(err)
	}
	if p := m.mustVerify(m.dev.AccessToken, m.dk); p.ManagedNarrowings != now.ManagedNarrowings+1 || p.ManagedEpoch != now.ManagedEpoch {
		t.Fatalf("a narrowed ceiling: %+v, before %+v", p, now)
	}
	// An approval compares this number with the one it was asked for under.
	if p, err := m.svc.CheckLineage(m.ctx, m.wsp, m.p.Family, core.Descriptor{Workspace: m.wsp}); err != nil || p.ManagedEpoch != now.ManagedEpoch {
		t.Fatalf("the requester of an approved call: number %d, want %d: %v", p.ManagedEpoch, now.ManagedEpoch, err)
	}
}

// A signature whose check has begun when a stop commits counts as made before it, also when the start follows at once. The next
// one of the same run is refused. Work of kelso's own has no token, and the number of stops it began under holds for it too.
func TestAStopWithinOneCheck(t *testing.T) {
	m := setupManaged(t)
	own := core.Principal{Workspace: m.wsp, ID: core.PrincipalID(m.user), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(m.user)}},
		ManagedEpoch: m.p.ManagedEpoch}
	for name, p := range map[string]core.Principal{"a token's": m.p, "kelso's own": own} {
		p.ManagedEpoch = m.live.Standing(m.ctx, m.wsp).Epoch
		m.mid.then = func() {
			if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
				t.Fatal(err)
			}
			if _, err := m.reg.Start(m.ctx, m.app); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.svc.MaySign(m.ctx, p); err != nil {
			t.Errorf("%s run, the signature in progress: %v", name, err)
		}
		if err := m.svc.MaySign(m.ctx, p); code(err) != problem.Conflict || !strings.Contains(err.Error(), core.StoppedSince) {
			t.Errorf("%s run, the next signature: %v", name, err)
		}
	}
}

// A renewal of a scheduled draft goes on while the workspace rests, whoever asked for the draft, and not where it ends for good
// or the two sides disagree. A stop hides neither: the keeper and the signer go by the same rule in every combination, and the
// exception is the renewal's alone. The ending of a draft goes on once the workspace's deletion is recorded as final, whoever
// stopped or suspended it before; until then, and in every other one, it waits like a call.
func TestRenewalsWhileAWorkspaceRests(t *testing.T) {
	m := setupManaged(t)
	renewal, ending := core.WithRenewal(m.ctx), core.WithEnding(m.ctx)
	both := func(a, b func() func()) func() func() {
		return func() func() {
			undoA := a()
			undoB := b()
			return func() { undoB(); undoA() }
		}
	}
	set := func(s string) func() func() {
		return func() func() {
			storetest.SetManaged(t, m.db, string(m.wsp), s)
			return func() {
				storetest.SetManaged(t, m.db, string(m.wsp), `state = 'active', external_id = 'customer', deleted_by = NULL, restorable_until = NULL,
					suspended_by_app = false, suspended_by_operator = false`)
			}
		}
	}
	lose := func(identity bool) func() func() {
		return func() func() { return storetest.LoseManager(t, m.db, string(m.wsp), identity) }
	}
	restore := func(sides ...bool) func() func() {
		return func() func() {
			for _, identity := range sides {
				storetest.SetHistory(t, m.db, identity, "hst_other")
			}
			return func() {
				for _, identity := range sides {
					storetest.SetHistory(t, m.db, identity, m.history)
				}
			}
		}
	}
	final := func() func() { return storetest.SetFinal(t, m.db, string(m.wsp)) }
	const goesOn, ends = true, false
	for _, stopped := range []bool{false, true} {
		if stopped {
			if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range []struct {
			name  string
			begin func() (undo func())
			want  bool
		}{
			{"in use", func() func() { return func() {} }, goesOn},
			{"suspended by the app", set(`suspended_by_app = true`), goesOn},
			{"suspended by the operator", set(`suspended_by_operator = true`), goesOn},
			{"deleting", set(`state = 'deleting', deleted_by = 'by_app', restorable_until = '2200-01-01'`), goesOn},
			{"deleting, the grace period over by this clock", set(`state = 'deleting', deleted_by = 'by_app', restorable_until = '2000-01-01'`), goesOn},
			{"deleting without grace, not final yet", set(`state = 'deleting', deleted_by = 'by_app'`), goesOn},
			{"final", both(set(`state = 'deleting', deleted_by = 'by_app', restorable_until = '2000-01-01'`), final), ends},
			{"final, a clock that is behind", both(set(`state = 'deleting', deleted_by = 'by_app', restorable_until = '2200-01-01'`), final), ends},
			{"final, suspended by both before", both(set(`state = 'deleting', deleted_by = 'by_app', suspended_by_app = true, suspended_by_operator = true`), final), ends},
			{"deleting, unknown to the workspace", both(both(set(`state = 'deleting', deleted_by = 'by_app'`), final), lose(false)), ends},
			{"deleting, the workspace side restored", both(both(set(`state = 'deleting', deleted_by = 'by_app'`), final), restore(false)), ends},
			{"deleted", set(`state = 'deleted', deleted_by = 'by_app', external_id = NULL`), ends},
			{"creating", set(`state = 'creating'`), ends},
			{"unknown to the workspace", lose(false), ends},
			{"unknown to the identity side", lose(true), ends},
			{"the workspace side restored", restore(false), ends},
			{"the identity side restored", restore(true), ends},
			{"both restored under the gateway", restore(false, true), ends},
			{"the person disabled", func() func() { m.status("disabled"); return func() { m.status("active") } }, goesOn},
		} {
			undo := c.begin()
			err := m.svc.MaySign(renewal, m.p)
			if keeps, _ := m.live.MayKeep(m.ctx, m.wsp); keeps != c.want || (err == nil) != c.want {
				t.Errorf("stopped %v, %s: the keeper renews %v, the signer says %v; want %v", stopped, c.name, keeps, err, c.want)
			}
			called := m.svc.MaySign(m.ctx, m.p)
			if called == nil && (stopped || c.name != "in use") {
				t.Errorf("stopped %v, %s: a call was signed", stopped, c.name)
			}
			_, inUse, _ := m.live.InUse(m.ctx, m.wsp)
			_, waits, err := m.live.MayEnd(m.ctx, m.wsp)
			may := waits == nil && err == nil
			gone := strings.HasPrefix(c.name, "final")
			if err := m.svc.MaySign(ending, m.p); may != (inUse || gone) || (err == nil) != (called == nil || gone) {
				t.Errorf("stopped %v, %s: the keeper ends drafts %v, the signer says %v", stopped, c.name, may, err)
			}
			undo()
		}
	}
	if _, err := m.reg.RetireKey(m.ctx, m.app, "act-1"); err != nil {
		t.Fatal(err)
	}
	if err := m.svc.MaySign(renewal, m.p); err != nil {
		t.Errorf("stopped, the key retired: %v", err)
	}
	if _, err := m.reg.Start(m.ctx, m.app); err != nil {
		t.Fatal(err)
	}
	if err := m.svc.MaySign(renewal, m.p); err != nil {
		t.Errorf("started again: %v", err)
	}
}

// Whoever merely holds a bearer token learns no cause: it is answered as a revoked one. A check that can't be made is said,
// or the client would drop a token that is good.
func TestRefusalsToldToABearer(t *testing.T) {
	m := setupManaged(t, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "legacy-mcp",
			Grants: []string{tokens.GrantDeviceCode, tokens.GrantRefreshToken}, AllowBearer: true})
	})
	g, err := m.svc.DeviceAuthorization(m.ctx, m.wsp, core.DeviceAuthorizationRequest{ClientID: "legacy-mcp", Scope: "ops:read"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.approve(m.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	r, err := m.svc.Token(m.ctx, m.wsp, m.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "legacy-mcp", DeviceCode: g.DeviceCode}))
	if err != nil {
		t.Fatal(err)
	}
	storetest.SetFamilyKey(t, m.db, string(m.wsp), "act-1")
	p := m.mustVerify(r.AccessToken, nil)
	told := func(when string, want problem.Code, oauth string) {
		t.Helper()
		if _, err := m.verify(r.AccessToken, nil, "/v1"); code(err) != want {
			t.Errorf("%s, request: %v", when, err)
		}
		if _, err := m.svc.Current(m.ctx, p); code(err) != want {
			t.Errorf("%s, open stream: %v", when, err)
		}
		_, exchanged := m.exchange(r.AccessToken, m.a, m.ak, exch{})
		_, refreshed := m.svc.Token(m.ctx, m.wsp, m.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
			ClientID: "legacy-mcp", RefreshToken: r.RefreshToken}))
		for use, err := range map[string]error{"exchange": exchanged, "refresh": refreshed} {
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Code != oauth || (oe.Problem != "") != (want == problem.CheckUnavailable) {
				t.Errorf("%s, %s: %+v", when, use, err)
			}
		}
	}
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = true`)
	told("suspended", problem.Unauthenticated, "invalid_grant")
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = false`)
	defer storetest.LoseManager(t, m.db, string(m.wsp), false)()
	told("one side lost it", problem.CheckUnavailable, "temporarily_unavailable")
}

// A retired key ends the tokens issued with it and what was derived from them, also when they are renewed, as a revoked
// family does. A token that names no key was never issued for the app.
func TestRetiredActKeyEndsItsTokens(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, m *managedEnv){
		"retired": func(t *testing.T, m *managedEnv) {
			if _, err := m.reg.RetireKey(m.ctx, m.app, "act-1"); err != nil {
				t.Fatal(err)
			}
		},
		"another key's": func(t *testing.T, m *managedEnv) { storetest.SetFamilyKey(t, m.db, string(m.wsp), "act-2") },
	} {
		t.Run(name, func(t *testing.T) {
			m := setupManaged(t)
			end(t, m)
			requests, grants := m.uses()
			for use, err := range requests {
				if code(err) != problem.Unauthenticated {
					t.Errorf("%s: %v", use, err)
				}
			}
			for use, err := range grants {
				var oe *core.OAuthError
				if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != "" || oe.CanPass != nil {
					t.Errorf("%s: %+v", use, err)
				}
			}
		})
	}
}

// A side that can't be read is check_unavailable, with no cause named; so is a workspace whose own side fails.
func TestUnreadableSides(t *testing.T) {
	check := func(t *testing.T, m *managedEnv, want, refresh problem.Code) {
		t.Helper()
		requests, grants := m.uses()
		for use, err := range requests {
			if code(err) != want {
				t.Errorf("%s: %v, want %s", use, err, want)
			}
		}
		for use, err := range grants {
			var oe *core.OAuthError
			code := want
			if use == "refresh" {
				code = refresh
			}
			if !errors.As(err, &oe) || oe.Problem != code {
				t.Errorf("%s: %+v, want %s", use, err, code)
			}
		}
	}
	t.Run("identity", func(t *testing.T) {
		m := setupManaged(t)
		m.idn.Close()
		check(t, m, problem.CheckUnavailable, problem.CheckUnavailable)
	})
	breakSide := func(t *testing.T, m *managedEnv) {
		if err := storetest.TryAdmin(t, m.db, `REVOKE SELECT ON users FROM kelso_app`); err != nil {
			t.Fatal(err)
		}
		if err := storetest.TryAdmin(t, m.db, `ALTER TABLE users RENAME COLUMN status TO status_gone`); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("workspace", func(t *testing.T) {
		m := setupManaged(t)
		breakSide(t, m)
		check(t, m, problem.CheckUnavailable, problem.CheckUnavailable)
	})
	t.Run("workspace, stopped", func(t *testing.T) {
		m := setupManaged(t)
		if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
			t.Fatal(err)
		}
		breakSide(t, m)
		check(t, m, problem.AppStopped, problem.CheckUnavailable) // a refresh fails before its token is proven
	})
}

// What fails before the token or its proof is verified, because this gateway doesn't hold the workspace's keys yet, is
// check_unavailable too. It isn't told a stop: nothing was proven.
func TestUnreadableKeys(t *testing.T) {
	gone := func(t *testing.T, m *managedEnv) {
		t.Helper()
		if err := storetest.TryAdmin(t, m.db, `ALTER TABLE workspace_keys RENAME COLUMN status TO status_gone`); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, m *managedEnv, requests, grants map[string]error) {
		t.Helper()
		for use, err := range requests {
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.CheckUnavailable || ke.RetryAfter == 0 {
				t.Errorf("%s: %v", use, err)
			}
		}
		for use, err := range grants {
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Code != "temporarily_unavailable" || oe.Status != 503 || oe.Problem != problem.CheckUnavailable {
				t.Errorf("%s: %+v", use, err)
			}
		}
	}
	last := func(_ any, err error) error { return err }
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("signing, stopped %v", stopped), func(t *testing.T) {
			m := setupManaged(t)
			if stopped {
				if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
					t.Fatal(err)
				}
			}
			m.restart()
			gone(t, m)
			check(t, m, map[string]error{"request": last(m.verify(m.dev.AccessToken, m.dk, "/v1"))}, map[string]error{
				"agent":    last(m.exchange(m.dev.AccessToken, m.a, m.ak, exch{})),
				"resource": last(m.resource()),
			})
		})
	}
	t.Run("nonce", func(t *testing.T) {
		m := setupManaged(t)
		start := func() {
			t.Helper()
			var err error
			if m.svc, err = tokens.New(tokens.Config{Issuer: issuer}, tokens.Deps{Store: m.st, Keys: keys.New(m.st, m.kw, keys.WithClock(m.clock.Now)),
				Clock: m.clock, Audit: m.audit, StepUp: m.stepUp, Locators: m.idn, Managed: m.live}); err != nil {
				t.Fatal(err)
			}
		}
		start()
		nonce, err := m.svc.DPoPNonce(m.ctx, m.wsp)
		if err != nil || nonce == "" {
			t.Fatalf("%q %v", nonce, err)
		}
		start() // the client still has the nonce of the process before
		// After a proof that is none the signing keys are held, and the nonce's key isn't.
		if _, err := m.svc.VerifyAccess(m.ctx, core.AccessRequest{Token: m.dev.AccessToken, Scheme: "DPoP", DPoP: "no proof", Method: "GET",
			URL: issuer + "/v1/catalog", Resource: "/v1"}); code(err) != problem.InvalidDPoP {
			t.Fatal(err)
		}
		gone(t, m)
		url := issuer + "/v1/catalog"
		check(t, m, map[string]error{
			"request without a nonce": last(m.verify(m.dev.AccessToken, m.dk, "/v1")),
			"request": last(m.svc.VerifyAccess(m.ctx, core.AccessRequest{Token: m.dev.AccessToken, Scheme: "DPoP", Method: "GET", URL: url, Resource: "/v1",
				DPoP: m.proof(m.dk, "GET", url, tokenstest.ProofOpts{AccessToken: m.dev.AccessToken, Nonce: nonce})})),
			"nonce": last(m.svc.DPoPNonce(m.ctx, m.wsp)),
		}, map[string]error{
			"agent":    last(m.exchange(m.dev.AccessToken, m.a, m.ak, exch{})),
			"resource": last(m.resource()),
			"refresh":  last(m.refresh()),
		})
	})
}

// The token routes check their caller again: they tell a cause and a fault as the request's own check does, and what was
// admitted before a stop is over after the start.
func TestTokenRoutesCheckTheCallerAgain(t *testing.T) {
	routes := func(m *managedEnv, p core.Principal) map[string]error {
		_, _, families := m.svc.ListFamilies(m.ctx, p, core.TokenPage{})
		_, _, agents := m.svc.ListAgents(m.ctx, p, core.TokenPage{})
		_, agent := m.svc.CreateAgent(m.ctx, p, "late", tokenstest.NewES256().JKT())
		_, begun := m.svc.CreateSession(m.ctx, p, core.SessionRequest{})
		_, session := m.svc.GetSession(m.ctx, p, core.SessionID(ids.New(ids.PrefixSession)))
		return map[string]error{
			"list families": families, "list agents": agents, "create agent": agent, "create session": begun, "get session": session,
			"revoke family": m.svc.RevokeFamilyAs(m.ctx, p, m.ap.Family),
			"delete agent":  m.svc.DeleteAgent(m.ctx, p, m.a.ID),
			"close session": m.svc.CloseSession(m.ctx, p, core.SessionID(ids.New(ids.PrefixSession))),
		}
	}
	m := setupManaged(t)
	all := func(when string, p core.Principal, want problem.Code) {
		t.Helper()
		for route, err := range routes(m, p) {
			if code(err) != want {
				t.Errorf("%s, %s: %v, want %s", when, route, err, want)
			}
		}
	}
	bearer := m.p
	bearer.DPoP = false
	all("a web session, which none can have here", m.web(m.user), problem.CheckUnavailable)
	if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
		t.Fatal(err)
	}
	all("stopped", m.p, problem.AppStopped)
	all("stopped, a bearer", bearer, problem.Unauthenticated)
	if _, err := m.reg.Start(m.ctx, m.app); err != nil {
		t.Fatal(err)
	}
	all("admitted before the stop, asked after the start", m.p, problem.Unauthenticated)
	now := m.mustVerify(m.dev.AccessToken, m.dk) // and nothing above revoked it or its agent
	m.mustVerify(m.agt.AccessToken, m.ak)
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = true`)
	if err := m.svc.NarrowFamily(m.ctx, m.wsp, now.Family, tokens.ConstraintRequest{Connections: []string{"work"}}, nil); code(err) != problem.WorkspaceSuspended {
		t.Errorf("narrowing a family of a suspended workspace: %v", err)
	}
	storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = false`)
	now = m.mustVerify(m.dev.AccessToken, m.dk)
	if err := storetest.TryAdmin(t, m.db, `ALTER TABLE users RENAME COLUMN status TO status_gone`); err != nil {
		t.Fatal(err)
	}
	all("the workspace's side unreadable", now, problem.CheckUnavailable)
}

// unreadable takes the managed workspaces from the gateway's identity role; everything else there can still be read.
func (m *managedEnv) unreadable() (undo func()) {
	m.t.Helper()
	return storetest.HideManaged(m.t, m.db)
}

// refusals are the ways an access can end for a while, or for good, with how each is told.
func (m *managedEnv) refusals() map[string]struct {
	begin func() (undo func())
	code  problem.Code
} {
	type refusal = struct {
		begin func() (undo func())
		code  problem.Code
	}
	set := func(on, off string) func() func() {
		return func() func() {
			storetest.SetManaged(m.t, m.db, string(m.wsp), on)
			return func() { storetest.SetManaged(m.t, m.db, string(m.wsp), off) }
		}
	}
	return map[string]refusal{
		"stopped": {func() func() {
			if _, err := m.reg.Stop(m.ctx, m.app); err != nil {
				m.t.Error(err)
			}
			return func() {
				if _, err := m.reg.Start(m.ctx, m.app); err != nil {
					m.t.Error(err)
				}
			}
		}, problem.AppStopped},
		"suspended": {set(`suspended_by_app = true`, `suspended_by_app = false`), problem.WorkspaceSuspended},
		"deleted": {set(`state = 'deleted', deleted_by = 'by_app', external_id = NULL`,
			`state = 'active', deleted_by = NULL, external_id = 'customer'`), problem.WorkspaceDeleted},
		"user disabled":            {func() func() { m.status("disabled"); return func() { m.status("active") } }, problem.UserDisabled},
		"identity side unreadable": {m.unreadable, problem.CheckUnavailable},
		"identity side lost it":    {func() func() { return storetest.LoseManager(m.t, m.db, string(m.wsp), true) }, problem.CheckUnavailable},
		"workspace side lost it":   {func() func() { return storetest.LoseManager(m.t, m.db, string(m.wsp), false) }, problem.CheckUnavailable},
		"identity side of a restore": {func() func() {
			storetest.SetHistory(m.t, m.db, true, "hst_other")
			return func() { storetest.SetHistory(m.t, m.db, true, m.history) }
		}, problem.CheckUnavailable},
	}
}

// A retry of a refresh whose answer was lost is refused as any other request while the access is, and nothing kept is given
// out. Whoever lacks the key or repeats a proof isn't told the cause. The answer is there for a retry after the refusal.
func TestRefreshRetryDuringARefusal(t *testing.T) {
	names := setupManaged(t).refusals()
	for name := range names {
		t.Run(name, func(t *testing.T) {
			m := setupManaged(t)
			c := m.refusals()[name]
			first, err := m.refresh()
			if err != nil {
				t.Fatal(err)
			}
			undo := c.begin()
			req := m.tokenReq(m.dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: m.dev.RefreshToken, ClientID: "kelso-cli"})
			var oe *core.OAuthError
			if got, err := m.svc.Token(m.ctx, m.wsp, req); !errors.As(err, &oe) || oe.Problem != c.code || got.AccessToken+got.RefreshToken != "" {
				t.Fatalf("%+v %+v", got, err)
			}
			if _, err := m.svc.Token(m.ctx, m.wsp, req); !errors.As(err, &oe) || oe.Code != "invalid_dpop_proof" || oe.Problem != "" {
				t.Fatalf("the same proof again: %+v", err)
			}
			undo()
			if again, err := m.refresh(); err != nil || again.RefreshToken != first.RefreshToken || again.AccessToken != first.AccessToken {
				t.Fatalf("after the refusal: %v", err)
			}
			m.mustVerify(first.AccessToken, m.dk)
		})
	}
	t.Run("another key", func(t *testing.T) {
		m := setupManaged(t)
		if _, err := m.refresh(); err != nil {
			t.Fatal(err)
		}
		storetest.SetManaged(t, m.db, string(m.wsp), `suspended_by_app = true`)
		_, err := m.svc.Token(m.ctx, m.wsp, m.tokenReq(tokenstest.NewES256(), core.TokenRequest{GrantType: tokens.GrantRefreshToken,
			RefreshToken: m.dev.RefreshToken, ClientID: "kelso-cli"}))
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != "" {
			t.Fatalf("%+v", err)
		}
	})
	t.Run("key retired", func(t *testing.T) {
		m := setupManaged(t)
		if _, err := m.refresh(); err != nil {
			t.Fatal(err)
		}
		if _, err := m.reg.RetireKey(m.ctx, m.app, "act-1"); err != nil {
			t.Fatal(err)
		}
		if got, err := m.refresh(); oauthCode(err) != "invalid_grant" || got.AccessToken != "" {
			t.Fatalf("%v", err)
		}
	})
}

// A grant that needs the identity side for its new refresh token runs twice. What ends the access in between ends the grant:
// no token comes of it, and a refresh token isn't spent.
func TestGrantsAskAgainAfterTheLocator(t *testing.T) {
	grants := map[string]func(m *managedEnv) (core.TokenResult, error){
		"refresh":  (*managedEnv).refresh,
		"agent":    func(m *managedEnv) (core.TokenResult, error) { return m.exchange(m.dev.AccessToken, m.a, m.ak, exch{}) },
		"resource": (*managedEnv).resource,
	}
	names := setupManaged(t).refusals()
	for grant, ask := range grants {
		t.Run(grant, func(t *testing.T) {
			m := setupManaged(t)
			for name := range names {
				c := m.refusals()[name]
				undo, gaps := func() {}, 0
				m.gap.then = func(context.Context) { gaps++; undo = c.begin() }
				got, err := ask(m)
				m.gap.then = nil
				var oe *core.OAuthError
				if gaps != 1 || !errors.As(err, &oe) || oe.Problem != c.code || got.AccessToken+got.RefreshToken != "" {
					t.Errorf("%s, in %d gaps: %+v", name, gaps, err)
				}
				undo()
			}
			if _, err := ask(m); err != nil {
				t.Errorf("afterwards: %v", err)
			}
			m.gap.then = func(context.Context) {
				if _, err := m.reg.RetireKey(m.ctx, m.app, "act-1"); err != nil {
					t.Error(err)
				}
			}
			if grant == "refresh" {
				return // its token is spent by now
			}
			if got, err := ask(m); oauthCode(err) != "invalid_grant" || got.AccessToken != "" {
				t.Errorf("key retired: %v", err)
			}
		})
	}
}

// A lowered ceiling works on the next use of a token given out before, names the scope it leaves out, and gives it back when it
// is raised again. A run decided before signs nothing more.
func TestALoweredCeiling(t *testing.T) {
	m := setupManaged(t)
	set := func(scopes ...string) {
		t.Helper()
		if _, err := m.reg.SetCeiling(m.ctx, m.app, func(c *managed.Ceiling) { c.Scopes = scopes }); err != nil {
			t.Fatal(err)
		}
	}
	if m.p.Ceiling == nil || m.p.Derived || m.ap.Ceiling == nil || !m.ap.Derived {
		t.Fatalf("the user's own token and the agent's: %+v, %+v", m.p, m.ap)
	}
	if err := m.svc.MaySign(m.ctx, m.p); err != nil {
		t.Fatal(err)
	}
	set(core.ScopeEventsRead)
	for name, key := range map[string]*tokenstest.Key{m.dev.AccessToken: m.dk, m.agt.AccessToken: m.ak} {
		p := m.mustVerify(name, key)
		if p.HasScope(core.ScopeOpsRead) {
			t.Errorf("%s keeps a scope outside the ceiling: %v", p.ID, p.Scopes)
		}
		if err := core.MissingScope(p, core.ScopeOpsRead); err.Code != problem.CeilingDenied || err.Detail != core.ScopeOpsRead {
			t.Errorf("%s: %v", p.ID, err)
		}
	}
	if p, err := m.svc.Current(m.ctx, m.p); err != nil || p.HasScope(core.ScopeOpsRead) {
		t.Errorf("an open stream: %v, %v", p.Scopes, err)
	}
	read := core.Descriptor{Workspace: m.wsp, Tier: core.TierOp, Op: &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}}
	if _, err := m.svc.CheckLineage(m.ctx, m.wsp, m.p.Family, read); code(err) != problem.CeilingDenied {
		t.Errorf("an approved call: %v", err)
	}
	if err := m.svc.MaySign(m.ctx, m.p); code(err) != problem.Conflict || !strings.Contains(err.Error(), core.NarrowedSince) {
		t.Errorf("a run from before: %v", err)
	}
	if err := m.svc.MaySign(core.WithRenewal(m.ctx), m.p); err != nil {
		t.Errorf("a kept draft: %v", err)
	}
	// kelso's own work has no token, only the number it began under.
	own := core.Principal{Workspace: m.wsp, ID: core.PrincipalID(m.user), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(m.user)}},
		ManagedEpoch: m.p.ManagedEpoch, ManagedNarrowings: m.p.ManagedNarrowings}
	refused := func(when string) {
		t.Helper()
		if err := m.svc.MaySign(m.ctx, own); code(err) != problem.Conflict || !strings.Contains(err.Error(), core.NarrowedSince) {
			t.Errorf("own work from before, %s: %v", when, err)
		}
	}
	refused("lowered")
	if err := m.svc.MaySign(core.WithRenewal(m.ctx), own); err != nil {
		t.Errorf("a kept draft in kelso's own name: %v", err)
	}
	now := own
	if now.ManagedNarrowings = m.live.Standing(m.ctx, m.wsp).Narrowings; now.ManagedNarrowings != own.ManagedNarrowings+1 {
		t.Errorf("narrowed %d times, before %d", now.ManagedNarrowings, own.ManagedNarrowings)
	}
	if err := m.svc.MaySign(m.ctx, now); err != nil {
		t.Errorf("own work begun since: %v", err)
	}
	r := m.tokenReq(m.dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: m.dev.RefreshToken, ClientID: "kelso-cli",
		Scope: core.ScopeOpsRead})
	_, refreshed := m.svc.Token(m.ctx, m.wsp, r)
	_, agent := m.exchange(m.dev.AccessToken, m.a, m.ak, exch{scope: core.ScopeOpsRead})
	r = m.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: m.dev.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", ClientID: "kelso-cli", Scope: core.ScopeOpsRead})
	r.DPoP = m.proof(m.dk, r.Method, r.URL, tokenstest.ProofOpts{AccessToken: m.dev.AccessToken})
	_, resource := m.svc.Token(m.ctx, m.wsp, r)
	for grant, err := range map[string]error{"refresh": refreshed, "an agent's": agent, "another resource's": resource} {
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_scope" || oe.Status != 400 || oe.Problem != problem.CeilingDenied ||
			oe.Detail != core.ScopeOpsRead {
			t.Errorf("%s token for more than the ceiling: %+v", grant, err)
		}
	}
	set(core.ScopeOpsRead)
	p := m.mustVerify(m.dev.AccessToken, m.dk)
	if !p.HasScope(core.ScopeOpsRead) {
		t.Errorf("the scope didn't come back: %v", p.Scopes)
	}
	if err := m.svc.MaySign(m.ctx, m.p); code(err) != problem.Conflict {
		t.Errorf("narrowed and widened again: %v", err)
	}
	if err := m.svc.MaySign(m.ctx, p); err != nil {
		t.Errorf("a run begun after it: %v", err)
	}
	p.Ceiling = nil
	if err := m.svc.MaySign(m.ctx, p); code(err) != problem.Internal {
		t.Errorf("a call that was decided without the ceiling: %v", err)
	}
}
