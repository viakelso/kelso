package changeset_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

type env struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	clock   *testkit.Clock
	svc     *changeset.Service
	audit   *fakes.AuditLog
	wsp     core.WorkspaceID
	owner   core.UserID
	session string // the owner's web session
	passkey string
	account core.AccountID
	// sessions and passkeys stand in for the identity side.
	sessions *fakes.WebSessions
	passkeys *fakes.PasskeyDirectory
	agent    string // the owner's agent
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, st: st, clock: clock, audit: &fakes.AuditLog{}, wsp: res.WorkspaceID, owner: res.OwnerID}
	// The owner's web session and passkey are identity-side rows, read through these ports.
	e.sessions, e.passkeys = &fakes.WebSessions{}, &fakes.PasskeyDirectory{}
	e.account = core.AccountID(ids.New(ids.PrefixAccount))
	e.passkeys.Join(e.account, e.wsp, e.owner)
	e.passkey = ids.New(ids.PrefixPasskey)
	e.passkeys.Add(core.PasskeyRecord{PasskeyKey: core.PasskeyKey{ID: core.PasskeyID(e.passkey)}, Account: e.account,
		Provenance: core.ProvenanceAccount, CredentialID: []byte("cred-1")})
	e.session = ids.New(ids.PrefixWebSession)
	e.sessions.Set(e.wsp, e.session, core.WebSessionState{User: e.owner, IdleExpiresAt: clock.Now().Add(12 * time.Hour),
		ExpiresAt: clock.Now().Add(24 * time.Hour)})
	e.svc = changeset.New(changeset.Config{Tx: st.WithWorkspace, Audit: e.audit, Clock: clock, Sessions: e.sessions,
		Passkeys: e.passkeys})
	e.tx(func(q *store.Queries) error {
		a, err := q.InsertAgent(ctx, store.InsertAgentParams{WorkspaceID: string(e.wsp), ID: ids.New(ids.PrefixAgent),
			ParentID: string(e.owner), OwnerUserID: new(string(e.owner)), Name: "setup-agent", Jkt: "jkt"})
		if err != nil {
			return err
		}
		e.agent = a.ID
		return nil
	})
	return e
}

func (e *env) tx(fn func(q *store.Queries) error) {
	e.t.Helper()
	if err := e.st.WithWorkspace(e.ctx, e.wsp, fn); err != nil {
		e.t.Fatal(err)
	}
}

// owner is the owner's web-session principal.
func (e *env) ownerP() core.Principal {
	u := core.PrincipalID(e.owner)
	return core.Principal{Workspace: e.wsp, ID: u, Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{u}},
		WebSession: e.session, Scopes: []string{core.ScopeAdminPolicy, core.ScopeAdminConnections}, Roles: []string{"owner"}}
}

// agentP is the agent's principal (its chain under the owner).
func (e *env) agentP() core.Principal {
	return core.Principal{Workspace: e.wsp, ID: core.PrincipalID(e.agent), Kind: ids.KindAgent,
		Chain:  core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.owner), core.PrincipalID(e.agent)}},
		Scopes: []string{core.ScopeAdminPropose}}
}

func proposal() changeset.Proposal {
	return changeset.Proposal{Title: "Let agents label issues", Notes: "the agent's words", Base: "W/\"etag\"",
		Summary: "Widens: permissions.write is looser", Loosens: true,
		Items: []changeset.Item{
			{Method: "PUT", Path: "/v1/admin/permissions", Route: "PUT /v1/admin/permissions", Kind: changeset.KindPermissions,
				Body: json.RawMessage(`{"write":"allow"}`), Undo: changeset.UndoPolicy,
				Diff: changeset.Diff{Summary: "Write: Ask me → Allowed", Loosens: true}},
			{Method: "POST", Path: "/v1/admin/broker-groups", Route: "POST /v1/admin/broker-groups", Kind: changeset.KindBrokerGroup,
				Body: json.RawMessage(`{"name":"home"}`), Undo: changeset.UndoManual, Diff: changeset.Diff{Summary: "Create broker group home"}},
		}}
}

func count(l *fakes.AuditLog, event string) int {
	n := 0
	for _, e := range l.Entries() {
		if e.Event == event {
			n++
		}
	}
	return n
}

func code(err error) problem.Code {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke.Code
	}
	return ""
}

func TestProposeAndRead(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != changeset.StatusProposed || v.Kind != changeset.KindProposal || len(v.Items) != 2 ||
		v.ProposedBy.Principal != e.agent || v.ProposedBy.Name != "setup-agent" || !v.Loosens {
		t.Fatalf("set %+v", v)
	}
	if v.ExpiresAt == nil || !v.ExpiresAt.Equal(e.clock.Now().Add(24*time.Hour)) {
		t.Fatalf("expires %v", v.ExpiresAt)
	}
	// The digest is the gateway's over what it stored: the same set read back has the same digest.
	if want := changeset.Digest(v.ID, v.Title, v.Notes, v.Base, v.Summary, v.Items); want != v.Digest {
		t.Fatalf("digest %s, recomputed %s", v.Digest, want)
	}
	if string(v.Items[0].Body) != `{"write":"allow"}` || v.Items[0].Status != changeset.ItemPending {
		t.Fatalf("item %+v", v.Items[0])
	}
	if count(e.audit, "change_set.proposed") != 1 {
		t.Fatal("no change_set.proposed entry")
	}
	// The proposer's chain sees it; another chain doesn't.
	if l, _, err := e.svc.List(e.ctx, e.wsp, string(e.owner), "", 0, ""); err != nil || len(l) != 1 {
		t.Fatalf("list %v %v", l, err)
	}
	if l, _, err := e.svc.List(e.ctx, e.wsp, "usr_other", "", 0, ""); err != nil || len(l) != 0 {
		t.Fatalf("other chain's list %v %v", l, err)
	}
	// Workspace isolation (RLS): another workspace has no such set.
	other := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	if _, err := e.svc.Get(e.ctx, other, v.ID); code(err) != problem.NotFound {
		t.Fatalf("other workspace: %v", err)
	}
}

func TestClaimAndDecide(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
	if err != nil {
		t.Fatal(err)
	}
	wrong := "0" + v.Digest[1:]
	if wrong == v.Digest {
		wrong = "1" + v.Digest[1:]
	}
	if _, err := e.svc.Claim(e.ctx, e.wsp, v.ID, wrong, core.PrincipalID(e.owner), ""); code(err) != problem.Conflict {
		t.Fatalf("wrong digest: %v", err)
	}
	c, err := e.svc.Claim(e.ctx, e.wsp, v.ID, v.Digest, core.PrincipalID(e.owner), "")
	if err != nil || c.Status != changeset.StatusConfirmed || c.DecidedBy != string(e.owner) {
		t.Fatalf("claim %+v %v", c, err)
	}
	// A second confirmation finds it taken.
	if _, err := e.svc.Claim(e.ctx, e.wsp, v.ID, v.Digest, core.PrincipalID(e.owner), ""); code(err) != problem.Conflict {
		t.Fatalf("second claim: %v", err)
	}
	if _, err := e.svc.Deny(e.ctx, e.wsp, v.ID, core.PrincipalID(e.owner)); code(err) != problem.Conflict {
		t.Fatalf("deny after claim: %v", err)
	}
	if err := e.svc.SetItem(e.ctx, e.wsp, v.ID, 0, changeset.ItemResult{Status: changeset.ItemApplied, Ref: "7"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetItem(e.ctx, e.wsp, v.ID, 1, changeset.ItemResult{Status: changeset.ItemFailed, Problem: "conflict",
		Detail: "exists"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Finish(e.ctx, e.wsp, v.ID, changeset.StatusFailed, core.PrincipalID(e.owner), "6", "7",
		[]changeset.FollowUp{{Kind: "connect", Summary: "Finish connecting x"}}, "change_set.applied", nil); err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.Get(e.ctx, e.wsp, v.ID)
	if err != nil || g.Status != changeset.StatusFailed || g.PolicyBefore != "6" || g.PolicyAfter != "7" ||
		g.Items[0].Ref != "7" || g.Items[1].Problem != "conflict" || len(g.FollowUps) != 1 {
		t.Fatalf("finished %+v %v", g, err)
	}
	// Undo lists applied items only, newest first.
	if r, err := changeset.Reversed(g, nil); err != nil || len(r) != 1 || r[0].Index != 0 {
		t.Fatalf("reversed %v %v", r, err)
	}

	d, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
	if err != nil {
		t.Fatal(err)
	}
	if d, err = e.svc.Deny(e.ctx, e.wsp, d.ID, core.PrincipalID(e.owner)); err != nil || d.Status != changeset.StatusDenied {
		t.Fatalf("deny %+v %v", d, err)
	}
	if _, err := e.svc.Claim(e.ctx, e.wsp, d.ID, d.Digest, core.PrincipalID(e.owner), ""); code(err) != problem.Conflict {
		t.Fatalf("claim denied: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(24 * time.Hour)
	if _, err := e.svc.Claim(e.ctx, e.wsp, v.ID, v.Digest, core.PrincipalID(e.owner), ""); code(err) != problem.Conflict {
		t.Fatalf("claim expired: %v", err)
	}
	if g, err := e.svc.Get(e.ctx, e.wsp, v.ID); err != nil || g.Status != changeset.StatusExpired {
		t.Fatalf("expired %+v %v", g, err)
	}
}

func TestNarrow(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
	if err != nil {
		t.Fatal(err)
	}
	sum := func(items []changeset.Item) (string, bool) { return "kept " + items[0].Kind, false }
	if _, err := e.svc.Narrow(e.ctx, e.wsp, v.ID, []int{0, 1}, core.PrincipalID(e.owner), sum); code(err) != problem.InvalidInput {
		t.Fatalf("keep all: %v", err)
	}
	if _, err := e.svc.Narrow(e.ctx, e.wsp, v.ID, []int{5}, core.PrincipalID(e.owner), sum); code(err) != problem.InvalidInput {
		t.Fatalf("keep out of range: %v", err)
	}
	n, err := e.svc.Narrow(e.ctx, e.wsp, v.ID, []int{1}, core.PrincipalID(e.owner), sum)
	if err != nil {
		t.Fatal(err)
	}
	if n.ID == v.ID || len(n.Items) != 1 || n.Items[0].Kind != changeset.KindBrokerGroup || n.Items[0].Index != 0 ||
		n.Summary != "kept broker_group" || n.Digest == v.Digest || n.ProposedBy.Principal != e.agent || n.Status != changeset.StatusProposed {
		t.Fatalf("narrowed %+v", n)
	}
	if o, _ := e.svc.Get(e.ctx, e.wsp, v.ID); o.Status != changeset.StatusSuperseded || o.SupersededBy != n.ID {
		t.Fatalf("old %+v", o)
	}
	// The proposer still sees the new set as its own.
	if l, _, _ := e.svc.List(e.ctx, e.wsp, string(e.owner), changeset.StatusProposed, 0, ""); len(l) != 1 || l[0].ID != n.ID {
		t.Fatalf("list %v", l)
	}
}

func TestSetupModeOpenAndChecks(t *testing.T) {
	e := newEnv(t)
	// Only from the owner's own web session, for one of the owner's agents, for 15, 30 or 60 minutes.
	cli := e.ownerP()
	cli.WebSession = ""
	if _, err := e.svc.OpenMode(e.ctx, e.wsp, cli, e.agent, 15); code(err) != problem.InsufficientScope {
		t.Fatalf("from a CLI: %v", err)
	}
	if _, err := e.svc.OpenMode(e.ctx, e.wsp, e.agentP(), e.agent, 15); code(err) != problem.InsufficientScope {
		t.Fatalf("by the agent: %v", err)
	}
	if _, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 120); code(err) != problem.InvalidInput {
		t.Fatalf("two hours: %v", err)
	}
	if _, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), ids.New(ids.PrefixAgent), 15); code(err) != problem.NotFound {
		t.Fatalf("unknown agent: %v", err)
	}
	m, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15)
	if err != nil {
		t.Fatal(err)
	}
	if !m.ExpiresAt.Equal(e.clock.Now().Add(15*time.Minute)) || m.Agent.Name != "setup-agent" || m.ChangeSet == "" {
		t.Fatalf("mode %+v", m)
	}
	if _, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15); code(err) != problem.Conflict {
		t.Fatalf("second mode: %v", err)
	}
	// It covers the agent and its descendants under the owner, nobody else.
	child := e.agentP()
	child.Chain.IDs = append(child.Chain.IDs, "agt_child")
	if !m.Covers(e.agentP()) || !m.Covers(child) || m.Covers(e.ownerP()) {
		t.Fatal("covers")
	}
	stranger := e.agentP()
	stranger.Chain.IDs = []core.PrincipalID{"usr_other", core.PrincipalID(e.agent)}
	if m.Covers(stranger) {
		t.Fatal("covers another root's chain")
	}
	// The agent's request runs as the owner, with the owner's scopes then, never more.
	if as := m.AsOpener(e.wsp); as.ID != core.PrincipalID(e.owner) || !as.HasScope(core.ScopeAdminPolicy) || as.WebSession != "" {
		t.Fatalf("as %+v", as)
	}
	// A change is logged before it runs, then recorded as made: it shows in its set.
	idx, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, changeset.Item{Method: "PUT", Path: "/v1/admin/permissions",
		Route: "PUT /v1/admin/permissions", Kind: changeset.KindPermissions, Undo: changeset.UndoPolicy,
		Diff: changeset.Diff{Summary: "permissions", Loosens: true}}, "3")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.FinishModeItem(e.ctx, e.wsp, m, idx, "4", nil); err != nil {
		t.Fatal(err)
	}
	s, err := e.svc.Get(e.ctx, e.wsp, m.ChangeSet)
	if err != nil || s.Kind != changeset.KindSetupMode || s.Status != changeset.StatusOpen || len(s.Items) != 1 ||
		s.Items[0].Status != changeset.ItemApplied || !s.Loosens || s.PolicyBefore != "3" || s.PolicyAfter != "" || s.MovedPolicy() {
		t.Fatalf("mode set %+v %v", s, err)
	}
	// The mode's log is never confirmed like a proposal.
	if _, err := e.svc.Claim(e.ctx, e.wsp, s.ID, s.Digest, core.PrincipalID(e.owner), ""); code(err) != problem.Conflict {
		t.Fatalf("claim a mode's log: %v", err)
	}

	// Extend: only the opener from a web session, to at most an hour from now.
	if _, err := e.svc.ExtendMode(e.ctx, e.wsp, cli, 30); code(err) != problem.InsufficientScope {
		t.Fatalf("extend from a CLI: %v", err)
	}
	e.clock.Advance(10 * time.Minute)
	if x, err := e.svc.ExtendMode(e.ctx, e.wsp, e.ownerP(), 60); err != nil || !x.ExpiresAt.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("extend %+v %v", x, err)
	}

	// Ending: by the agent, then its set is ended.
	end, err := e.svc.EndMode(e.ctx, e.wsp, core.PrincipalID(e.agent))
	if err != nil || end.EndReason != changeset.EndEnded || end.EndedAt == nil {
		t.Fatalf("end %+v %v", end, err)
	}
	if cur, err := e.svc.Current(e.ctx, e.wsp); err != nil || cur != nil {
		t.Fatalf("current after end %v %v", cur, err)
	}
	if s, _ := e.svc.Get(e.ctx, e.wsp, m.ChangeSet); s.Status != changeset.StatusEnded {
		t.Fatalf("set after end %+v", s)
	}
}

// TestSetupModeEnds: the mode ends by itself when it expires, the owner signs out, the agent is revoked or the
// owner's passkeys change.
func TestSetupModeEnds(t *testing.T) {
	for _, c := range []struct {
		name   string
		reason string
		do     func(e *env)
	}{
		{"expired", changeset.EndExpired, func(e *env) { e.clock.Advance(15 * time.Minute) }},
		{"signed out", changeset.EndSignedOut, func(e *env) {
			e.sessions.End(e.wsp, e.session)
		}},
		{"agent revoked", changeset.EndAgentEnded, func(e *env) {
			e.tx(func(q *store.Queries) error { _, err := q.RevokeAgent(e.ctx, string(e.wsp), e.agent); return err })
		}},
		{"passkeys changed", changeset.EndConfirmationChanged, func(e *env) {
			e.passkeys.Add(core.PasskeyRecord{PasskeyKey: core.PasskeyKey{ID: core.PasskeyID(ids.New(ids.PrefixPasskey))},
				Account: e.account, Provenance: core.ProvenanceAccount, CredentialID: []byte("cred-2")})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			m, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15)
			if err != nil {
				t.Fatal(err)
			}
			if cur, err := e.svc.Current(e.ctx, e.wsp); err != nil || cur == nil || cur.ID != m.ID {
				t.Fatalf("current %v %v", cur, err)
			}
			c.do(e)
			if cur, err := e.svc.Current(e.ctx, e.wsp); err != nil || cur != nil {
				t.Fatalf("current after %s: %v %v", c.name, cur, err)
			}
			got, err := e.svc.Mode(e.ctx, e.wsp, m.ID)
			if err != nil || got.EndReason != c.reason {
				t.Fatalf("ended %+v %v", got, err)
			}
			if count(e.audit, "setup_mode.ended") != 1 {
				t.Fatal("no setup_mode.ended entry")
			}
		})
	}
}

// A setup-mode change whose log was begun but never finished (the change may have been made: its request ran, then
// the log's completion failed) is, once the mode ends, shown failed with a notice that Undo all doesn't cover it and
// it is checked and undone by hand; never left pending as if nothing happened. A change still running when the
// mode ends is finished over that notice, and one that fails is still dropped.
func TestSetupModeUnfinishedLogIsReported(t *testing.T) {
	e := newEnv(t)
	m, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15)
	if err != nil {
		t.Fatal(err)
	}
	it := changeset.Item{Method: "POST", Path: "/v1/admin/connections", Route: "POST /v1/admin/connections",
		Kind: changeset.KindConnectionCreate, Undo: changeset.UndoDisableConnection,
		Diff: changeset.Diff{Summary: "Create connection gh"}}
	unfinished, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, it, "")
	if err != nil {
		t.Fatal(err)
	}
	running, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, it, "")
	if err != nil {
		t.Fatal(err)
	}
	failing, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, it, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EndMode(e.ctx, e.wsp, core.PrincipalID(e.owner)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.FinishModeItem(e.ctx, e.wsp, m, running, "con_x", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DropModeItem(e.ctx, e.wsp, m, failing); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.Get(e.ctx, e.wsp, m.ChangeSet)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 2 {
		t.Fatalf("items: %+v", v.Items)
	}
	u := v.Items[unfinished]
	if u.Status != changeset.ItemFailed || !strings.Contains(u.ProblemDetail, "Undo all") || !strings.Contains(u.ProblemDetail, "by hand") {
		t.Fatalf("unfinished item: %+v", u)
	}
	if r := v.Items[running]; r.Status != changeset.ItemApplied || r.Ref != "con_x" {
		t.Fatalf("running item: %+v", r)
	}
}

// A request that passed the mode's check just before the mode ended must not log (and so make) its change after the
// end: the mode's end reports what was still unfinished, and a change logged after it would stay pending, which Undo
// all neither covers nor reports.
func TestSetupModeChangeAfterEndIsRefused(t *testing.T) {
	e := newEnv(t)
	m, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EndMode(e.ctx, e.wsp, core.PrincipalID(e.owner)); err != nil {
		t.Fatal(err)
	}
	it := changeset.Item{Method: "POST", Path: "/v1/admin/connections", Route: "POST /v1/admin/connections",
		Kind: changeset.KindConnectionCreate, Undo: changeset.UndoDisableConnection,
		Diff: changeset.Diff{Summary: "Create connection gh"}}
	if _, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, it, ""); err == nil {
		t.Fatal("a change was logged in an ended mode's set")
	}
	v, err := e.svc.Get(e.ctx, e.wsp, m.ChangeSet)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 0 {
		t.Fatalf("items: %+v", v.Items)
	}
}

// Undo all's verdict is taken with the set locked, from its items then: a set is undone only when no item is still
// applied, unfinished (its log never completed) or pending. A change still running when the mode ended and finished
// after the undo looked at the set is applied by then, and the set isn't shown undone.
func TestUndoneVerdict(t *testing.T) {
	e := newEnv(t)
	m, err := e.svc.OpenMode(e.ctx, e.wsp, e.ownerP(), e.agent, 15)
	if err != nil {
		t.Fatal(err)
	}
	it := changeset.Item{Method: "POST", Path: "/v1/admin/connections", Route: "POST /v1/admin/connections",
		Kind: changeset.KindConnectionCreate, Undo: changeset.UndoDisableConnection,
		Diff: changeset.Diff{Summary: "Create connection gh"}}
	running, err := e.svc.BeginModeItem(e.ctx, e.wsp, m, it, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EndMode(e.ctx, e.wsp, core.PrincipalID(e.owner)); err != nil {
		t.Fatal(err)
	}
	// Undo all looked at the set (nothing applied to undo) and is about to record its verdict; the running change
	// finishes in between.
	if err := e.svc.FinishModeItem(e.ctx, e.wsp, m, running, "con_x", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.FinishUndo(e.ctx, e.wsp, m.ChangeSet, core.PrincipalID(e.owner), nil); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.Get(e.ctx, e.wsp, m.ChangeSet)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status == changeset.StatusUndone {
		t.Fatalf("shown undone with a change applied: %+v", v.Items)
	}
	// Once that change is undone too, the set is.
	if err := e.svc.SetItem(e.ctx, e.wsp, m.ChangeSet, running, changeset.ItemResult{Status: changeset.ItemUndone}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.FinishUndo(e.ctx, e.wsp, m.ChangeSet, core.PrincipalID(e.owner), []int{running}); err != nil {
		t.Fatal(err)
	}
	if v, err = e.svc.Get(e.ctx, e.wsp, m.ChangeSet); err != nil {
		t.Fatal(err)
	}
	if v.Status != changeset.StatusUndone {
		t.Fatalf("status %s: %+v", v.Status, v.Items)
	}
}

// An apply that runs past its timeout races the sweep that reports it interrupted: the set's row lock makes them
// serial, so the set is either applied by the apply or failed by the sweep, never both, with one change_set.applied
// entry. Whichever loses writes nothing.
func TestApplyRacesTheSweep(t *testing.T) {
	e := newEnv(t)
	const rounds = 20
	outcomes := map[bool]int{}
	for range rounds {
		v, err := e.svc.Propose(e.ctx, e.wsp, e.agentP(), "setup-agent", proposal())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Claim(e.ctx, e.wsp, v.ID, v.Digest, core.PrincipalID(e.owner), "6"); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(e.svc.ApplyTimeout() + time.Second)
		start := make(chan struct{})
		applyErr, sweepErr := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			for i := range 2 {
				if err := e.svc.SetApplyingItem(e.ctx, e.wsp, v.ID, i, changeset.ItemResult{Status: changeset.ItemApplied, Ref: "7"}); err != nil {
					applyErr <- err
					return
				}
			}
			applyErr <- e.svc.Finish(e.ctx, e.wsp, v.ID, changeset.StatusApplied, core.PrincipalID(e.owner), "", "7", nil,
				"change_set.applied", map[string]any{"failed_at": -1})
		}()
		go func() {
			<-start
			_, _, err := e.svc.List(e.ctx, e.wsp, "", "", 0, "")
			sweepErr <- err
		}()
		close(start)
		aerr, serr := <-applyErr, <-sweepErr
		if serr != nil || (aerr != nil && !errors.Is(aerr, changeset.ErrApplyEnded)) {
			t.Fatalf("apply %v, sweep %v", aerr, serr)
		}
		var entries []map[string]any
		for _, en := range e.audit.Entries() {
			if en.Event == "change_set.applied" && en.Fields["change_set"] == v.ID {
				entries = append(entries, en.Fields)
			}
		}
		g, err := e.svc.Get(e.ctx, e.wsp, v.ID)
		if err != nil || len(entries) != 1 {
			t.Fatalf("set %+v %v; entries %v", g, err, entries)
		}
		applied := aerr == nil
		outcomes[applied]++
		switch {
		case applied && (g.Status != changeset.StatusApplied || entries[0]["interrupted"] != nil ||
			g.Items[0].Status != changeset.ItemApplied || g.Items[1].Status != changeset.ItemApplied):
			t.Fatalf("apply won, but the set is %s %+v; entry %v", g.Status, g.Items, entries[0])
		case !applied && (g.Status != changeset.StatusFailed || entries[0]["interrupted"] != true):
			t.Fatalf("the sweep won, but the set is %s; entry %v", g.Status, entries[0])
		}
	}
	t.Logf("apply won %d, the sweep %d of %d", outcomes[true], outcomes[false], rounds)
}
