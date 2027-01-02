package tokens_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// confirming is a context with these lines confirmed, as the HTTP layer hands it on.
func (e *env) confirming(lines []string, err error) context.Context {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(ctx, lines)
	return ctx
}

// offer offers an agent of p with its confirmation.
func (e *env) offer(p core.Principal, a core.AgentID, c core.ConnectionChoice) core.AgentOffer {
	e.t.Helper()
	req := core.AgentOfferRequest{Choice: c}
	ctx := e.confirming(e.svc.AgentOfferStepUpDetails(e.ctx, p, a, req))
	o, err := e.svc.OfferAgent(ctx, p, a, req)
	if err != nil || o.Offer == nil || o.Code != nil {
		e.t.Fatalf("offer response: has offer %v, has key %v, %v", o.Offer != nil, o.Code != nil, err)
	}
	return *o.Offer
}

func (e *env) accept(o core.AgentOffer, name string) (core.AgentKeyCode, error) {
	e.t.Helper()
	req := core.AgentOfferAnswer{Offer: o.ID, Name: name}
	return e.svc.AcceptAgentOffer(e.confirming(e.svc.AgentAcceptStepUpDetails(e.ctx, e.admin(), o.Agent, req)), e.admin(), o.Agent, req)
}

// offered is an agent of ada, who is a member, with an access of its own, and what it was offered with.
type offered struct {
	ada   ids.UserID
	login core.AgentLogin
	key   *tokenstest.Key
	offer core.AgentOffer
	work  string
}

func (e *env) offeredAgent() offered {
	e.t.Helper()
	o := offered{ada: e.addUser("ada"), work: e.connection("work")}
	a, k := e.agent(e.web(o.ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(o.ada), a.ID, core.AgentLoginRequest{})
	if err != nil {
		e.t.Fatal(err)
	}
	o.login, o.key = l, k
	o.offer = e.offer(e.web(o.ada), a.ID, core.ConnectionChoice{Connections: []string{o.work}})
	return o
}

// The agent goes over with what its person offered and nothing else of theirs. What was begun with the key that they may have a copy of
// ends, what it has read and its age stay, and it goes on when they are gone.
func TestHandAnAgentOver(t *testing.T) {
	e := setup(t)
	ada := e.addUser("ada", store.RoleMember, store.RoleAdmin)
	work, mail := e.connection("work"), e.connection("mail", ada)
	a, k := e.agent(e.web(ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, core.AgentLoginRequest{TTL: 48 * time.Hour,
		Scopes: []string{core.ScopeOpsRead, core.ScopeCatalogRead, core.ScopeAdminPropose}, Connections: []string{work, mail}, May: map[string][]string{work: {"read"}}, Ops: []string{"gitlab.issue.*"}})
	if err != nil {
		t.Fatal(err)
	}
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	helper, hk := e.agent(p, "helper")
	lent := e.mustExchange(tok.AccessToken, helper, hk, exch{scope: "ops:read"})
	e.taint(l.Session, core.TaintHigh)
	e.usedBefore(p.Access, 5*time.Hour, 60)
	old := e.familyOf(p.Access)

	o := e.offer(e.web(ada), a.ID, core.ConnectionChoice{Connections: []string{work}, May: map[string][]string{work: {"read", "write"}}})
	if o.By != core.UserID(ada) || len(o.Given) != 1 || string(o.Given[0].ID) != work || slices.Contains(o.Scopes, core.ScopeAdminPropose) {
		t.Errorf("the offer: %+v", o)
	}
	if q := e.mustVerify(tok.AccessToken, k); q.Of() == core.OfWorkspace || q.Root() != core.PrincipalID(ada) {
		t.Fatalf("the offer alone changed it: %+v", q)
	}
	if d := e.signedInAs(e.web(ada), "nightly"); d.Offer == nil || d.Offer.ID != o.ID {
		t.Errorf("its person doesn't see the offer: %+v", d.Offer)
	}
	if list, err := e.svc.ListAgentOffers(e.ctx, e.admin()); err != nil || len(list) != 1 || list[0].ID != o.ID {
		t.Errorf("the offers: %+v, %v", list, err)
	}

	c, err := e.accept(o, "reports")
	if err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{"its token": second(e.verify(tok.AccessToken, k, "/v1")), "its helper": second(e.verify(lent.AccessToken, hk, "/v1"))} {
		if code(err) != problem.Unauthenticated {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := e.refreshAt(k, tok.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Errorf("a renewal with the old key: %v", err)
	}
	if _, err := e.bind(a.ID, k, c.Code); code(err) != problem.InvalidInput {
		t.Errorf("the old key bound again: %v", err)
	}
	next := tokenstest.NewES256()
	logins, err := e.bind(a.ID, next, c.Code)
	if err != nil || len(logins) != 1 {
		t.Fatalf("bound logins: %d, %v", len(logins), err)
	}
	e.exec(`UPDATE users SET status = 'left' WHERE id = $1`, string(ada))
	n := e.mustVerify(e.mustRefreshAt(next, logins[0].RefreshTokens["/v1"]).AccessToken, next)
	if n.Of() != core.OfWorkspace || n.Root() != core.PrincipalID(a.ID) || n.ID != n.Root() || len(n.Chain.IDs) != 1 || slices.Contains(n.Scopes, core.ScopeAdminPropose) {
		t.Errorf("%+v", n)
	}
	if may := n.Constraints.May; !slices.Equal(n.Constraints.Connections, []string{work}) || len(may) != 1 || !slices.Equal(may[work], []string{"read"}) || !slices.Equal(n.Constraints.Ops, []string{"gitlab.issue.*"}) {
		t.Errorf("the former limits stay beside the choice: %+v", n.Constraints)
	}
	if ws := e.workSession(n.Session); ws.Taint != string(core.TaintHigh) || ws.RootPrincipalID != string(a.ID) {
		t.Errorf("its session: %s of %s", ws.Taint, ws.RootPrincipalID)
	}
	if f := e.familyOf(n.Access); !f.CreatedAt.Equal(old.CreatedAt) || f.NotAfter == nil || !f.NotAfter.Equal(*old.NotAfter) {
		t.Errorf("made %s, ends %v; before %s, %v", f.CreatedAt, f.NotAfter, old.CreatedAt, old.NotAfter)
	}
	list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
	if err != nil || len(list) != 1 || list[0].Name != "reports" || list[0].Responsible != core.UserID(e.owner) || list[0].EveryShared ||
		len(list[0].Given) != 1 || string(list[0].Given[0].ID) != work || !slices.Equal(list[0].Given[0].May, []string{"read", "write"}) {
		t.Errorf("%+v, %v", list, err)
	}
	if offers, err := e.svc.ListAgentOffers(e.ctx, e.admin()); err != nil || len(offers) != 0 {
		t.Errorf("the offer stays: %+v, %v", offers, err)
	}
	if countEvents(e, "agent.offered") != 1 || countEvents(e, "agent.handed_over") != 1 {
		t.Error("the audit log misses the offer or the hand-over")
	}
	e.noLeaks()
}

// From then on its former person has nothing to say about it, and its bundles don't reach it.
func TestAHandedOverAgentIsNotItsPersons(t *testing.T) {
	e := setup(t)
	ada, work := e.addUser("ada"), e.connection("work")
	b := e.bundle(e.web(ada), "tools", work)
	a, k := e.agent(e.web(ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, followed(b))
	if err != nil {
		t.Fatal(err)
	}
	e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	c, err := e.accept(e.offer(e.web(ada), a.ID, core.ConnectionChoice{Connections: []string{work}}), "")
	if err != nil {
		t.Fatal(err)
	}
	next := tokenstest.NewES256()
	logins, err := e.bind(a.ID, next, c.Code)
	if err != nil || len(logins) != 1 || len(logins[0].Follows) != 0 || logins[0].Reach != core.ReachFixed || !slices.Equal(logins[0].Connections, []string{work}) {
		t.Fatalf("bound logins: %d, %v", len(logins), err)
	}
	p := e.web(ada)
	for what, err := range map[string]error{
		"a new key":     second(e.svc.ResetAgentKey(e.ctx, p, a.ID)),
		"its limits":    second(e.svc.AgentLimits(e.ctx, p, a.ID)),
		"another offer": second(e.svc.OfferAgent(e.ctx, p, a.ID, core.AgentOfferRequest{Choice: core.ConnectionChoice{EveryShared: true}})),
		"its end":       e.svc.RevokeSignedIn(e.ctx, p, core.PrincipalID(a.ID)),
	} {
		if code(err) != problem.NotFound {
			t.Errorf("%s: %v", what, err)
		}
	}
	if list, err := e.svc.ListSignedIn(e.ctx, p); err != nil || slices.ContainsFunc(list, func(d core.SignedInDevice) bool { return string(d.ID) == string(a.ID) }) {
		t.Errorf("it is listed as theirs: %v", err)
	}
	e.mustVerify(e.mustRefreshAt(next, logins[0].RefreshTokens["/v1"]).AccessToken, next)
}

// Only its person offers an agent, and only one that is theirs alone, with connections that they can use. A refusal leaves no offer.
func TestWhoOffersAnAgent(t *testing.T) {
	e := setup(t)
	ada := e.addUser("ada")
	work, mail, closed := e.connection("work"), e.connection("mail", ada), e.connection("closed")
	e.exec(`INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access) VALUES ($1, $2, $3, $4, 'read')`,
		string(e.wsp), ids.New(ids.PrefixMember), closed, string(e.owner))
	a, k := e.agent(e.web(ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	self := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	helper, _ := e.agent(self, "helper")
	unused, _ := e.agent(e.web(ada), "unused")
	some, every := core.ConnectionChoice{Connections: []string{work}}, core.ConnectionChoice{EveryShared: true}
	one := func(c ...string) core.ConnectionChoice { return core.ConnectionChoice{Connections: c} }
	for name, c := range map[string]struct {
		p    core.Principal
		a    core.AgentID
		c    core.ConnectionChoice
		req  core.AgentOfferRequest
		want problem.Code
	}{
		"an owner, for somebody else":          {p: e.admin(), a: a.ID, c: some, want: problem.NotFound},
		"the agent itself":                     {p: self, a: a.ID, c: some, want: problem.InsufficientScope},
		"a helper":                             {p: e.web(ada), a: helper.ID, c: some, want: problem.Conflict},
		"one without a login":                  {p: e.web(ada), a: unused.ID, c: some, want: problem.Conflict},
		"no choice":                            {p: e.web(ada), a: a.ID, want: problem.InvalidInput},
		"both choices":                         {p: e.web(ada), a: a.ID, c: core.ConnectionChoice{EveryShared: true, Connections: []string{work}}, want: problem.InvalidInput},
		"a personal connection":                {p: e.web(ada), a: a.ID, c: one(work, mail), want: problem.InvalidInput},
		"one that they can't use":              {p: e.web(ada), a: a.ID, c: one(closed), want: problem.InvalidInput},
		"one by its name":                      {p: e.web(ada), a: a.ID, c: one("work"), want: problem.InvalidInput},
		"a member who accepts it too":          {p: e.web(ada), a: a.ID, c: every, req: core.AgentOfferRequest{Accept: true}, want: problem.InsufficientScope},
		"a name, for somebody else to give it": {p: e.web(ada), a: a.ID, c: every, req: core.AgentOfferRequest{Name: "other"}, want: problem.InvalidInput},
	} {
		c.req.Choice = c.c
		if _, err := e.svc.OfferAgent(e.ctx, c.p, c.a, c.req); code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
		if _, err := e.svc.AgentOfferStepUpDetails(e.ctx, c.p, c.a, c.req); code(err) != c.want {
			t.Errorf("%s, asked what it would confirm: %v, want %s", name, err, c.want)
		}
	}
	if list, err := e.svc.ListAgentOffers(e.ctx, e.admin()); err != nil || len(list) != 0 {
		t.Errorf("a refusal left %+v, %v", list, err)
	}
	e.mustVerify(e.mustRefreshAt(k, e.mustLoginOf(ada, a.ID)).AccessToken, k)
}

func (e *env) mustLoginOf(user ids.UserID, a core.AgentID) string {
	e.t.Helper()
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(user), a, core.AgentLoginRequest{})
	if err != nil {
		e.t.Fatal(err)
	}
	return l.RefreshTokens["/v1"]
}

// An offer is an act of an active member for what it says. Once anything of that is over nobody accepts it, and the agent goes on as
// its person's.
func TestAnOfferThatIsOver(t *testing.T) {
	for name, over := range map[string]func(e *env, o offered) error{
		"taken back": func(e *env, o offered) error { return e.svc.WithdrawAgentOffer(e.ctx, e.web(o.ada), o.login.Agent.ID) },
		"declined": func(e *env, o offered) error {
			return e.svc.DeclineAgentOffer(e.ctx, e.admin(), o.login.Agent.ID, o.offer.ID)
		},
		"replaced": func(e *env, o offered) error {
			e.offer(e.web(o.ada), o.login.Agent.ID, core.ConnectionChoice{EveryShared: true})
			return nil
		},
		"run out": func(e *env, _ offered) error {
			e.exec(`UPDATE agent_offers SET expires_at = clock_timestamp() - interval '1 second'`)
			return nil
		},
		"its person disabled": func(e *env, o offered) error {
			e.exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, string(o.ada))
			return nil
		},
		"the agent ended": func(e *env, o offered) error {
			return e.svc.RevokeSignedIn(e.ctx, e.web(o.ada), core.PrincipalID(o.login.Agent.ID))
		},
		"its login ended": func(e *env, o offered) error {
			return e.svc.RevokeFamily(e.ctx, e.wsp, e.mustVerify(e.mustRefreshAt(o.key, o.login.RefreshTokens["/v1"]).AccessToken, o.key).Access, "test")
		},
		"its connection removed": func(e *env, o offered) error {
			e.exec(`UPDATE connections SET status = 'removed' WHERE id = $1`, o.work)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			o := e.offeredAgent()
			if err := over(e, o); err != nil {
				t.Fatal(err)
			}
			if c, err := e.svc.AcceptAgentOffer(e.ctx, e.admin(), o.login.Agent.ID, core.AgentOfferAnswer{Offer: o.offer.ID}); code(err) != problem.Conflict || c.Code != "" {
				t.Errorf("accepted: %v", err)
			}
			if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 0 {
				t.Errorf("%+v, %v", list, err)
			}
			if name != "its person disabled" && name != "the agent ended" && name != "its login ended" {
				e.mustVerify(e.mustRefreshAt(o.key, o.login.RefreshTokens["/v1"]).AccessToken, o.key)
			}
		})
	}
}

// Whoever accepts has read a statement and holds a right. Both have to hold still when the agent goes over, and its person has to be a
// member: who loses that while it waits gets nothing through.
func TestAcceptingWaitsForWhatChanges(t *testing.T) {
	for name, c := range map[string]struct {
		sql  string
		who  func(o offered, admin ids.UserID) string
		want problem.Code
	}{
		"its person leaves": {`UPDATE users SET status = 'left' WHERE id = $1`, func(o offered, _ ids.UserID) string { return string(o.ada) }, problem.Conflict},
		"who accepts is demoted": {`WITH u AS (SELECT id FROM users WHERE id = $1 FOR UPDATE) DELETE FROM role_bindings b USING u WHERE b.user_id = u.id`,
			func(_ offered, admin ids.UserID) string { return string(admin) }, problem.InsufficientScope},
		"the connection is renamed": {`UPDATE connections SET label = 'other' WHERE id = $1`, func(o offered, _ ids.UserID) string { return o.work }, problem.Conflict},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			o := e.offeredAgent()
			bob := e.addUser("bob", store.RoleAdmin)
			p := e.web(bob)
			p.Scopes = []string{core.ScopeAdminUsers, core.ScopeAdminConnections}
			req := core.AgentOfferAnswer{Offer: o.offer.ID}
			ctx := e.confirming(e.svc.AgentAcceptStepUpDetails(e.ctx, p, o.login.Agent.ID, req))
			tx := storetest.Uncommitted(t, e.db, c.sql, c.who(o, bob))
			done := make(chan error, 1)
			go func() { done <- second(e.svc.AcceptAgentOffer(ctx, p, o.login.Agent.ID, req)) }()
			if !storetest.Open(t, e.db.AppDSN).WaitBlocked(e.ctx) {
				t.Fatal("it waits for nothing")
			}
			tx.Commit()
			if err := <-done; code(err) != c.want {
				t.Errorf("%v, want %s", err, c.want)
			}
			if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 0 {
				t.Errorf("it went over: %+v, %v", list, err)
			}
		})
	}
}

// An owner does both for an agent of their own in one step, and it says so. The name has to be free among the workspace's agents.
func TestHandOverAnAgentOfOnesOwn(t *testing.T) {
	told := 0
	e := setupDeps(t, func(d *tokens.Deps) { d.CatalogChanged = func() { told++ } })
	work := e.connection("work")
	if _, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true}); err != nil {
		t.Fatal(err)
	}
	a, k := e.agent(e.web(e.owner), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	req := core.AgentOfferRequest{Choice: core.ConnectionChoice{Connections: []string{work}}, Accept: true}
	if _, err := e.svc.OfferAgent(e.ctx, e.admin(), a.ID, req); code(err) != problem.Conflict || told != 0 {
		t.Errorf("a name that is taken: %v", err)
	}
	e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	if list, err := e.svc.ListAgentOffers(e.ctx, e.admin()); err != nil || len(list) != 0 {
		t.Errorf("the refusal left an offer: %+v, %v", list, err)
	}
	req.Name = "weekly"
	lines, err := e.svc.AgentOfferStepUpDetails(e.ctx, e.admin(), a.ID, req)
	if text := strings.Join(lines, "\n"); err != nil || !strings.Contains(text, "from now on weekly") || !strings.Contains(text, "Stops at once") {
		t.Errorf("%q, %v", lines, err)
	}
	o, err := e.svc.OfferAgent(e.confirming(lines, err), e.admin(), a.ID, req)
	if err != nil || o.Code == nil || o.Offer != nil || told != 1 {
		t.Fatalf("offer response: has offer %v, has key %v, %v, told %d", o.Offer != nil, o.Code != nil, err, told)
	}
	if _, err := e.bind(a.ID, tokenstest.NewES256(), o.Code.Code); err != nil {
		t.Error(err)
	}
}

// Its watches on shared connections wait under the new root, and those on a personal connection and of its helpers go. A source that no
// watch feeds any more is given back to the brokers, and one that a watch of the person feeds stays.
func TestTheWatchesOfAHandedOverAgent(t *testing.T) {
	e := setup(t)
	o := e.offeredAgent()
	storetest.WatchSources(t, e.db, string(e.wsp), string(o.ada))
	mail := e.connection("mail", o.ada)
	e.exec(`INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref, next_position, delivered_through, acked_through)
		VALUES ($1, 'sub_agent', $2, $3, '\x00', 'k', 9, 5, 4)`, string(e.wsp), string(o.ada), string(o.login.Agent.ID))
	p := e.mustVerify(e.mustRefreshAt(o.key, o.login.RefreshTokens["/v1"]).AccessToken, o.key)
	helper, _ := e.agent(p, "helper")
	below := p
	below.ID, below.Chain.IDs = core.PrincipalID(helper.ID), append(slices.Clone(p.Chain.IDs), core.PrincipalID(helper.ID))
	watch := func(id, con, source, sub string, p core.Principal) {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		e.exec(`INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s, owner_principal_id, chain,
			root_principal_id, client, principal) SELECT $1, $2, $3, 'k', '{}', '{e}', $4, $5, 60, $6, ARRAY[$7, $6], $7, $6, $8::text::jsonb`,
			string(e.wsp), id, con, sub, source, string(p.ID), string(o.ada), string(raw))
	}
	watch("wat_shared", "con_a", "src_a", "sub_agent", p)
	watch("wat_both", "con_a", "src_failing", "sub_agent", p)
	watch("wat_personal", mail, "src_over", "sub_agent", p)
	watch("wat_helper", "con_a", "src_a", "sub_agent", below)
	watch("wat_person", "con_a", "src_failing", "sub_a", e.web(o.ada))
	if _, err := e.accept(o.offer, ""); err != nil {
		t.Fatal(err)
	}
	is := func(what, sql string, args ...any) {
		t.Helper()
		if err := storetest.Exec(t, e.db, `DO $$ BEGIN IF NOT (`+sql+`) THEN RAISE EXCEPTION 'no'; END IF; END $$`, args...); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	agent := string(o.login.Agent.ID)
	is("the watches that stay", `(SELECT string_agg(id || ' ' || status, ', ' ORDER BY id) FROM watches) = 'wat_both paused, wat_person active, wat_shared paused'`)
	is("theirs wait for the new root", `NOT EXISTS (SELECT 1 FROM watches WHERE id IN ('wat_both', 'wat_shared') AND (root_principal_id <> '`+agent+
		`' OR paused_reason <> 'reset' OR principal->'chain'->'ids' <> '["`+agent+`"]'))`)
	is("the sources", `(SELECT string_agg(id || ' ' || status || ' ' || sync, ', ' ORDER BY id) FROM sources) =
		'src_a removed remove, src_failing failing propose, src_over removed remove'`)
	is("its queue", `EXISTS (SELECT 1 FROM subscriptions WHERE id = 'sub_agent' AND root_principal_id = '`+agent+`' AND delivered_through = 8 AND acked_through = 8)`)
	is("the person's queue", `EXISTS (SELECT 1 FROM subscriptions WHERE id = 'sub_a' AND root_principal_id = '`+string(o.ada)+`')`)
}

// An owner or admin names another person to ask, who is an active member and gets no right by it.
func TestWhoIsResponsibleForAWorkspaceAgent(t *testing.T) {
	e := setup(t)
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	ada, gone := e.addUser("ada"), e.addUser("gone")
	personal, _ := e.agent(e.web(ada), "personal")
	if _, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), personal.ID, core.UserID(e.owner)); code(err) != problem.NotFound {
		t.Fatalf("an admin reassigned somebody's own agent: %v", err)
	}
	e.exec(`UPDATE users SET status = 'left' WHERE id = $1`, string(gone))
	if a, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(ada)); err != nil || a.Responsible != core.UserID(ada) {
		t.Errorf("%+v, %v", a, err)
	}
	if _, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(gone)); code(err) != problem.InvalidInput {
		t.Errorf("somebody who left: %v", err)
	}
	if _, err := e.svc.SetAgentResponsible(e.ctx, e.web(ada), l.Agent.ID, core.UserID(ada)); code(err) != problem.InsufficientScope {
		t.Errorf("who is responsible has a right: %v", err)
	}
}

// Whom a change names and whom it replaces are both told for 7 days, and nobody else is: no agent, no bystander, and not the admin who
// passed their own agent on. Naming the same person again tells nobody anew and writes no audit entry.
func TestWhoIsAskedAboutAnAgentIsTold(t *testing.T) {
	e := setup(t)
	l, key, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	ada, bo, cy := e.addUser("ada"), e.addUser("bo"), e.addUser("cy")
	name := func(u ids.UserID) core.WorkspaceAgent {
		t.Helper()
		a, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(u))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	told := func(p core.Principal) string {
		t.Helper()
		list, err := e.svc.AskedAbout(e.ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range list {
			out = append(out, fmt.Sprintf("%s recent=%v instead=%s", a.Name, !a.ChangedAt.IsZero(), a.Instead))
		}
		return strings.Join(out, "; ")
	}
	expect := func(step string, want map[ids.UserID]string) {
		t.Helper()
		for _, u := range []ids.UserID{e.owner, ada, bo, cy} {
			if got := told(e.web(u)); got != want[u] {
				t.Errorf("%s: %s is told %q, want %q", step, u, got, want[u])
			}
		}
	}
	const now, always = "nightly recent=true instead=", "nightly recent=false instead="
	expect("made", map[ids.UserID]string{e.owner: always})
	name(ada)
	expect("the admin passed it on", map[ids.UserID]string{ada: now})
	if a := name(bo); a.ResponsibleName != "bo" || a.ResponsibleInactive {
		t.Errorf("shown as %q, inactive %v", a.ResponsibleName, a.ResponsibleInactive)
	}
	expect("changed", map[ids.UserID]string{ada: "nightly recent=true instead=bo", bo: now})
	if got := told(e.mustVerify(e.mustRefreshAt(key, l.RefreshTokens["/v1"]).AccessToken, key)); got != "" {
		t.Errorf("the agent is told %q", got)
	}
	helper, app := e.web(bo), e.web(bo) // an agent and an app of the person who is asked act for them, and aren't told either
	helper.Kind, helper.ID = ids.KindAgent, core.PrincipalID(ids.New(ids.PrefixAgent))
	helper.Chain.IDs = append(helper.Chain.IDs, helper.ID)
	app.App = ids.New(ids.PrefixApp)
	if got := told(helper) + told(app); got != "" {
		t.Errorf("an agent or an app of the person is told %q", got)
	}
	e.exec(`UPDATE agents SET responsible_since = now() - interval '8 days', responsible_was = jsonb_build_object($2::text, now() - interval '8 days') WHERE id = $1`,
		string(l.Agent.ID), string(ada))
	entries := countEvents(e, "agent.responsible_set")
	name(bo)
	expect("a week later, and the same again", map[ids.UserID]string{bo: always})
	if n := countEvents(e, "agent.responsible_set"); n != entries || n != 2 {
		t.Errorf("%d entries after naming the same person again, %d before", n, entries)
	}
	for _, status := range []string{"disabled", "left"} {
		e.exec(`UPDATE users SET status = $2 WHERE id = $1`, string(bo), status)
		list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
		if err != nil || len(list) != 1 || !list[0].ResponsibleInactive || list[0].Responsible != core.UserID(bo) || list[0].ResponsibleName != "bo" {
			t.Errorf("%s: %+v, %v", status, list, err)
		}
	}
	e.exec(`UPDATE users SET status = 'active' WHERE id = $1`, string(bo))
	e.exec(`UPDATE agents SET status = 'revoked' WHERE id = $1`, string(l.Agent.ID))
	expect("the agent ended", nil)
}

// Two changes in a row tell everybody who was replaced, also when the admin stood in between, and with the time of their own
// replacement.
func TestEverybodyReplacedAsTheOneToAskIsTold(t *testing.T) {
	e := setup(t)
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	ada, bo, cy := e.addUser("ada"), e.addUser("bo"), e.addUser("cy")
	told := func(u ids.UserID) core.AskedAbout {
		t.Helper()
		list, err := e.svc.AskedAbout(e.ctx, e.web(u))
		if err != nil || len(list) > 1 {
			t.Fatalf("%+v, %v", list, err)
		}
		if len(list) == 0 {
			return core.AskedAbout{}
		}
		return list[0]
	}
	var first time.Time
	for i, u := range []ids.UserID{ada, bo, cy, e.owner, bo} {
		if _, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(u)); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			first = told(ada).ChangedAt
		}
	}
	if a := told(ada); a.Instead != "bo" || first.IsZero() || !a.ChangedAt.Equal(first) {
		t.Errorf("who was replaced four changes ago: %+v, first told of %v", a, first)
	}
	if c := told(cy); c.Instead != "bo" || !c.ChangedAt.After(first) {
		t.Errorf("who was replaced by the admin: %+v", c)
	}
	if b := told(bo); b.Instead != "" || b.ChangedAt.IsZero() {
		t.Errorf("who was named again: %+v", b)
	}
	if a := told(e.owner); a.Name != "" {
		t.Errorf("the admin who made the changes: %+v", a)
	}
}

// A change that meets another one at the same time is in the audit log with the person whom it really replaced.
func TestTwoChangesOfTheOneToAskAtOnce(t *testing.T) {
	e := setup(t)
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	ada, bo := e.addUser("ada"), e.addUser("bo")
	if _, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(ada)); err != nil {
		t.Fatal(err)
	}
	other := storetest.Uncommitted(t, e.db, `UPDATE agents SET responsible = $2 WHERE id = $1`, string(l.Agent.ID), string(bo))
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.SetAgentResponsible(e.ctx, e.admin(), l.Agent.ID, core.UserID(ada))
		done <- err
	}()
	if !storetest.Open(t, e.db.AppDSN).WaitBlocked(e.ctx) {
		t.Fatal("the second change didn't wait for the first")
	}
	other.Commit()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var last map[string]any
	for _, a := range e.audit.Entries() {
		if a.Event == "agent.responsible_set" {
			last = a.Fields
		}
	}
	if countEvents(e, "agent.responsible_set") != 2 || last["responsible"] != string(ada) || last["responsible_before"] != string(bo) {
		t.Errorf("%d entries, the last %+v", countEvents(e, "agent.responsible_set"), last)
	}
}

// A login that followed its person's bundles lends from the workspace's offered connections without naming them again.
func TestAHandedOverBundleFollowerCanLend(t *testing.T) {
	e := setup(t)
	ada := e.addUser("ada")
	work, offered, outside := e.connection("work"), e.connection("offered"), e.connection("outside")
	b := e.bundle(e.web(ada), "tools", work)
	a, key := e.agent(e.web(ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, followed(b))
	if err != nil {
		t.Fatal(err)
	}
	e.mustRefreshAt(key, l.RefreshTokens["/v1"])
	c, err := e.accept(e.offer(e.web(ada), a.ID, core.ConnectionChoice{Connections: []string{work, offered},
		May: map[string][]string{offered: {"read"}}}), "")
	if err != nil {
		t.Fatal(err)
	}
	next := tokenstest.NewES256()
	logins, err := e.bind(a.ID, next, c.Code)
	if err != nil || len(logins) != 1 || len(logins[0].Follows) != 0 {
		t.Fatalf("new login: %d, %v", len(logins), err)
	}
	if err := e.svc.DeleteBundle(e.ctx, e.web(ada), b.ID, core.ShownFollowers{}); err != nil {
		t.Fatalf("the former bundle still has the agent as a follower: %v", err)
	}
	r := e.mustRefreshAt(next, logins[0].RefreshTokens["/v1"])
	p := e.mustVerify(r.AccessToken, next)
	helper, hk := e.agent(p, "helper")
	lent := e.mustExchange(r.AccessToken, helper, hk, exch{scope: core.ScopeOpsRead})
	child := e.mustVerify(lent.AccessToken, hk)
	if child.Root() != core.PrincipalID(a.ID) || child.ID != core.PrincipalID(helper.ID) ||
		!slices.Equal(child.Constraints.May[offered], []string{"read"}) {
		t.Fatalf("the helper lost its workspace root or limits: %+v", child.Constraints)
	}
	// A later grant to the workspace root doesn't widen what this login lent already.
	if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), a.ID, core.ConnectionChoice{EveryShared: true}, true); err != nil {
		t.Fatal(err)
	}
	child = e.mustVerify(lent.AccessToken, hk)
	if len(child.Constraints.Connections) != 2 || !tokens.ConnectionAllowed(child.Constraints, core.ConnectionID(work)) ||
		!tokens.ConnectionAllowed(child.Constraints, core.ConnectionID(offered)) {
		t.Fatal("the helper didn't retain the offer as its own selection")
	}
	if !slices.Equal(child.Constraints.May[offered], []string{"read"}) {
		t.Fatal("the helper's delegated action limit disappeared")
	}
	m := team.NewMembership(e.st)
	for con, want := range map[string]bool{work: true, offered: true, outside: false} {
		visible, err := m.Visible(e.ctx, child, core.ConnectionID(con))
		if err != nil || (visible && tokens.ConnectionAllowed(child.Constraints, core.ConnectionID(con))) != want {
			t.Errorf("helper visibility: %v, %v, want %v", visible, err, want)
		}
	}
}

// A handover cannot restore the scopes that the person's current roles already took away.
func TestHandOverKeepsThePersonsCurrentScopeBound(t *testing.T) {
	e := setup(t)
	o := e.offeredAgent()
	req := core.AgentOfferAnswer{Offer: o.offer.ID}
	ctx := e.confirming(e.svc.AgentAcceptStepUpDetails(e.ctx, e.admin(), o.offer.Agent, req))
	e.exec(`DELETE FROM role_bindings WHERE user_id = $1`, string(o.ada))
	if _, err := e.svc.AcceptAgentOffer(ctx, e.admin(), o.offer.Agent, req); code(err) != problem.Conflict {
		t.Fatalf("a handover restored the former person's lost rights: %v", err)
	}
}

// A person learns about incompatible action limits before an offer can be published.
func TestHandOverWithActionLimitsNeedsNamedConnections(t *testing.T) {
	e := setup(t)
	ada := e.addUser("ada")
	work := e.connection("work")
	a, key := e.agent(e.web(ada), "nightly")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, core.AgentLoginRequest{Connections: []string{work}, May: map[string][]string{work: {"read"}}})
	if err != nil {
		t.Fatal(err)
	}
	old := e.mustRefreshAt(key, l.RefreshTokens["/v1"])
	req := core.AgentOfferRequest{Choice: core.ConnectionChoice{EveryShared: true}}
	if _, err := e.svc.AgentOfferStepUpDetails(e.ctx, e.web(ada), a.ID, req); code(err) != problem.Conflict {
		t.Fatalf("preview allowed every shared connection: %v", err)
	}
	if _, err := e.svc.OfferAgent(e.ctx, e.web(ada), a.ID, req); code(err) != problem.Conflict {
		t.Fatalf("published an incompatible offer: %v", err)
	}
	list, err := e.svc.ListAgentOffers(e.ctx, e.admin())
	if err != nil || len(list) != 0 {
		t.Fatal("an invalid offer was published")
	}
	if !e.signedInAs(e.web(ada), "nightly").HandoverNamedConnections {
		t.Error("the person's page cannot explain the required choice")
	}
	req.Choice = core.ConnectionChoice{Connections: []string{work}}
	lines, err := e.svc.AgentOfferStepUpDetails(e.ctx, e.web(ada), a.ID, req)
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "name shared connections") {
		t.Fatalf("named preview didn't explain the limits: %v", err)
	}
	o := e.offer(e.web(ada), a.ID, req.Choice)
	if !o.RequiresNamedConnections {
		t.Error("the offer hides its action limits")
	}
	if p := e.mustVerify(old.AccessToken, key); p.Root() != core.PrincipalID(ada) {
		t.Fatal("a refused handover stopped its personal access")
	}
}

// Limits can change while an offer waits; acceptance must still refuse an incompatible choice.
func TestHandOverRechecksActionLimitsAtAcceptance(t *testing.T) {
	e := setup(t)
	o := e.offeredAgent()
	every := e.offer(e.web(o.ada), o.offer.Agent, core.ConnectionChoice{EveryShared: true})
	req := core.AgentOfferAnswer{Offer: every.ID}
	ctx := e.confirming(e.svc.AgentAcceptStepUpDetails(e.ctx, e.admin(), every.Agent, req))
	old := e.mustRefreshAt(o.key, o.login.RefreshTokens["/v1"])
	p := e.mustVerify(old.AccessToken, o.key)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{o.work}, May: map[string][]string{o.work: {"read"}}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AcceptAgentOffer(ctx, e.admin(), every.Agent, req); code(err) != problem.Conflict {
		t.Fatalf("accepted incompatible limits added meanwhile: %v", err)
	}
	if p := e.mustVerify(old.AccessToken, o.key); p.Root() != core.PrincipalID(o.ada) {
		t.Fatal("a refused handover changed its owner")
	}
}

// A closed login's action limits do not force a named choice for the healthy access that will actually move.
func TestHandOverIgnoresEndedActionLimits(t *testing.T) {
	e := setup(t)
	ada := e.addUser("ada")
	work := e.connection("work")
	a, _ := e.agent(e.web(ada), "nightly")
	limited, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, core.AgentLoginRequest{Connections: []string{work}, May: map[string][]string{work: {"read"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CloseSession(e.ctx, e.web(ada), limited.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(ada), a.ID, core.AgentLoginRequest{}); err != nil {
		t.Fatal(err)
	}
	if e.signedInAs(e.web(ada), "nightly").HandoverNamedConnections {
		t.Fatal("the page treats a stopped login as access that will move")
	}
	o := e.offer(e.web(ada), a.ID, core.ConnectionChoice{EveryShared: true})
	if o.RequiresNamedConnections {
		t.Fatal("the offer includes the stopped login's action limits")
	}
}
