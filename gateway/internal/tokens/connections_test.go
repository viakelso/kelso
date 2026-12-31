package tokens_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// connection adds an active connection and returns its id: a shared one, or owner's personal one.
func (e *env) connection(label string, owner ...ids.UserID) string {
	e.t.Helper()
	by := ""
	if len(owner) > 0 {
		by = string(owner[0])
	}
	return storetest.AddConnection(e.t, e.db, string(e.wsp), label, by)
}

func named(refs ...string) string {
	return `{"connections":["` + strings.Join(refs, `","`) + `"]}`
}

// A login keeps the ids of the connections it was given, by whatever name: it goes on after a rename, and a connection that
// takes one of the names later doesn't fall under it.
func TestLoginKeepsConnectionIDs(t *testing.T) {
	e := setup(t)
	work, mail := e.connection("work"), e.connection("mail", e.owner)
	both := slices.Sorted(slices.Values([]string{work, mail}))
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: named("work", mail, work)})
	if got := e.mustVerify(child.AccessToken, ak).Constraints.Connections; !slices.Equal(got, both) {
		t.Fatalf("the token holds %v, want %v", got, both)
	}
	bot, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{TTL: time.Hour, Connections: []string{"mail", work}})
	if err != nil || !slices.Equal(l.Connections, both) {
		t.Fatalf("the login holds %v, want %v: %v", l.Connections, both, err)
	}
	// The entry of each new login names them. The fake log keeps those of a transaction that was tried again too, so only the
	// issued logins count: the exchanged one and the two of the agent's session.
	audited := 0
	for _, a := range e.audit.Entries() {
		if a.Event != "token.family_created" {
			continue
		}
		if s, _ := a.Fields["session"].(string); s != string(l.Session) && a.Fields["family"] != string(e.mustVerify(child.AccessToken, ak).Family) {
			continue
		}
		if ids, _ := a.Fields["connections"].([]string); !slices.Equal(ids, both) {
			t.Fatalf("the entry of a login names %v, want %v", ids, both)
		}
		audited++
	}
	if audited != 3 {
		t.Fatalf("%d entries of the new logins, want 3", audited)
	}
	storetest.RelabelConnection(t, e.db, work, "office")
	later := e.connection("work")
	p := e.mustVerify(child.AccessToken, ak)
	if !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(work)) || tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(later)) {
		t.Fatalf("after the rename: %v", p.Constraints.Connections)
	}
	// The list of logins says what they are called now.
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range list {
		if d.Kind != "agent" {
			continue
		}
		seen++
		if !slices.Equal(d.Connections, both) || !maps.Equal(d.ConnectionLabels, map[string]string{work: "office", mail: "mail"}) {
			t.Fatalf("%s: %v %v", d.Name, d.Connections, d.ConnectionLabels)
		}
	}
	if seen != 2 {
		t.Fatalf("%d agents listed", seen)
	}
}

// A name nobody can place is refused, not stored: it would count as soon as a connection took it. So are another person's
// connection, a removed one, an empty list and one that is too long, and no login is left behind.
func TestLoginRefusesConnectionsItCannotPlace(t *testing.T) {
	e := setup(t)
	bob := e.addUser("bob")
	work := e.connection("work")
	theirs, gone := e.connection("notes", bob), e.connection("old")
	storetest.RemoveConnection(t, e.db, gone)
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("c%d", i)
	}
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	bot, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	unknown := "connections: entry 2 names no connection you can use"
	for name, x := range map[string]struct {
		refs []string
		want string
	}{
		"unknown":           {[]string{work, "worl"}, unknown},
		"another's":         {[]string{work, "notes"}, unknown},
		"another's, by id":  {[]string{work, theirs}, unknown},
		"removed":           {[]string{work, "old"}, unknown},
		"removed, by id":    {[]string{work, gone}, unknown},
		"none":              {[]string{}, "connections: name at least one, or leave the list out for every connection"},
		"more than a login": {many, "connections: 65 named, a login can have at most 64"},
	} {
		_, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{TTL: time.Hour, Connections: x.refs})
		if code(err) != problem.InvalidInput || !strings.Contains(err.Error(), x.want) {
			t.Errorf("login, %s: %v", name, err)
		}
		cons := `{"connections":[]}`
		if len(x.refs) > 0 {
			cons = named(x.refs...)
		}
		if _, err := e.exchange(dev.AccessToken, a, ak, exch{constraints: cons}); oauthCode(err) != "invalid_request" || !strings.Contains(err.Error(), x.want) {
			t.Errorf("exchange, %s: %v", name, err)
		}
	}
	// To a limited token a connection outside its list looks like one that isn't there.
	e.connection("private")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: named("work")})
	g, gk := e.agent(e.mustVerify(child.AccessToken, ak), "g")
	_, outside := e.exchange(child.AccessToken, g, gk, exch{constraints: named("private")})
	_, missing := e.exchange(child.AccessToken, g, gk, exch{constraints: named("nothing")})
	if outside == nil || missing == nil || outside.Error() != missing.Error() {
		t.Errorf("a limited token learns which names exist: %v; %v", outside, missing)
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d.Name == "bot" || d.Name == "g" {
			t.Errorf("%s has a login after a refusal: %+v", d.Name, d)
		}
	}
}

// A login whose list lost all its entries does nothing, and is listed as one that reaches no connection.
func TestLoginThatReachesNothing(t *testing.T) {
	e := setup(t)
	e.connection("work")
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: named("work")})
	fam := e.mustVerify(child.AccessToken, ak).Family
	storetest.LimitFamily(t, e.db, string(fam), "!none")
	if _, err := e.verify(child.AccessToken, ak, "/v1"); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("a login that reaches nothing: %v", err)
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(d core.SignedInDevice) bool { return d.Name == "a" })
	if i < 0 || list[i].Connections == nil || len(list[i].Connections) != 0 {
		t.Fatalf("listed as %+v", list)
	}
}

// A shared connection with members doesn't exist for anybody else: a login can't be limited to it, with the words for a
// name that isn't there, and who loses it reads no new name of it. The login keeps the id, so it works on if they get it
// back.
func TestLoginSeesOnlySharedConnectionsOfTheUser(t *testing.T) {
	e := setup(t)
	bob, carol := e.addUser("bob"), e.addUser("carol")
	work, hidden := e.connection("work"), e.connection("payroll")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), hidden, string(carol), "")
	bot, err := e.svc.CreateAgent(e.ctx, e.web(bob), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	login := func(refs ...string) error {
		_, err := e.svc.CreateAgentLogin(e.ctx, e.web(bob), bot.ID, core.AgentLoginRequest{TTL: time.Hour, Connections: refs})
		return err
	}
	missing := login(work, "nothing")
	if code(missing) != problem.InvalidInput {
		t.Fatalf("an unknown name: %v", missing)
	}
	for _, ref := range []string{"payroll", hidden} {
		if err := login(work, ref); err == nil || err.Error() != missing.Error() {
			t.Errorf("%s: %v, an unknown name: %v", ref, err, missing)
		}
	}
	if err := login("work"); err != nil {
		t.Fatal(err)
	}
	labels := func() map[string]string {
		t.Helper()
		list, err := e.svc.ListSignedIn(e.ctx, e.web(bob))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(list, func(d core.SignedInDevice) bool { return d.Name == "bot" })
		if i < 0 || !slices.Equal(list[i].Connections, []string{work}) {
			t.Fatalf("listed as %+v", list)
		}
		return list[i].ConnectionLabels
	}
	if got := labels(); got[work] != "work" {
		t.Fatalf("labels %v", got)
	}
	storetest.AddConnectionMember(t, e.db, string(e.wsp), work, string(carol), "")
	storetest.RelabelConnection(t, e.db, work, "acquisition")
	if got := labels(); len(got) != 0 {
		t.Fatalf("a name of a connection bob can't use any more: %v", got)
	}
	storetest.AddConnectionMember(t, e.db, string(e.wsp), work, "", "member")
	if got := labels(); got[work] != "acquisition" {
		t.Fatalf("labels of a connection bob has back by a role: %v", got)
	}
}
