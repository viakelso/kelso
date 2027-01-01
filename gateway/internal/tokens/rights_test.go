package tokens_test

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func sameRights(a, b map[string][]string) bool { return maps.EqualFunc(a, b, slices.Equal) }

// A login says by id or name what may be done on a connection, keeps the ids, and shows them in its answer, in both lists of
// logins and in the log. A login exchanged from it does no more there.
func TestALoginsRightsOnAConnection(t *testing.T) {
	e := setup(t)
	work, mail := e.connection("work"), e.connection("mail", e.owner)
	want := map[string][]string{work: {"read"}}
	bot, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{Connections: []string{"work", mail}, May: map[string][]string{work: {"read", "read"}}})
	if err != nil || !sameRights(l.May, want) {
		t.Fatalf("the login may do %v, want %v: %v", l.May, want, err)
	}
	dev, _, dp := e.device("ops:read ops:write")
	a, ak := e.agent(dp, "a")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["work","` + mail + `"],"may":{"work":["read"]}}`})
	if got := e.mustVerify(child.AccessToken, ak).Constraints.May; !sameRights(got, want) {
		t.Fatalf("the token may do %v, want %v", got, want)
	}

	audited := 0
	for _, x := range e.audit.Entries() {
		if may, ok := x.Fields["may"].(map[string][]string); ok && sameRights(may, want) {
			audited++
		}
	}
	if audited < 4 { // the login, its two families and the exchanged one
		t.Errorf("%d entries say what the logins may do", audited)
	}
	devices, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range devices {
		if d.Kind != "agent" {
			if d.May != nil {
				t.Errorf("%s: %v", d.Name, d.May)
			}
			continue
		}
		if seen++; !sameRights(d.May, want) {
			t.Errorf("%s may do %v, want %v", d.Name, d.May, want)
		}
	}
	if seen != 2 {
		t.Errorf("%d agents listed", seen)
	}
	families, _, err := e.svc.ListFamilies(e.ctx, e.web(e.owner), core.TokenPage{})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(slices.DeleteFunc(families, func(f core.TokenFamily) bool { return !sameRights(f.Constraints.May, want) })); n != 3 {
		t.Errorf("%d token families show it, want 3", n)
	}

	// A second login of the same agent without the limit: together they may do everything there.
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{Connections: []string{"work"}}); err != nil {
		t.Fatal(err)
	}
	if devices, err = e.svc.ListSignedIn(e.ctx, e.web(e.owner)); err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.ID == core.PrincipalID(bot.ID) && d.May != nil {
			t.Errorf("both logins together may do %v", d.May)
		}
	}
}

// A login whose stored limits this gateway can't read is refused at every use. Both lists say so and show the others as they are;
// neither shows it, or what was lent from it, as a login without a limit. It can still be taken away.
func TestALoginWithUnreadableLimitsIsListedAsRefused(t *testing.T) {
	e := setup(t)
	work := e.connection("work")
	dev, dk, dp := e.device("ops:read ops:write")
	a, ak := e.agent(dp, "lent")
	lent := e.mustExchange(dev.AccessToken, a, ak, exch{})
	_, _, other := e.device("ops:read")
	store := func(entries string) {
		t.Helper()
		if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET reach = 'fixed', constraints = '{"connections":[`+entries+`],"ops":null,"ip_allow":null}' WHERE id = '`+string(dp.Family)+`'`); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range tokens.UnreadableEntries {
		store(bad)
		for who, use := range map[string]error{
			"it":                    func() error { _, err := e.verify(dev.AccessToken, dk, "/v1"); return err }(),
			"what was lent from it": func() error { _, err := e.verify(lent.AccessToken, ak, "/v1"); return err }(),
		} {
			if use == nil {
				t.Errorf("%s: %s is let in", bad, who)
			}
		}
		devices, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
		if err != nil || len(devices) != 3 {
			t.Fatalf("%s: %d logins listed, want 3: %v", bad, len(devices), err)
		}
		for _, d := range devices {
			refused := d.ID != other.ID
			if d.LimitsUnreadable != refused || refused && (d.Connections == nil || len(d.Connections) != 0 || d.May != nil || d.Reach != core.ReachFixed) || !refused && d.Connections != nil {
				t.Errorf("%s: %s %s is listed as unreadable %v, reaching %v, %v", bad, d.Kind, d.ID, d.LimitsUnreadable, d.Connections, d.May)
			}
		}
		families, _, err := e.svc.ListFamilies(e.ctx, e.web(e.owner), core.TokenPage{})
		if err != nil || len(families) != 3 {
			t.Fatalf("%s: %d families listed, want 3: %v", bad, len(families), err)
		}
		for _, f := range families {
			if its := f.ID == dp.Family; f.LimitsUnreadable != its || its && len(f.Constraints.Connections) == 0 {
				t.Errorf("%s: family %s is listed as unreadable %v, with %+v", bad, f.ID, f.LimitsUnreadable, f.Constraints)
			}
		}
	}

	// A second login of the same agent that can be read: the entry shows what that one reaches, and still says that one is refused.
	bot, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{Connections: []string{"work"}, Resources: []string{"api"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET constraints = '{"connections":[7]}' WHERE id = (SELECT min(id) FROM token_families WHERE principal_id = '`+string(bot.ID)+`')`); err != nil {
		t.Fatal(err)
	}
	devices, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(devices, func(d core.SignedInDevice) bool { return d.ID == core.PrincipalID(bot.ID) }); i < 0 || !devices[i].LimitsUnreadable ||
		!slices.Equal(devices[i].Connections, []string{work}) {
		t.Errorf("an agent with one login of two: %+v", devices)
	}

	if err := e.svc.RevokeSignedIn(e.ctx, e.web(e.owner), dp.ID); err != nil {
		t.Errorf("it can't be taken away: %v", err)
	}
}

// What can't be meant is refused with its reason, and no login comes of it.
func TestRightsThatAreRefused(t *testing.T) {
	e := setup(t)
	work := e.connection("work")
	e.connection("mail", e.owner)
	bot, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	dev, _, dp := e.device("ops:read ops:write")
	a, ak := e.agent(dp, "a")
	for name, c := range map[string]struct{ connections, may, want string }{
		"without a list":          {``, `{"work":["read"]}`, "may: name the connections in connections too"},
		"outside the list":        {`["work"]`, `{"mail":["read"]}`, "may: it names a connection that connections doesn't"},
		"twice, by name and id":   {`["work"]`, `{"work":["read"],"` + work + `":["read"]}`, "may: it names a connection twice"},
		"nothing":                 {`["work"]`, `{"work":[]}`, "may: name at least one category"},
		"a category nobody knows": {`["work"]`, `{"work":["read","delete"]}`, "may: the categories are read, write, outward, high_risk"},
	} {
		cons := `{"may":` + c.may + `}`
		if c.connections != "" {
			cons = `{"connections":` + c.connections + `,"may":` + c.may + `}`
		}
		if _, err := e.exchange(dev.AccessToken, a, ak, exch{constraints: cons}); oauthCode(err) != "invalid_request" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("exchange, %s: %v", name, err)
		}
		req, err := tokens.ParseConstraintRequest(cons)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), bot.ID, core.AgentLoginRequest{Connections: req.Connections, May: req.May}); code(err) != problem.InvalidInput ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("login, %s: %v", name, err)
		}
	}
	// Changing things without reading can be meant.
	writer := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["work"],"may":{"work":["outward","write"]}}`})
	if got := e.mustVerify(writer.AccessToken, ak).Constraints.May; !sameRights(got, map[string][]string{work: {"write", "outward"}}) {
		t.Errorf("a login that changes things without reading may do %v", got)
	}
	// An agent that may only read there lends no more.
	reader := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["work"],"may":{"work":["read"]}}`})
	b, bk := e.agent(e.mustVerify(reader.AccessToken, ak), "b")
	if _, err := e.exchange(reader.AccessToken, b, bk, exch{constraints: `{"connections":["work"],"may":{"work":["read","write"]}}`}); oauthCode(err) != "invalid_request" ||
		!strings.Contains(err.Error(), "kelso_constraints: may") {
		t.Errorf("more than its parent: %v", err)
	}
	if got := e.mustVerify(e.mustExchange(reader.AccessToken, b, bk, exch{constraints: `{"connections":["work"]}`}).AccessToken, bk).Constraints.May; !sameRights(got, map[string][]string{work: {"read"}}) {
		t.Errorf("the helper of a reader may do %v", got)
	}
}

// A request that waits runs with what its login may do by then: after the person tightened the login it was lent from, a change
// is refused, of whatever kind, and a read goes on.
func TestAWaitingRequestFollowsTightenedRights(t *testing.T) {
	e := setup(t)
	work := e.connection("work")
	dev, _, dp := e.device("ops:read ops:write http:raw")
	a, ak := e.agent(dp, "a")
	fam := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read ops:write http:raw"}).AccessToken, ak).Family
	con := core.ConnectionRef{ID: core.ConnectionID(work)}
	browser := core.OpBrowserOpen()
	issue := core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read", Risk: 1}
	type request struct {
		d     core.Descriptor
		reads bool
	}
	requests := map[string]request{
		"a read":                 {core.Descriptor{Tier: core.TierOp, Op: &issue}, true},
		"a change":               {core.Descriptor{Tier: core.TierOp, Op: &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write", Risk: 2}}, false},
		"an unknown raw request": {core.Descriptor{Tier: core.TierHTTP, HTTP: &core.HTTPRef{Method: "POST", Path: "/x"}}, false},
		"an unknown raw read":    {core.Descriptor{Tier: core.TierHTTP, Op: &core.OpRef{ID: "http.raw", Kind: "read", ClassifiedBy: "default"}}, true},
		"a browser":              {core.Descriptor{Tier: core.TierOp, Op: &browser}, false},
		"withheld content":       {core.Descriptor{Tier: core.TierOp, Action: core.ActionRelease, Op: &issue}, true},
	}
	check := func(r request) error {
		r.d.Connection = con
		_, err := e.svc.CheckLineage(e.ctx, e.wsp, fam, r.d)
		return err
	}
	for name, r := range requests {
		if err := check(r); err != nil {
			t.Errorf("%s, before: %v", name, err)
		}
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Connections: []string{"work"}, May: map[string][]string{"work": {"read"}}}, nil); err != nil {
		t.Fatal(err)
	}
	for name, r := range requests {
		err := check(r)
		var ke *kelso.Error
		if refused := errors.As(err, &ke) && ke.Code == problem.PolicyDenied && ke.Layer == kelso.LayerAuthorization; refused == r.reads || r.reads && err != nil {
			t.Errorf("%s, after: %v", name, err)
		}
	}
}
