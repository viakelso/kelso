package tokens_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// confirmed changes a bundle as its person does who touches their passkey for what is shown now.
func (e *env) confirmed(p core.Principal, b core.Bundle, connections ...string) core.Bundle {
	e.t.Helper()
	w := core.BundleWrite{Name: b.Name, Connections: connections, Version: b.Version}
	lines, err := e.svc.BundleStepUpDetails(e.ctx, p, b.ID, w)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(ctx, lines)
	if b, err = e.svc.UpdateBundle(ctx, p, b.ID, w); err != nil {
		e.t.Fatal(err)
	}
	return b
}

// shown is what the page names before the bundle is deleted.
func (e *env) shown(p core.Principal, bundle string) (out core.ShownFollowers) {
	e.t.Helper()
	b, err := e.svc.GetBundle(e.ctx, p, bundle)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range b.Followers {
		if out.All = append(out.All, f.ID); f.OnlyThis {
			out.OnlyThis = append(out.OnlyThis, f.ID)
		}
	}
	return out
}

func followed(bs ...core.Bundle) core.AgentLoginRequest {
	var r core.AgentLoginRequest
	for _, b := range bs {
		r.Follow = append(r.Follow, core.FollowBundle{Bundle: b.ID, Version: b.Version})
	}
	return r
}

// follower is an agent whose login follows what r says, and the access token it got.
func (e *env) follower(name string, r core.AgentLoginRequest) (core.TokenResult, *tokenstest.Key, core.Principal) {
	e.t.Helper()
	a, k := e.agent(e.web(e.owner), name)
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, r)
	if err != nil {
		e.t.Fatal(err)
	}
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	return tok, k, e.mustVerify(tok.AccessToken, k)
}

func (e *env) reaches(when string, tok core.TokenResult, k *tokenstest.Key, want ...string) {
	e.t.Helper()
	got := e.mustVerify(tok.AccessToken, k).Constraints.Connections
	if slices.Sort(want); !slices.Equal(got, want) {
		e.t.Fatalf("%s it reaches %v, want %v", when, got, want)
	}
}

// Everything that acts for a login follows its bundles at once, with the token it has: a request, what is open or waits (Current),
// a watch (Standing) and a call that waited for approval (CheckLineage). When nothing is left it is told so by a list that allows
// nothing, as an empty one would allow everything, and it isn't signed out, as something may be put back.
func TestALoginFollowsItsBundle(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	tok, k, p := e.follower("bot", followed(b))
	see := func(when string, want ...string) {
		t.Helper()
		e.reaches(when, tok, k, want...)
		slices.Sort(want)
		now, err := e.svc.Current(e.ctx, p)
		if err != nil || !slices.Equal(now.Constraints.Connections, want) {
			t.Errorf("%s, what is open: %v %v", when, now.Constraints.Connections, err)
		}
		if now, err = e.svc.Standing(e.ctx, e.wsp, p.Family); err != nil || !slices.Equal(now.Constraints.Connections, want) {
			t.Errorf("%s, a watch: %v %v", when, now.Constraints.Connections, err)
		}
		for _, id := range []string{work, mail, later} {
			d := core.Descriptor{Connection: core.ConnectionRef{ID: core.ConnectionID(id)}, Op: &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}}
			if _, err := e.svc.CheckLineage(e.ctx, e.wsp, p.Family, d); (err == nil) != slices.Contains(want, id) {
				t.Errorf("%s, what was approved for %s: %v", when, id, err)
			}
		}
		shown := slices.DeleteFunc(slices.Clone(want), func(id string) bool { return id == core.NoConnection })
		if d := e.signedInAs(me, "bot"); d.Reach != core.ReachBundles || d.Connections == nil || !slices.Equal(d.Connections, shown) ||
			len(d.Follows) != 1 || d.Follows[0].ID != b.ID {
			t.Errorf("%s, listed as %s %v %v", when, d.Reach, d.Connections, d.Follows)
		}
	}
	see("at first", work, mail)
	b = e.confirmed(me, b, work, mail, later)
	see("with one added", work, mail, later)
	b = e.confirmed(me, b, later)
	see("with two taken out", later)
	storetest.RemoveConnection(t, e.db, later)
	b = e.confirmed(me, b, work)
	see("with another one instead", work)
	if err := e.svc.DeleteBundle(e.ctx, me, b.ID, e.shown(me, b.ID)); err != nil {
		t.Fatal(err)
	}
	e.reaches("without its bundle", tok, k, core.NoConnection)
	if tok, err := e.refreshAt(k, tok.RefreshToken); err != nil {
		t.Fatalf("signed out by the deletion: %v", err)
	} else {
		e.reaches("renewed without its bundle", tok, k, core.NoConnection)
	}
	if d := e.signedInAs(me, "bot"); d.Connections == nil || len(d.Connections) != 0 || d.Reach != core.ReachBundles || len(d.Follows) != 0 {
		t.Errorf("listed as %+v", d)
	}
}

// What a gateway that doesn't know the word reads of such a login: its own list, which is there also when it is empty. With a missing
// one that gateway would let it reach everything. The database takes no other, and this gateway refuses a word it doesn't know itself.
func TestAGatewayWithoutBundlesGivesAFollowerNothingMore(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, own := e.connection("work"), e.connection("own")
	b := e.bundle(me, "work", work)
	_, _, p := e.follower("bot", followed(b))
	beside := followed(b)
	beside.Connections = []string{own}
	_, _, q := e.follower("both", beside)
	for fam, want := range map[core.FamilyID][]string{p.Family: {}, q.Family: {own}} {
		var stored struct {
			Connections *[]string `json:"connections"`
		}
		f := e.familyOf(fam)
		if err := json.Unmarshal(f.Constraints, &stored); err != nil {
			t.Fatal(err)
		}
		if stored.Connections == nil || !slices.Equal(*stored.Connections, want) || f.Reach != core.ReachBundles {
			t.Errorf("stored: %s %s, want the list %v", f.Reach, f.Constraints, want)
		}
	}
	for _, change := range []string{`constraints = constraints - 'connections'`, `constraints = jsonb_set(constraints, '{connections}', 'null')`,
		`reach = 'all'`, `reach = 'groups'`} {
		if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET `+change+` WHERE id = '`+string(p.Family)+`'`); err == nil {
			t.Errorf("%s was taken", change)
		}
	}
}

// Adding to a bundle that logins follow gives all of them something, so it takes the passkey and names them, also when a connection is
// put back. Taking out, a new name, and a bundle that nobody follows ask nothing.
func TestAddingToAFollowedBundleIsConfirmed(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	write := func(name string, conns ...string) core.BundleWrite {
		return core.BundleWrite{Name: name, Connections: conns, Version: b.Version}
	}
	b, err := e.svc.UpdateBundle(e.ctx, me, b.ID, write("work", work, mail, later))
	if err != nil {
		t.Fatalf("a bundle that nobody follows: %v", err)
	}
	tok, k, _ := e.follower("bot", followed(b))
	_, _, _ = e.follower("other", followed(b))
	if b, err = e.svc.UpdateBundle(e.ctx, me, b.ID, write("renamed", work, mail)); err != nil {
		t.Fatalf("taking out: %v", err)
	}
	e.reaches("after it", tok, k, work, mail)

	back := write("renamed", work, mail, later)
	if _, err := e.svc.UpdateBundle(e.ctx, me, b.ID, back); code(err) != problem.StepUpRequired {
		t.Fatalf("put back without a passkey: %v", err)
	}
	e.reaches("after the refusal", tok, k, work, mail)
	lines, err := e.svc.BundleStepUpDetails(e.ctx, me, b.ID, back)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"renamed"`, later, `"bot"`, `"other"`, "what these have lent to others"} {
		if !strings.Contains(strings.Join(lines, "\n"), want) {
			t.Errorf("%s isn't named in %q", want, lines)
		}
	}
	if strings.Contains(strings.Join(lines, "\n"), mail) {
		t.Errorf("names what it has already: %q", lines)
	}
	_, _, _ = e.follower("third", followed(b)) // while the person looks at the first two
	ctx, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(ctx, lines)
	if _, err := e.svc.UpdateBundle(ctx, me, b.ID, back); code(err) != problem.Conflict {
		t.Fatalf("with a login that wasn't shown: %v", err)
	}
	e.reaches("after the conflict", tok, k, work, mail)
	b = e.confirmed(me, b, work, mail, later)
	e.reaches("once confirmed", tok, k, work, mail, later)

	var last map[string]any
	for _, en := range e.audit.Entries() {
		if en.Event == "bundle.changed" {
			last = en.Fields
		}
	}
	raw, _ := json.Marshal(last)
	if n := countEvents(e, "bundle.changed"); n != 2 { // the change before anybody followed it, and none of the refused ones, is there
		t.Errorf("%d entries of a followed bundle", n)
	}
	if s := string(raw); !strings.Contains(s, `"added":["`+later+`"]`) || !strings.Contains(s, `"removed":[]`) || len(last["followers"].([]string)) != 3 {
		t.Errorf("the entry says %s", raw)
	}
}

// The confirmation names who gets what is added. A login that has lost all of that for itself doesn't, and when nobody else follows
// there is nothing to confirm.
func TestALoginThatLostItIsNotNamed(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	tok, k, p := e.follower("bot", followed(b))
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{work}}, nil); err != nil {
		t.Fatal(err)
	}
	change := func(conns ...string) core.BundleWrite {
		return core.BundleWrite{Name: b.Name, Connections: conns, Version: b.Version}
	}
	update := func(conns ...string) {
		t.Helper()
		var err error
		if b, err = e.svc.UpdateBundle(e.ctx, me, b.ID, change(conns...)); err != nil {
			t.Fatalf("without a passkey: %v", err)
		}
	}
	named := func(conns ...string) string {
		t.Helper()
		lines, err := e.svc.BundleStepUpDetails(e.ctx, me, b.ID, change(conns...))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}
	update(work)
	update(work, mail) // only the login that lost it follows
	e.reaches("after it", tok, k, work)
	update(work)
	if got := named(work, mail, later); !strings.Contains(got, `"bot"`) {
		t.Errorf("it gets one of the two and isn't named: %q", got)
	}
	_, _, _ = e.follower("other", followed(b))
	h, hk := e.agent(e.mustVerify(tok.AccessToken, k), "helper")
	e.mustExchange(tok.AccessToken, h, hk, exch{}) // it follows too, and never has what the one above it lost
	if got := named(work, mail); strings.Contains(got, `"helper"`) || strings.Contains(got, `"bot"`) || !strings.Contains(got, `"other"`) {
		t.Errorf("for the one that it lost: %q", got)
	}
	if _, err := e.svc.UpdateBundle(e.ctx, me, b.ID, change(work, mail)); code(err) != problem.StepUpRequired {
		t.Errorf("another login gets it, without a passkey: %v", err)
	}
}

// A login that no longer follows keeps its rows. The bundle must not name it, nor ask for a passkey because of it.
func TestALoginThatStoppedFollowingIsNotNamed(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, own := e.connection("work"), e.connection("mail"), e.connection("own")
	b := e.bundle(me, "work", work)
	beside := followed(b)
	beside.Connections = []string{own}
	tok, k, p := e.follower("bot", beside)
	if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET reach = 'fixed' WHERE principal_id = '`+string(p.ID)+`'`); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.GetBundle(e.ctx, me, b.ID)
	if err != nil || len(got.Followers) != 0 {
		t.Errorf("followers %+v %v", got.Followers, err)
	}
	if _, err := e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: b.Name, Connections: []string{work, mail}, Version: b.Version}); err != nil {
		t.Errorf("adding for nobody: %v", err)
	}
	e.reaches("after it", tok, k, own)
}

// One login can lose a connection that its bundle holds. It stays away from that login when the bundle loses it and gets it back, and
// the login goes on following the rest. What it may do is limited the same way, also while its bundle is empty.
func TestOneLoginLosesAConnectionOfItsBundle(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	tok, k, p := e.follower("bot", followed(b))
	other, ok, _ := e.follower("other", followed(b))
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{work}}, nil); err != nil {
		t.Fatal(err)
	}
	e.reaches("narrowed", tok, k, work)
	e.reaches("the other login", other, ok, work, mail)
	b = e.confirmed(me, b, work)
	b = e.confirmed(me, b, work, mail, later)
	e.reaches("with it put back into the bundle", tok, k, work, later)
	e.reaches("the other login", other, ok, work, mail, later)
	if f := e.familyOf(p.Family); f.Reach != core.ReachBundles {
		t.Errorf("it is %s now", f.Reach)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{mail}}, nil); err == nil {
		t.Error("narrowed to what it had lost")
	}
	b = e.confirmed(me, b, mail)
	e.reaches("with only that one in the bundle", tok, k, core.NoConnection)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Ops: []string{"github.*"}}, []string{core.ScopeOpsRead}); err != nil {
		t.Fatalf("fewer rights while it reaches nothing: %v", err)
	}
	e.confirmed(me, b, work, mail)
	if now := e.mustVerify(tok.AccessToken, k); !slices.Equal(now.Scopes, []string{core.ScopeOpsRead}) || !slices.Equal(now.Constraints.Ops, []string{"github.*"}) {
		t.Errorf("its rights came back with the connection: %v %v", now.Scopes, now.Constraints.Ops)
	}
}

// What a login may do on a connection is its own, whatever its bundles hold: one that is limited there isn't open because a bundle has
// the connection too, and a limit that couldn't be kept is refused, not taken without effect.
func TestABundleOpensNoLimitOfALogin(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail := e.connection("work"), e.connection("mail")
	b := e.bundle(me, "work", work, mail)
	r, want := followed(b), map[string][]string{mail: {"read"}}
	r.Connections, r.May = []string{mail}, map[string][]string{mail: {"read"}}
	tok, k, p := e.follower("bot", r)
	check := func(when string, connections ...string) {
		t.Helper()
		e.reaches(when, tok, k, connections...)
		if got := e.mustVerify(tok.AccessToken, k).Constraints.May; !sameRights(got, want) {
			t.Errorf("%s it may do %v, want %v", when, got, want)
		}
	}
	check("at first", work, mail)
	helper, hk := e.agent(p, "helper")
	if got := e.mustVerify(e.mustExchange(tok.AccessToken, helper, hk, exch{}).AccessToken, hk).Constraints.May; !sameRights(got, want) {
		t.Errorf("what it lends may do %v", got)
	}
	err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{work, mail}, May: map[string][]string{work: {"read"}}}, nil)
	if code(err) != problem.InvalidInput {
		t.Errorf("limited on a connection of its bundle: %v", err)
	}
	check("after the refusal", work, mail)
	b = e.confirmed(me, b, work)
	check("without it in the bundle", work, mail)
	e.confirmed(me, b, work, mail)
	check("with it back", work, mail)
	ls, err := e.bind(core.AgentID(p.ID), tokenstest.NewES256(), e.reset(core.AgentID(p.ID)))
	if err != nil || len(ls) != 1 || !sameRights(ls[0].May, want) {
		t.Errorf("with a new key: %+v %v", ls, err)
	}
}

// A login whose limits this gateway can't read is refused, so Devices doesn't say that it follows a bundle.
func TestARefusedFollowerIsNotShownAsFollowing(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	_, _, p := e.follower("bot", followed(e.bundle(me, "work", e.connection("work"))))
	shown := func() core.SignedInDevice {
		t.Helper()
		all, err := e.svc.ListSignedIn(e.ctx, me)
		i := slices.IndexFunc(all, func(d core.SignedInDevice) bool { return d.ID == p.ID })
		if err != nil || i < 0 {
			t.Fatalf("%+v %v", all, err)
		}
		return all[i]
	}
	if d := shown(); d.Reach != core.ReachBundles || len(d.Follows) != 1 || len(d.Connections) != 1 {
		t.Fatalf("at first: %+v", d)
	}
	if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET constraints = '{"connections":[{"id":"con_x","until":1}]}' WHERE principal_id = '`+string(p.ID)+`'`); err != nil {
		t.Fatal(err)
	}
	if d := shown(); !d.LimitsUnreadable || d.Reach != core.ReachFixed || d.Follows != nil || d.Connections == nil || len(d.Connections) != 0 {
		t.Errorf("refused: %+v", d)
	}
}

// A new key for an agent changes nothing of what its login follows. Without its bundles the login would go on and reach nothing, and
// without what was taken from it alone that would be back.
func TestAFollowerGoesOnFollowingWithANewKey(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	_, _, p := e.follower("bot", followed(b))
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{work}}, nil); err != nil {
		t.Fatal(err)
	}
	agent, k := core.AgentID(p.ID), tokenstest.NewES256()
	ls, err := e.bind(agent, k, e.reset(agent))
	if err != nil || len(ls) != 1 {
		t.Fatalf("%+v %v", ls, err)
	}
	if l := ls[0]; l.Reach != core.ReachBundles || !slices.Equal(l.Connections, []string{work}) || !slices.Equal(l.Follows, []core.Named{{ID: b.ID, Name: b.Name}}) {
		t.Errorf("the new key is told %+v", l)
	}
	api, mcp := e.mustRefreshAt(k, ls[0].RefreshTokens["/v1"]), e.mustRefreshAt(k, ls[0].RefreshTokens["/mcp"])
	e.reaches("with the new key", api, k, work)
	b = e.confirmed(me, b, work, mail, later)
	e.reaches("after an addition", api, k, work, later)
	both := []string{work, later}
	slices.Sort(both)
	if q, err := e.verify(mcp.AccessToken, k, "/mcp"); err != nil || !slices.Equal(q.Constraints.Connections, both) {
		t.Errorf("for MCP it reaches %v (%v), want %v", q.Constraints.Connections, err, both)
	}
	if got, err := e.svc.GetBundle(e.ctx, me, b.ID); err != nil || len(got.Followers) != 1 || got.Followers[0].Name != "bot" {
		t.Errorf("followers %+v %v", got.Followers, err)
	}
}

// A login that comes from another one never reaches more than that one, whatever its bundle gets, and loses with it.
func TestAFollowerStaysWithinTheLoginAboveIt(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail"), e.connection("later")
	b := e.bundle(me, "work", work, mail)
	dev, dk, dp := e.device(cliScope)
	raw, _ := json.Marshal(map[string]any{"follow": followed(b).Follow})
	lent, lk := e.agent(dp, "lent")
	child := e.mustExchange(dev.AccessToken, lent, lk, exch{constraints: string(raw)})
	e.reaches("lent", child, lk, work, mail)
	below, bk := e.agent(e.mustVerify(child.AccessToken, lk), "below")
	grandchild := e.mustExchange(child.AccessToken, below, bk, exch{})
	fixed, fk := e.agent(e.mustVerify(child.AccessToken, lk), "fixed")
	copied := e.mustExchange(child.AccessToken, fixed, fk, exch{constraints: named(work)})

	b = e.confirmed(me, b, mail, later)
	e.reaches("lent, after the change", child, lk, mail, later)
	e.reaches("below it", grandchild, bk, mail, later)
	e.reaches("a copy of one that is gone", copied, fk, core.NoConnection)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Connections: []string{mail}}, nil); err != nil {
		t.Fatal(err)
	}
	e.reaches("lent from a login with one connection", child, lk, mail)
	b = e.confirmed(me, b, work, later)
	e.reaches("without that one", child, lk, core.NoConnection)
	e.reaches("below it", grandchild, bk, core.NoConnection)

	now := e.mustVerify(dev.AccessToken, dk)
	own, _ := e.agent(now, "own")
	if _, err := e.svc.CreateAgentLogin(e.ctx, now, own.ID, followed(b)); code(err) != problem.InvalidInput {
		t.Errorf("a login of its own, which would outlive the limited one: %v", err)
	}
}

// Only the person of a bundle can have it followed, by their own login and as they saw it.
func TestWhoCanHaveABundleFollowed(t *testing.T) {
	e := setup(t)
	me, bob := e.web(e.owner), e.web(e.addUser("bob"))
	work := e.connection("work")
	b := e.bundle(me, "work", work)
	dev, dk, dp := e.device(cliScope)
	a, ak := e.agent(dp, "a")
	agent := e.mustExchange(dev.AccessToken, a, ak, exch{})
	raw, _ := json.Marshal(map[string]any{"follow": followed(b).Follow})
	low, lk := e.agent(e.mustVerify(agent.AccessToken, ak), "low")
	if _, err := e.exchange(agent.AccessToken, low, lk, exch{constraints: string(raw)}); oauthCode(err) != "invalid_request" {
		t.Errorf("an agent had one followed: %v", err)
	}
	his, err := e.svc.CreateAgent(e.ctx, bob, "his", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	mine, _ := e.agent(me, "mine")
	old := followed(b)
	b = e.confirmed(me, b, work, e.connection("mail"))
	twice := followed(b, b)
	for name, x := range map[string]struct {
		p    core.Principal
		a    core.AgentID
		r    core.AgentLoginRequest
		want problem.Code
	}{
		"somebody else's":  {bob, his.ID, followed(b), problem.NotFound},
		"as it was before": {me, mine.ID, old, problem.Conflict},
		"twice":            {me, mine.ID, twice, problem.InvalidInput},
		"none":             {me, mine.ID, core.AgentLoginRequest{Follow: []core.FollowBundle{}}, problem.InvalidInput},
	} {
		if _, err := e.svc.CreateAgentLogin(e.ctx, x.p, x.a, x.r); code(err) != x.want {
			t.Errorf("%s: %v, want %s", name, err, x.want)
		}
	}
	// A login of an agent's own outlives the CLI login that asked for it. Had one that is limited to some connections a bundle
	// followed, what is added later would reach the agent past that limit.
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Connections: []string{"work"}}, nil); err != nil {
		t.Fatal(err)
	}
	limited := e.mustVerify(dev.AccessToken, dk)
	if _, err := e.svc.CreateAgentLogin(e.ctx, limited, a.ID, followed(b)); code(err) != problem.InvalidInput || !strings.Contains(err.Error(), "limited to some connections") {
		t.Errorf("a limited login had one followed: %v", err)
	}
	if n := countEvents(e, "agent.login_issued"); n != 0 {
		t.Errorf("%d logins after refusals", n)
	}
}

// Before a bundle is deleted its person can see which logins then reach nothing.
func TestABundleSaysWhoFollowsIt(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail := e.connection("work"), e.connection("mail")
	b, second := e.bundle(me, "first", work), e.bundle(me, "second", mail)
	e.follower("only", followed(b))
	e.follower("two", followed(b, second))
	beside := followed(b)
	beside.Connections = []string{mail}
	_, _, p := e.follower("beside", beside)
	see := func(want map[string]bool) {
		t.Helper()
		got, err := e.svc.GetBundle(e.ctx, me, b.ID)
		if err != nil || len(got.Followers) != len(want) {
			t.Fatalf("%+v %v", got.Followers, err)
		}
		for _, f := range got.Followers {
			if only, ok := want[f.Name]; !ok || only != f.OnlyThis {
				t.Errorf("%s: reaches nothing without it: %v", f.Name, f.OnlyThis)
			}
		}
	}
	see(map[string]bool{"only": true, "two": false, "beside": false})
	// Without mail neither the second bundle nor the list of its own gives anything.
	storetest.DisableConnection(t, e.db, mail)
	see(map[string]bool{"only": true, "two": true, "beside": true})
	storetest.RemoveConnection(t, e.db, mail)
	see(map[string]bool{"only": true, "two": true, "beside": true})
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil {
		t.Fatal(err)
	}
	see(map[string]bool{"only": true, "two": true})
}

// A bundle is a person's, so an agent of the workspace follows none. It can't ask for one, and a login that followed one while the
// agent was a person's has only its own list left: what that person puts into the bundle later must not reach the workspace's agent.
func TestAnAgentOfTheWorkspaceFollowsNoBundle(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, own := e.connection("work"), e.connection("own")
	b := e.bundle(me, "work", work)
	beside := followed(b)
	beside.Connections = []string{own}
	onlyTok, onlyKey, only := e.follower("only", followed(b))
	bothTok, bothKey, both := e.follower("both", beside)
	e.reaches("as a person's", onlyTok, onlyKey, work)
	for _, p := range []core.Principal{only, both} {
		storetest.ToWorkspace(t, e.db, string(p.ID), true)
	}
	// What it held before names the person as the root and is refused; it goes on with a new one.
	onlyTok, bothTok = e.mustRefreshAt(onlyKey, onlyTok.RefreshToken), e.mustRefreshAt(bothKey, bothTok.RefreshToken)
	e.reaches("as the workspace's", onlyTok, onlyKey, core.NoConnection)
	e.reaches("as the workspace's, with one of its own", bothTok, bothKey, own)
	if got, err := e.svc.GetBundle(e.ctx, me, b.ID); err != nil || len(got.Followers) != 0 {
		t.Errorf("the bundle still names them: %+v %v", got.Followers, err)
	}
	p := e.mustVerify(bothTok.AccessToken, bothKey)
	h, hk := e.agent(p, "helper")
	ask, _ := json.Marshal(map[string]any{"follow": followed(b).Follow})
	if _, err := e.exchange(bothTok.AccessToken, h, hk, exch{scope: "ops:read", constraints: string(ask)}); oauthCode(err) != "invalid_request" {
		t.Errorf("it asks for the bundle: %v", err)
	}
}

// A person deletes a bundle for the logins they were shown. One that began to follow since, or that lost its other connections
// since, would be cut off without anybody having been told.
func TestABundleIsDeletedOnlyForWhoWasShown(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail := e.connection("work"), e.connection("mail")
	b, second := e.bundle(me, "first", work), e.bundle(me, "second", mail)
	stays := func(when string, shown core.ShownFollowers) {
		t.Helper()
		if err := e.svc.DeleteBundle(e.ctx, me, b.ID, shown); code(err) != problem.Conflict {
			t.Fatalf("%s: %v", when, err)
		}
		if _, err := e.svc.GetBundle(e.ctx, me, b.ID); err != nil {
			t.Fatalf("%s it is gone: %v", when, err)
		}
	}
	nobody := e.shown(me, b.ID)
	tok, k, _ := e.follower("two", followed(b, second))
	stays("with a first follower", nobody)
	e.reaches("after the refusal", tok, k, work, mail)
	one := e.shown(me, b.ID)
	_, _, p := e.follower("new", followed(b))
	stays("with another follower", one)
	both := e.shown(me, b.ID)
	e.confirmed(me, second, work)
	storetest.RemoveConnection(t, e.db, mail)
	if err := e.svc.DeleteBundle(e.ctx, me, second.ID, e.shown(me, second.ID)); err != nil {
		t.Fatal(err)
	}
	stays("with one that now has nothing else", both)
	// Who doesn't follow any more loses nothing, so nobody is asked again for that.
	now := e.shown(me, b.ID)
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteBundle(e.ctx, me, b.ID, now); err != nil {
		t.Fatal(err)
	}
	e.reaches("without its bundles", tok, k, core.NoConnection)
}

// What a login loses with a bundle leaves out what it keeps: from another bundle, in its own list, or taken from it before.
func TestABundleSaysWhatEachFollowerLoses(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, off := e.connection("work"), e.connection("mail"), e.connection("off")
	b, second := e.bundle(me, "first", work, mail, off), e.bundle(me, "second", mail)
	storetest.DisableConnection(t, e.db, off)
	e.follower("only", followed(b))
	e.follower("two", followed(b, second))
	beside := followed(b)
	beside.Connections = []string{work}
	e.follower("beside", beside)
	got, err := e.svc.GetBundle(e.ctx, me, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	loses := map[string][]core.ConnectionID{}
	for _, f := range got.Followers {
		slices.Sort(f.Loses)
		loses[f.Name] = f.Loses
	}
	all := []core.ConnectionID{core.ConnectionID(work), core.ConnectionID(mail)}
	slices.Sort(all)
	for name, want := range map[string][]core.ConnectionID{"only": all, "two": {core.ConnectionID(work)}, "beside": {core.ConnectionID(mail)}} {
		if !slices.Equal(loses[name], want) {
			t.Errorf("%s loses %v, want %v", name, loses[name], want)
		}
	}
}
