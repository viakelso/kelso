package tokens_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) bundle(p core.Principal, name string, connections ...string) core.Bundle {
	e.t.Helper()
	b, err := e.svc.CreateBundle(e.ctx, p, core.BundleWrite{Name: name, Connections: connections})
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// signedInAs is how the list of logins shows the user's agent of that name.
func (e *env) signedInAs(p core.Principal, name string) core.SignedInDevice {
	e.t.Helper()
	list, err := e.svc.ListSignedIn(e.ctx, p)
	if err != nil {
		e.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(d core.SignedInDevice) bool { return d.Name == name })
	if i < 0 {
		e.t.Fatalf("%s isn't listed: %+v", name, list)
	}
	return list[i]
}

// A login gets a copy of a bundle's list. If it followed the bundle, a later addition would reach agents whose person never
// said yes to it.
func TestAChangedBundleReachesNoAgent(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work, mail, later := e.connection("work"), e.connection("mail", e.owner), e.connection("later")
	b := e.bundle(me, "work", "work", mail)
	chosen := slices.Sorted(slices.Values([]string{work, mail}))
	k := tokenstest.NewES256()
	bot, err := e.svc.CreateAgent(e.ctx, me, "bot", k.JKT(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, x := range b.Entries {
		refs = append(refs, string(x.Connection))
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, me, bot.ID, core.AgentLoginRequest{TTL: time.Hour, Connections: refs}); err != nil {
		t.Fatal(err)
	}
	if d := e.signedInAs(me, "bot"); len(d.Bundles) != 1 || d.Bundles[0].Name != "work" {
		t.Fatalf("made from %+v", d.Bundles)
	}
	if got, err := e.svc.GetBundle(e.ctx, me, b.ID); err != nil || len(got.Agents) != 1 || got.Agents[0].Name != "bot" {
		t.Fatalf("the bundle's agents: %+v %v", got.Agents, err)
	}
	same := func(when string) {
		t.Helper()
		if d := e.signedInAs(me, "bot"); !slices.Equal(d.Connections, chosen) || d.Reach != core.ReachFixed {
			t.Fatalf("%s the agent has %v (%s), want %v", when, d.Connections, d.Reach, chosen)
		}
	}
	same("at first")
	b, err = e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "all of it", Connections: []string{work, later}, Version: b.Version})
	if err != nil || b.Name != "all of it" || len(b.Entries) != 2 {
		t.Fatalf("%+v %v", b, err)
	}
	same("after a change of the bundle")
	if err := e.svc.DeleteBundle(e.ctx, me, b.ID, core.ShownFollowers{}); err != nil {
		t.Fatal(err)
	}
	same("after its deletion")
	if d := e.signedInAs(me, "bot"); len(d.Bundles) != 0 {
		t.Fatalf("still made from %+v", d.Bundles)
	}
}

// A bundle is a private list. Nobody else learns that it exists, an admin or the person's own agent included, and no name in
// a refusal says more than for one that isn't there.
func TestABundleIsItsPersonsAlone(t *testing.T) {
	e := setup(t)
	work := e.connection("work")
	_, _, dev := e.device("ops:read")
	fromCLI := e.bundle(dev, "from the command line", work) // kelso login is the person's own
	b := e.bundle(e.web(e.owner), "private plans", work)
	if list, err := e.svc.ListBundles(e.ctx, dev); err != nil || len(list) != 2 || list[0].ID != fromCLI.ID {
		t.Fatalf("the person's own list: %+v %v", list, err)
	}
	devTok, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	agent := e.mustVerify(e.mustExchange(devTok.AccessToken, a, ak, exch{}).AccessToken, ak)
	app := e.web(e.owner)
	app.WebSession, app.Family, app.App = "", "fam_aaaaaaaaaaaaaaaaaaaaaaaaaa", "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for name, x := range map[string]struct {
		p    core.Principal
		want problem.Code
	}{
		"another member": {e.web(e.addUser("bob")), problem.NotFound},
		"an admin":       {e.web(e.addUser("ada", "admin")), problem.NotFound},
		"the agent":      {agent, problem.InsufficientScope},
		"an app":         {app, problem.InsufficientScope},
	} {
		t.Run(name, func(t *testing.T) {
			_, get := e.svc.GetBundle(e.ctx, x.p, b.ID)
			_, put := e.svc.UpdateBundle(e.ctx, x.p, b.ID, core.BundleWrite{Name: "mine", Connections: []string{work}, Version: b.Version})
			_, from := e.svc.CreateAgent(e.ctx, x.p, "made", tokenstest.NewES256().JKT(), b.ID)
			errs := map[string]error{"read": get, "change": put, "delete": e.svc.DeleteBundle(e.ctx, x.p, b.ID, core.ShownFollowers{})}
			if name != "an app" { // refused before, as it isn't a login that exists
				errs["make an agent from"] = from
			}
			for what, err := range errs {
				if code(err) != x.want {
					t.Errorf("%s: %v, want %s", what, err, x.want)
				}
			}
			if list, err := e.svc.ListBundles(e.ctx, x.p); len(list) != 0 || (x.want == problem.NotFound) != (err == nil) {
				t.Errorf("list: %+v %v", list, err)
			}
			if agents, _, _ := e.svc.ListAgents(e.ctx, x.p, core.TokenPage{}); slices.ContainsFunc(agents, func(a core.AgentRecord) bool { return a.Name == "made" }) {
				t.Error("the refused agent was made")
			}
		})
	}
	if got, err := e.svc.GetBundle(e.ctx, e.web(e.owner), b.ID); err != nil || got.Name != b.Name || got.Version != b.Version {
		t.Fatalf("afterwards: %+v %v", got, err)
	}
}

// What a person can't use any more stays in the bundle and says so, without the name if it is no longer theirs to see. It must
// not be offered as usable: the login would be refused, or get the connection back unseen.
func TestABundleSaysWhatCantBeUsed(t *testing.T) {
	e := setup(t)
	bob, carol := e.addUser("bob"), e.addUser("carol")
	me := e.web(bob)
	work, off, gone, lost := e.connection("work"), e.connection("off"), e.connection("gone"), e.connection("lost")
	b := e.bundle(me, "mixed", work, off, gone, lost)
	storetest.DisableConnection(t, e.db, off)
	storetest.RemoveConnection(t, e.db, gone)
	storetest.AddConnectionMember(t, e.db, string(e.wsp), lost, string(carol), "")
	storetest.RelabelConnection(t, e.db, lost, "acquisition")
	want := map[string]core.BundleEntry{
		work: {Label: "work", State: core.EntryUsable}, off: {Label: "off", State: core.EntryUnavailable},
		gone: {State: core.EntryRemoved}, lost: {State: core.EntryUnavailable},
	}
	check := func(b core.Bundle) {
		t.Helper()
		if len(b.Entries) != len(want) {
			t.Fatalf("entries %+v", b.Entries)
		}
		for _, x := range b.Entries {
			if w := want[string(x.Connection)]; x.Label != w.Label || x.State != w.State {
				t.Errorf("%s is %q %s, want %q %s", x.Connection, x.Label, x.State, w.Label, w.State)
			}
		}
	}
	b, err := e.svc.GetBundle(e.ctx, me, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	check(b)
	// A new name for the bundle doesn't cost these entries.
	b, err = e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "renamed", Connections: []string{work, off, gone, lost}, Version: b.Version})
	if err != nil {
		t.Fatal(err)
	}
	check(b)
	// Taken out, they don't come back.
	if b, err = e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "renamed", Connections: []string{work}, Version: b.Version}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{gone, lost, "acquisition"} {
		_, err := e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "renamed", Connections: []string{work, ref}, Version: b.Version})
		if code(err) != problem.InvalidInput || !strings.Contains(err.Error(), "entry 2 names no connection you can use") {
			t.Errorf("%s back in: %v", ref, err)
		}
	}
}

func TestABundleThatIsRefused(t *testing.T) {
	e := setup(t)
	me := e.web(e.owner)
	work := e.connection("work")
	b := e.bundle(me, "work", work)
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("c%d", i)
	}
	for name, x := range map[string]struct {
		w    core.BundleWrite
		want problem.Code
		says string
	}{
		"empty":         {core.BundleWrite{Name: "a"}, problem.InvalidInput, "choose at least one"},
		"too many":      {core.BundleWrite{Name: "a", Connections: many}, problem.InvalidInput, "65 named, a login can have at most 64"},
		"unknown":       {core.BundleWrite{Name: "a", Connections: []string{work, "worl"}}, problem.InvalidInput, "entry 2"},
		"no name":       {core.BundleWrite{Name: " ", Connections: []string{work}}, problem.InvalidInput, "name"},
		"a second line": {core.BundleWrite{Name: "a\nb", Connections: []string{work}}, problem.InvalidInput, "name"},
		"name in use":   {core.BundleWrite{Name: "work", Connections: []string{work}}, problem.Conflict, "a bundle with this name"},
	} {
		if _, err := e.svc.CreateBundle(e.ctx, me, x.w); code(err) != x.want || !strings.Contains(err.Error(), x.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "one window", Connections: []string{work}, Version: b.Version}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateBundle(e.ctx, me, b.ID, core.BundleWrite{Name: "the other", Connections: []string{work}, Version: b.Version}); code(err) != problem.Conflict {
		t.Errorf("over a newer version: %v", err)
	}
	if list, err := e.svc.ListBundles(e.ctx, me); err != nil || len(list) != 1 || list[0].Name != "one window" {
		t.Fatalf("%+v %v", list, err)
	}
	e.bundle(e.web(e.addUser("bob")), "one window", work) // names count for each person
}

// The page's request is let in before its transaction begins, and its person may leave in between. It would make a bundle that the
// leave didn't find, and tell somebody who is gone what the connections are called.
func TestNobodyWhoLeftHasBundles(t *testing.T) {
	e := setup(t)
	work, bob := e.connection("work"), e.addUser("bob")
	me := e.web(bob)
	b := e.bundle(me, "work", work)
	release, waited := storetest.HoldLeave(t, e.db, string(bob))
	if list, err := e.svc.ListBundles(e.ctx, me); err != nil || len(list) != 1 {
		t.Fatalf("a read waits for nobody: %+v %v", list, err)
	}
	write := core.BundleWrite{Name: "late", Connections: []string{work}, Version: b.Version}
	during := make(chan error, 1)
	go func() {
		_, err := e.svc.CreateBundle(e.ctx, me, write)
		during <- err
	}()
	waited()
	release()
	errs := map[string]error{"create, begun during the leave": <-during}
	_, errs["list"] = e.svc.ListBundles(e.ctx, me)
	_, errs["read"] = e.svc.GetBundle(e.ctx, me, b.ID)
	_, errs["create"] = e.svc.CreateBundle(e.ctx, me, write)
	_, errs["change"] = e.svc.UpdateBundle(e.ctx, me, b.ID, write)
	errs["delete"] = e.svc.DeleteBundle(e.ctx, me, b.ID, core.ShownFollowers{})
	for what, err := range errs {
		if code(err) != problem.Unauthenticated {
			t.Errorf("%s: %v", what, err)
		}
	}
	if n := storetest.Bundles(t, e.db); n != 0 {
		t.Errorf("%d bundles of somebody who left", n)
	}
}

// What a login reaches is written with it. A login without a list is 'all', and one that is limited later isn't any more, or
// the page would promise a person connections that the agent can't use.
func TestALoginSaysWhatItReaches(t *testing.T) {
	e := setup(t)
	e.connection("work")
	dev, k, dp := e.device("ops:read")
	a, ak := e.agent(dp, "limited")
	e.mustExchange(dev.AccessToken, a, ak, exch{constraints: named("work")})
	open, ok := e.agent(dp, "open")
	e.mustExchange(dev.AccessToken, open, ok, exch{})
	me := e.web(e.owner)
	for name, want := range map[string]string{"limited": core.ReachFixed, "open": core.ReachAll} {
		if d := e.signedInAs(me, name); d.Reach != want || (d.Connections == nil) != (want == core.ReachAll) {
			t.Errorf("%s: %s %v", name, d.Reach, d.Connections)
		}
	}
	e.connection("later")
	if d := e.signedInAs(me, "limited"); len(d.Connections) != 1 || d.Reach != core.ReachFixed {
		t.Errorf("with a new connection: %s %v", d.Reach, d.Connections)
	}
	fam := e.mustVerify(dev.AccessToken, k).Family
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, fam, tokens.ConstraintRequest{Connections: []string{"work"}}, nil); err != nil {
		t.Fatal(err)
	}
	if f := e.familyOf(fam); f.Reach != core.ReachFixed {
		t.Errorf("limited later: %s", f.Reach)
	}
}
