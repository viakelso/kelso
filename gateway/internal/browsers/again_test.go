package browsers

import (
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// An agent's command that waits for its browser is broken off and started again. It must find the session that it asked for:
// another one would wait behind it, for a browser that nobody uses.
func TestAskingAgainFindsTheSession(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	p := w.agent(w.owner.ID)
	ask := func(r OpenRequest) string {
		t.Helper()
		o, err := w.s().Request(w.ctx, p, r)
		if err != nil {
			t.Fatal(err)
		}
		return o.Session
	}
	first := ask(request("shop"))
	same := func(state string) {
		t.Helper()
		w.isOver(first, state, "")
		if again := ask(request("shop")); again != first {
			t.Errorf("%s: another session", state)
		}
	}
	same(stateWaiting)
	w.reach(con, 0)
	same(stateReady)
	w.exec(`UPDATE browser_sessions SET state = 'active', active_at = now() WHERE id = '%s'`, first)
	same(stateActive)

	for name, change := range map[string]func(r *OpenRequest){
		"purpose":    func(r *OpenRequest) { r.Purpose = "order ink" },
		"start page": func(r *OpenRequest) { r.StartURL = "https://shop.example/ink" },
		"length":     func(r *OpenRequest) { r.Length = 2 * time.Hour },
	} {
		r := request("shop")
		change(&r)
		if ask(r) == first {
			t.Errorf("another %s: the same session", name)
		}
	}
	other, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
	if err != nil || other.Session == first {
		t.Errorf("another agent: %+v, %v", other, err)
	}
	if err := w.s().Close(w.ctx, p, first); err != nil {
		t.Fatal(err)
	}
	if ask(request("shop")) == first {
		t.Error("the closed session again")
	}
}

// The approval that a person gave is for the session that the agent finds again. It asks nobody twice.
func TestAskingAgainAfterTheApproval(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	w.profile("shop")
	p := w.agent(w.owner.ID)
	o, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.Approval != string(o.Approval.ID) {
		t.Errorf("%+v, %v: want its approval", got, err)
	}
	if err := w.approve(key, o.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if again, err := w.s().Request(w.ctx, p, request("shop")); err != nil || again.Session != o.Session || again.Approval != nil {
		t.Errorf("%+v, %v", again, err)
	}
	if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.Approval != "" {
		t.Errorf("%+v, %v: nothing to approve any more", got, err)
	}
}

// Two of the same request at once open one session.
func TestAskingTwiceAtOnce(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	w.rules(allowed, "shop")
	p := w.agent(w.owner.ID)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := w.s().Request(w.ctx, p, request("shop")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := w.count("browser_sessions"); n != 1 {
		t.Errorf("%d sessions", n)
	}
}

// Without a name the only profile is meant. With several, the agent is told the names of those that it can see, and no others.
func TestTheOnlyProfile(t *testing.T) {
	w := testWorld(t)
	p := w.agent(w.owner.ID)
	_, err := w.s().Request(w.ctx, p, request(""))
	w.refused(err, problem.NotFound)
	w.profile("shop")
	o, err := w.s().Request(w.ctx, p, request(""))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.Profile != "shop" {
		t.Errorf("%+v, %v", got, err)
	}
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Chain.IDs = []core.PrincipalID{bob.ID}
	if _, err := w.s().CreateProfile(w.ctx, bob, Profile{Label: "hidden", Host: w.host, Personal: true, Hosts: []string{"a.example"}}); err != nil {
		t.Fatal(err)
	}
	if again, err := w.s().Request(w.ctx, p, request("")); err != nil || again.Session != o.Session {
		t.Errorf("beside one it can't see: %+v, %v", again, err)
	}
	w.profile("bank")
	_, err = w.s().Request(w.ctx, p, request(""))
	w.refused(err, problem.InvalidInput)
	if !strings.Contains(err.Error(), "bank, shop") || strings.Contains(err.Error(), "hidden") {
		t.Error(err)
	}
}

// The agent is told the latest end: what it may use, or the longest session if that comes first.
func TestEndsBy(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	if got, err := w.s().Get(w.ctx, p, id); err != nil || got.EndsBy != nil || got.Length != time.Hour {
		t.Errorf("before the agent connected: %+v, %v", got, err)
	}
	now := w.clock.Now().UTC().Truncate(time.Microsecond)
	for name, c := range map[string]struct {
		turn, person time.Duration
		want         time.Duration
	}{
		"its length":                   {0, 0, time.Hour},
		"a person's time is added":     {0, 20 * time.Minute, 80 * time.Minute},
		"the longest session is first": {MaxLength - 10*time.Minute, 0, 10 * time.Minute},
	} {
		w.exec(`UPDATE browser_sessions SET state = 'active', active_at = '%s', turn_at = '%s', person_ms = %d WHERE id = '%s'`,
			now.Format(time.RFC3339Nano), now.Add(-c.turn).Format(time.RFC3339Nano), c.person.Milliseconds(), id)
		if got, err := w.s().Get(w.ctx, p, id); err != nil || got.EndsBy == nil || !got.EndsBy.Equal(now.Add(c.want)) {
			t.Errorf("%s: %+v, %v, want %v", name, got, err, now.Add(c.want))
		}
	}
}

// What the agent is given opens its browser as it is, in any tool that takes an address.
func TestConnect(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	r := w.remote(con, nil)
	address, err := w.s().Connect(w.ctx, p, id)
	if err != nil {
		t.Fatal(err)
	}
	want := "ws" + strings.TrimPrefix(w.cfg.Origin, "http") + "/v1/browser-sessions/" + id + "/cdp?token=" + TokenPrefix
	if !strings.HasPrefix(address, want) {
		t.Fatal("the address is another one")
	}
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal("the address is none")
	}
	if agent, _, status := r.agent(w.agents(id)+"?"+u.RawQuery, nil); agent == nil {
		t.Errorf("answered %d", status)
	}
	_, err = w.s().Connect(w.ctx, w.agent(w.owner.ID), id)
	w.refused(err, problem.NotFound)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	_, err = w.s().Connect(w.ctx, p, id)
	w.refused(err, problem.Conflict)
}
