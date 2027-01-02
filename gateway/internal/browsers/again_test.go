package browsers

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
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

// A restricted login chooses only among the profiles in its current lineage, without asking anybody to list them.
func TestTheOnlyProfileWithinTheLogin(t *testing.T) {
	w := testWorld(t)
	shop := w.profile("shop")
	bank := w.profile("bank")
	p := w.agent(w.owner.ID)
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{shop}}, nil); err != nil {
		t.Fatal(err)
	}
	o, err := w.s().Request(w.ctx, p, request(""))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.Profile != "shop" {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, state := range []string{"active", "disabled", "uncertain"} {
		if state == "uncertain" {
			w.exec("UPDATE connections SET status = 'active' WHERE id = '%s'", bank)
			w.exec("UPDATE browser_profiles SET uncertain_since = now() WHERE connection_id = '%s'", bank)
		} else {
			w.exec("UPDATE connections SET status = '%s' WHERE id = '%s'", state, bank)
		}
		_, hidden := w.s().Request(w.ctx, p, request("bank"))
		_, absent := w.s().Request(w.ctx, p, request("absent"))
		if hidden == nil || absent == nil || hidden.Error() != absent.Error() {
			t.Errorf("hidden: %v, absent: %v", hidden, absent)
		}
	}
	third := w.profile("travel")
	limited := w.agent(w.owner.ID)
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, limited.Family, tokens.ConstraintRequest{Connections: []string{shop, third}}, nil); err != nil {
		t.Fatal(err)
	}
	beforeList := w.count("approvals")
	_, err = w.s().Request(w.ctx, limited, request(""))
	w.refused(err, problem.InvalidInput)
	if err != nil && (!strings.Contains(err.Error(), "shop, travel") || strings.Contains(err.Error(), "bank")) {
		t.Error(err)
	}
	if after := w.count("approvals"); after != beforeList {
		t.Errorf("listing created %d approvals", after-beforeList)
	}
	q := w.agent(w.owner.ID)
	w.narrow(w.parent(q))
	before := w.count("approvals")
	_, err = w.s().Request(w.ctx, q, request(""))
	w.refused(err, problem.NotFound)
	if after := w.count("approvals"); after != before {
		t.Errorf("listing created %d approvals", after-before)
	}
}

// Allowing new openings does not leave behind a duplicate of the request that is already waiting for approval.
func TestPendingOpeningIsReusedAfterPolicyAllowsIt(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	p := w.agent(w.owner.ID)
	first, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	w.rules(allowed, "shop")
	again, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil || again.Session != first.Session || again.Approval == nil || again.Approval.ID != first.Approval.ID {
		t.Errorf("%+v, %v", again, err)
	}
	if n := w.count("browser_sessions"); n != 1 {
		t.Errorf("%d sessions", n)
	}
}

// A valid worker lease cannot extend either the requested length or the absolute maximum at admission.
func TestElapsedWorkerSessionRefusesAnAddress(t *testing.T) {
	for _, reason := range []string{"time_up", "longest_session"} {
		for _, admission := range []string{"address", "token"} {
			t.Run(reason+"/"+admission, func(t *testing.T) {
				w := testWorld(t)
				con := w.profile("shop")
				p := w.agent(w.owner.ID)
				id := w.ran(p, con)
				token, err := w.s().Token(w.ctx, p, id)
				if err != nil {
					t.Fatal(err)
				}
				now := w.clock.Now().UTC()
				turn := now.Add(-time.Minute)
				if reason == "longest_session" {
					turn = now.Add(-MaxLength)
				}
				length := int(time.Hour / time.Second)
				if reason == "time_up" {
					length = 60
				}
				w.exec("UPDATE browser_sessions SET state = 'active', active_at = '%s', turn_at = '%s', length_s = %d WHERE id = '%s'",
					now.Add(-time.Minute).Format(time.RFC3339Nano), turn.Format(time.RFC3339Nano), length, id)
				if end := w.wanted(con).LeaseEnd; end == nil || !end.After(now) {
					t.Fatal("worker lease has elapsed")
				}
				if admission == "address" {
					address, err := w.s().Connect(w.ctx, p, id)
					w.refused(err, problem.PolicyDenied)
					if address != "" {
						t.Error("elapsed session got an address")
					}
				} else {
					_, err := w.s().byToken(w.ctx, id, token, nil)
					w.refused(err, problem.Unauthenticated)
				}
				w.isOver(id, stateEnding, reason)
			})
		}
	}
}

type pausedOpeningPolicy struct {
	core.PolicyEngine
	inside chan struct{}
	resume chan struct{}
}

func (p pausedOpeningPolicy) Explain(ctx context.Context, d core.Descriptor, dc core.DecisionContext) (core.Explanation, error) {
	x, err := p.PolicyEngine.Explain(ctx, d, dc)
	p.inside <- struct{}{}
	select {
	case <-p.resume:
	case <-ctx.Done():
		return core.Explanation{}, ctx.Err()
	}
	return x, err
}

// Approval completion between the retry's first lookup and its hold must not create another session or approval.
func TestRetryWhileTheFirstOpeningIsApproved(t *testing.T) {
	for _, stage := range []string{"approved", "executing", "opened"} {
		t.Run(stage, func(t *testing.T) {
			w := testWorld(t)
			key := w.enrol()
			w.profile("shop")
			p := w.agent(w.owner.ID)
			first, err := w.s().Request(w.ctx, p, request("shop"))
			if err != nil {
				t.Fatal(err)
			}
			barrier := pausedOpeningPolicy{PolicyEngine: w.cfg.Policy, inside: make(chan struct{}, 1), resume: make(chan struct{})}
			cfg := w.cfg
			cfg.Policy = barrier
			retry, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				select {
				case <-barrier.resume:
				default:
					close(barrier.resume)
				}
			})
			type result struct {
				out Opened
				err error
			}
			done := make(chan result, 1)
			go func() { out, err := retry.Request(w.ctx, p, request("shop")); done <- result{out, err} }()
			<-barrier.inside
			if stage == "opened" {
				if err := w.approve(key, first.Approval.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				w.approveOnly(key, first.Approval.ID)
				if stage == "executing" {
					if _, err := w.apr.Claim(w.ctx, w.wsp, first.Approval.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			close(barrier.resume)
			got := <-done
			if got.err != nil || got.out.Session != first.Session {
				t.Errorf("%+v, %v", got.out, got.err)
			}
			if stage == "opened" && got.out.Approval != nil {
				t.Error("asked again after opening")
			}
			if stage != "opened" && (got.out.Approval == nil || got.out.Approval.ID != first.Approval.ID) {
				t.Error("lost the first approval")
			}
			if n := w.count("browser_sessions"); n != 1 {
				t.Errorf("%d sessions", n)
			}
			if n := w.count("approvals"); n != 1 {
				t.Errorf("%d approvals", n)
			}
		})
	}
}

// A workspace agent already reaches a shared browser it was given; its own session remains private to its login.
func TestWorkspaceAgentUsesItsSharedBrowser(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	p := w.agent(w.owner.ID)
	storetest.ToWorkspace(t, w.db, string(p.ID), false, con)
	w.exec("UPDATE token_families SET parent_family_id = NULL, depth = 0 WHERE id = '%s'", p.Family)
	var err error
	p, err = w.tokens.CheckLineage(w.ctx, w.wsp, p.Family, core.Descriptor{})
	if err != nil {
		t.Fatal(err)
	}
	o, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	w.reach(con, 0)
	if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.State != stateReady {
		t.Fatalf("%+v, %v", got, err)
	}
	if address, err := w.s().Connect(w.ctx, p, o.Session); err != nil || address == "" {
		t.Fatalf("address: %v", err)
	}
	if err := w.s().Close(w.ctx, p, o.Session); err != nil {
		t.Fatal(err)
	}
	w.isOver(o.Session, stateEnding, "closed")
	other := w.profile("bank")
	_, err = w.s().Request(w.ctx, p, request(other))
	w.refused(err, problem.NotFound)
}

// An agent of the workspace has no person whose access could end. It loses its browser with the profile that it was given.
func TestWorkspaceAgentLosesItsBrowserWithTheProfile(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	storetest.ToWorkspace(t, w.db, string(p.ID), false, con)
	w.exec("UPDATE token_families SET parent_family_id = NULL, depth = 0 WHERE id = '%s'", p.Family)
	p, err := w.tokens.CheckLineage(w.ctx, w.wsp, p.Family, core.Descriptor{})
	if err != nil {
		t.Fatal(err)
	}
	id := w.ran(p, con)
	if _, err := w.s().Connect(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	w.exec("DELETE FROM agent_connections WHERE agent_id = '%s'", p.ID)
	_, err = w.s().Connect(w.ctx, p, id)
	w.refused(err, problem.PolicyDenied)
	w.isOver(id, stateEnding, "policy")
}

// A wrapper's stale active read cannot close a session after a person takes control; manual close still can.
func TestAutomaticCloseLeavesNewPersonControl(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	agent := w.agent(w.owner.ID)
	id := w.ran(agent, con)
	if _, err := w.s().Get(w.ctx, agent, id); err != nil {
		t.Fatal(err)
	}
	if err := w.s().control(w.ctx, agent, id, "viewer"); err != nil {
		t.Fatal(err)
	}
	number := w.wanted(con).Number
	if err := w.s().Close(w.ctx, agent, id, true); err != nil {
		t.Fatal(err)
	}
	if b := w.row(id); b.State == stateEnding || b.State == stateEnded || w.wanted(con).Number != number {
		t.Fatal("automatic close interrupted the new viewer")
	}
	w.reach(con, 0)
	if err := w.s().Close(w.ctx, agent, id, true); err != nil {
		t.Fatal(err)
	}
	if b := w.row(id); b.State != statePerson {
		t.Fatalf("automatic close ended person state: %s", b.State)
	}
	if err := w.s().Close(w.ctx, agent, id); err != nil {
		t.Fatal(err)
	}
	if b := w.row(id); b.State != stateEnding {
		t.Fatalf("manual close: %s", b.State)
	}
}
