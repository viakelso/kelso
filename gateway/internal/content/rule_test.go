package content_test

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A withheld value keeps the way it was read. Under a provider's rule an agent can't ask for what the API gave, nor get what it
// asked for before the rule began; the value stays. What a tool gave is released, and so is either to a program of which somebody
// stated that no agent is behind it. A value from before kelso kept the way counts as the API's.
func TestAReleaseFollowsAProvidersRule(t *testing.T) {
	w := newWorld(t)
	w.manifest.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, Provider: "Demo",
		From: w.clock.Now().Add(time.Minute).Format(time.RFC3339), URL: "https://demo.example/terms"}}
	put := func(way string) core.WithheldID {
		t.Helper()
		vals := w.filtered("the launch plans")
		w.tx(func(q *store.Queries) error {
			return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session, Call: core.CallID(ids.New(ids.PrefixCall)),
				Connection: w.con.Ref.ID, Way: way}, core.CameBy(w.con.Ref.ID, grant.ConsumerPrograms), vals)
		})
		return core.WithheldID(vals[0].ID)
	}
	api, unknown, tool, asked := put(manifest.WayAPI), put(""), put(manifest.WayTool), put(manifest.WayAPI)
	approved := func(id core.WithheldID) core.ApprovalID {
		t.Helper()
		a, err := w.svc.Request(w.ctx, w.agent, id)
		if err != nil {
			t.Fatal(err)
		}
		w.approve(a.ID)
		return a.ID
	}
	both := put(manifest.WayAPI)
	before, beforeBoth := approved(asked), approved(both)
	w.clock.Advance(time.Minute)

	says := func(what string, err error) {
		t.Helper()
		if code(err) != problem.ProviderRule {
			t.Fatalf("%s: %v", what, err)
		}
		for _, s := range []string{"not released", "Demo's rule", "https://demo.example/terms"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: %q doesn't say %q", what, err, s)
			}
		}
	}
	_, err := w.p.ExecuteApproved(w.ctx, w.wsp, before)
	says("approved before the rule", err)
	_, err = w.svc.Request(w.ctx, w.agent, api)
	says("by the API", err)
	_, err = w.svc.Request(w.ctx, w.agent, unknown)
	says("the way isn't known", err)
	release := func() error {
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := w.svc.Release(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session}, api)
			return err
		})
	}
	if err := release(); code(err) != problem.ProviderRule {
		t.Errorf("to its owner: %v", err)
	}

	// With the consent withdrawn as well, that is the reason: what the rule asks for wouldn't help.
	storetest.SetConsents(t, w.db, string(w.wsp), string(w.con.Ref.ID), "default", storetest.Consents(true, "app_planner"))
	_, asks := w.svc.Request(w.ctx, w.agent, api)
	_, executes := w.p.ExecuteApproved(w.ctx, w.wsp, beforeBoth)
	for what, err := range map[string]error{"asked for": asks, "approved before": executes, "to its owner": release()} {
		if code(err) != problem.UseNotPermitted || strings.Contains(err.Error(), "Demo's rule") {
			t.Errorf("withdrawn under the rule, %s: %v", what, err)
		}
	}
	storetest.DropConsents(t, w.db, string(w.con.Ref.ID))
	for _, id := range []core.WithheldID{api, unknown, asked, both} {
		if !w.stored(id) {
			t.Error("a refused value is gone")
		}
	}

	stated := w.agent
	stated.WithoutAgent = true
	for name, c := range map[string]struct {
		p  core.Principal
		id core.WithheldID
	}{"by a tool": {w.agent, tool}, "without an agent": {stated, api}} {
		a, err := w.svc.Request(w.ctx, c.p, c.id)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		w.tokens.Stated = c.p.WithoutAgent
		w.approve(a.ID)
		if _, err := w.p.ExecuteApproved(w.ctx, w.wsp, a.ID); err != nil || w.stored(c.id) {
			t.Errorf("%s: %v, still stored %v", name, err, w.stored(c.id))
		}
	}
}

// Without the connector's manifest nobody can say whether a rule keeps the caller off, so nothing is released, also not what was approved
// already. The person hears why, and the value stays.
func TestNothingIsReleasedWithoutTheConnector(t *testing.T) {
	w := newWorld(t)
	vals := w.filtered("the launch plans")
	w.tx(func(q *store.Queries) error {
		return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session, Call: core.CallID(ids.New(ids.PrefixCall)),
			Connection: w.con.Ref.ID, Way: manifest.WayTool}, core.CameBy(w.con.Ref.ID, ""), vals)
	})
	id := core.WithheldID(vals[0].ID)
	a, err := w.svc.Request(w.ctx, w.agent, id)
	if err != nil {
		t.Fatal(err)
	}
	w.approve(a.ID)
	w.gone = true
	_, late := w.p.ExecuteApproved(w.ctx, w.wsp, a.ID)
	_, anew := w.svc.Request(w.ctx, w.agent, id)
	for when, err := range map[string]error{"approved before": late, "asked for now": anew} {
		if code(err) != problem.Conflict || !strings.Contains(err.Error(), "no connector github@1 any more") {
			t.Errorf("%s: %v", when, err)
		}
	}
	if !w.stored(id) {
		t.Error("the value is gone")
	}
}
