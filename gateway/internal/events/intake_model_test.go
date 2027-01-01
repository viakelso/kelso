package events

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"

	"pgregory.net/rapid"
)

// A full event carries the subject's title and URL and the actor id when they survive the subscriber's screening of the
// item; a title screening changed is left out; a thin event has none of them.
func TestIntakeSurface(t *testing.T) {
	f := newFed(t)
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", map[string]any{"author": "u-17"}))))
	evs := f.read(f.p, f.sub)
	if len(evs) != 1 || evs[0].Subject.Title != "Issue 1" || evs[0].Subject.URL != "https://code.example/issues/1" ||
		evs[0].Actor == nil || evs[0].Actor.ID != "u-17" || evs[0].Actor.Trusted {
		t.Fatalf("event = %+v", evs)
	}
	f.ackAll(f.p, f.sub)
	otp := "Your verification code is 482913, it expires in ten minutes, do not share it with anyone at all."
	f.send(batch(f.wt.Source, 1, 2, false, page(issue(2, "2026-12-01T10:00:00Z", "", map[string]any{"title": otp}))))
	evs = f.read(f.p, f.sub)
	if len(evs) != 1 || evs[0].Subject.Title != "" || strings.Contains(string(evs[0].Item), "482913") {
		t.Fatalf("screened title leaked: %+v", evs)
	}
}

// roleRules is a data-rule configuration that varies by principal: viewers lose the notes, an app has the body masked.
type roleRules struct{}

func (roleRules) FilterConnection(_ context.Context, _ core.Principal, def core.OpDef) (screen.Connection, error) {
	c := pipeline.DefaultFilterConnection(def.Connection, "")
	c.Rules = []screen.DataRule{
		{Name: "viewer-notes", Match: screen.Match{Path: "items[*].notes", Principal: &screen.PrincipalMatch{Roles: []string{"viewer"}}},
			Action: screen.ActionDrop},
		{Name: "board-body", Match: screen.Match{Path: "items[*].body", Principal: &screen.PrincipalMatch{Apps: []string{"app_board"}}},
			Action: screen.ActionMask},
	}
	return c, nil
}

// modelSub is one generated subscriber.
type modelSub struct {
	p      core.Principal
	sub    core.SubscriptionID
	events []string
	thin   bool
	denied bool
	watch  core.Watch
}

// Property: with several subscribers of different roles, apps, event sets and content, under data rules that differ by
// principal, and with policy denying some of them, every subscriber gets exactly the events an independent model
// predicts: its event types only, none when policy denies its watch, and for full subscriptions the item exactly as a
// read of the whole page would return it for that subscriber (the page screened as one multi-item read result, the item
// at its position).
func TestIntakeSubscribersModel(t *testing.T) {
	w := newWorld(t)
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), Filters: roleRules{}, Audit: w.audit,
		Tx: w.st.WithWorkspace, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	w.intake.cfg.Screen = pl
	w.watches.cfg.Limits.PerWorkspace, w.watches.cfg.Limits.PerOwner = 10000, 10000
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	g := k.Manifest.RateGroups["rest"]
	g.RPS *= 2 // the workspace's source and one for each app
	k.Manifest.RateGroups["rest"] = g
	pad := " — padding so the field is long enough to be screened as free text by the content filter."
	texts := []string{"plain words", "Your verification code is 771204", "key AKIA" + strings.Repeat("Q", 16),
		"call me at +1 415 555 0100", "nothing to see"}
	kinds := []string{"", "close", "comment"}
	allEvents := []string{"issue.updated", "issue.closed", "issue.commented"}
	// cli and desk are no apps: they share the workspace's source, each app has its own.
	clients := []string{"cli", "desk", "app_board", "app_x"}
	seq := 0
	pv := 0
	rapid.Check(t, func(rt *rapid.T) {
		seq++
		root := w.newUser()
		n := rapid.IntRange(1, 4).Draw(rt, "subscribers")
		order := rapid.Permutation(clients).Draw(rt, "clients")
		var subs []*modelSub
		denied := map[string]bool{}
		for i := range n {
			roles := rapid.SliceOfDistinct(rapid.SampledFrom([]string{"viewer", "dev"}), rapid.ID[string]).Draw(rt, "roles")
			app := order[i]
			if !strings.HasPrefix(app, "app_") {
				app = ""
			}
			p := w.user(root, app, roles...)
			p.ClientID = order[i]
			evs := rapid.SliceOfNDistinct(rapid.SampledFrom(allEvents), 1, 3, rapid.ID[string]).Draw(rt, "events")
			thin := rapid.Bool().Draw(rt, "thin")
			content := "full"
			if thin {
				content = "none"
			}
			ms := &modelSub{p: p, sub: w.subscription(p, content), events: evs, thin: thin,
				denied: rapid.Float64Range(0, 1).Draw(rt, "deny") < 0.25}
			if ms.denied {
				denied[p.ClientID] = true
			}
			w.policy.Func = nil
			ms.watch = w.mustCreate(p, ms.sub, map[string]any{"project": 1000 + seq}, evs...)
			subs = append(subs, ms)
		}
		// Policy changes: the denied subscribers' watches pause.
		pv++
		w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
			if d.Ctx != nil && d.Ctx.Watch && denied[d.Principal.ClientID] {
				return core.Decision{Outcome: core.OutcomeDeny}
			}
			return core.Decision{Outcome: core.OutcomeAllow}
		}
		if _, err := w.watches.Reevaluate(w.ctx, w.wsp, [32]byte{byte(pv), byte(pv >> 8), 7}); err != nil {
			rt.Fatal(err)
		}
		live := map[core.SourceID]bool{} // each source, and whether a watch that isn't denied uses it
		for _, s := range subs {
			if _, known := live[s.watch.Source]; s.denied && !known {
				live[s.watch.Source] = false
			}
			if !s.denied {
				got, err := w.watches.Get(w.ctx, s.p, s.watch.ID)
				if err != nil {
					rt.Fatal(err)
				}
				live[got.Source] = true
			}
		}
		// One page of random issues.
		m := rapid.IntRange(1, 5).Draw(rt, "items")
		items := make([]json.RawMessage, m)
		types := make([]string, m)
		for i := range items {
			k := rapid.SampledFrom(kinds).Draw(rt, "kind")
			types[i] = map[string]string{"": "issue.updated", "close": "issue.closed", "comment": "issue.commented"}[k]
			items[i] = issue(i+1, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(seq)*time.Minute).
				Format(time.RFC3339), k, map[string]any{
				"body":  rapid.SampledFrom(texts).Draw(rt, "body") + pad,
				"notes": rapid.SampledFrom(texts).Draw(rt, "notes") + pad,
			})
		}
		w.sync()
		for src, used := range live {
			ack, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", batch(src, 1, uint64(seq), false, page(items...)))
			if err != nil || ack.GetRejected() != !used || (!used && ack.GetReason() != RejectForeignSource) {
				// With every watch of it denied a source is gone: its batches are refused as foreign.
				rt.Fatalf("batch (used %v): %+v %v", used, ack, err)
			}
		}
		for _, s := range subs {
			got := w.readService(s.p, s.sub)
			w.ackAll(s.p, s.sub)
			var want []int
			if !s.denied {
				for i, typ := range types {
					if slices.Contains(s.events, typ) {
						want = append(want, i)
					}
				}
			}
			if len(got) != len(want) {
				rt.Fatalf("%s (denied %v, events %v): %d events, want %d", s.p.ClientID, s.denied, s.events, len(got), len(want))
			}
			if len(want) == 0 {
				continue
			}
			def, _, err := w.cat.Resolve(w.ctx, s.p, string(w.con), testOp, 1)
			if err != nil {
				rt.Fatal(err)
			}
			list, _ := json.Marshal(map[string]any{"items": items})
			read, err := pl.ScreenItems(w.ctx, s.p, core.SessionRef{}, def, list, pipeline.ScreenOpts{})
			if err != nil {
				rt.Fatal(err)
			}
			var readItems struct{ Items []json.RawMessage }
			if err := json.Unmarshal(read.Output, &readItems); err != nil || len(readItems.Items) != m {
				rt.Fatalf("read result: %s", read.Output)
			}
			for j, i := range want {
				e := got[j]
				if e.Type != types[i] || e.Subject.ID != fmt.Sprint(i+1) {
					rt.Fatalf("%s event %d = %s %s, want %s %d", s.p.ClientID, j, e.Type, e.Subject.ID, types[i], i+1)
				}
				if s.thin {
					if e.Item != nil || e.Subject.Title != "" || e.Subject.Ref != "" {
						rt.Fatalf("thin event carries content: %+v", e)
					}
					continue
				}
				if !jsonEqual(t, e.Item, readItems.Items[i]) {
					rt.Fatalf("%s %v item %d:\nevent %s\nread  %s", s.p.ClientID, s.p.Roles, i, e.Item, readItems.Items[i])
				}
			}
		}
		for _, s := range subs {
			if err := w.watches.Delete(w.ctx, s.p, s.watch.ID); err != nil {
				rt.Fatal(err)
			}
		}
	})
}

// readService returns the service events queued for sub (system events, such as watch.paused, left out).
func (w *world) readService(p core.Principal, sub core.SubscriptionID) []Body {
	w.t.Helper()
	pg, err := w.sink.Read(w.ctx, p, sub, "", 1000, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []Body
	for _, e := range pg.Events {
		var probe struct {
			Subject json.RawMessage `json:"subject"`
		}
		if err := json.Unmarshal(e, &probe); err != nil {
			w.t.Fatal(err)
		}
		if len(probe.Subject) > 0 && probe.Subject[0] == '"' {
			continue // a system event: its subject is an id string
		}
		var b Body
		if err := json.Unmarshal(e, &b); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}
