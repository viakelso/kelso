package events

// Withheld values of events are per subscriber.

import (
	"encoding/json"
	"regexp"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

var withheldMarker = regexp.MustCompile(`\[kelso:withheld bodies (w_[a-z2-7]+)\]`)

// Two subscriptions of one root share a source and a masking profile, so the intake screens each event once for
// both; a rule withholds the body. Each subscriber's body names its own withheld id, stored for its own
// subscription in the real store: the batch is accepted (no duplicate key wedges the source), and neither
// subscription can release the other's value.
func TestIntakeWithheldPerSubscriber(t *testing.T) {
	f := newFed(t)
	sub2 := f.subscription(f.p, "full")
	w2 := f.mustCreate(f.p, sub2, project42, "issue.updated", "issue.closed", "issue.commented")
	f.sync()
	if w2.Source != f.wt.Source {
		t.Fatal("one root's watches of one project should share a source")
	}
	rules := []screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "items[*].body"}, Action: screen.ActionWithhold}}
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: f.cat, Runtime: &fakes.OpRuntime{}, Policy: f.policy,
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), Audit: f.audit, Tx: f.st.WithWorkspace, Clock: f.clock,
		FilterConfig: fakes.FilterConfig(func(core.WorkspaceID, core.ConnectionRef) (screen.Connection, error) {
			return screen.Connection{ID: string(f.con), Label: "code", Connector: "gitlab", Mode: "enforce", Rules: rules}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := content.New(content.Config{Tx: f.st.WithWorkspace, Keys: f.km, Audit: f.audit, Filter: filter.New(), Clock: f.clock,
		Manifest: func(string, int) (*manifest.Manifest, bool) { return &manifest.Manifest{}, true }})
	if err != nil {
		t.Fatal(err)
	}
	f.intake.cfg.Screen, f.intake.cfg.Withheld = pl, svc

	ack := f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", map[string]any{"body": "the launch plans"}))))
	if ack.GetRejected() {
		t.Fatalf("batch rejected: %s", ack.GetReason())
	}
	type got struct {
		event string
		id    core.WithheldID
	}
	of := func(sub core.SubscriptionID) got {
		t.Helper()
		evs := f.read(f.p, sub)
		if len(evs) != 1 {
			t.Fatalf("%s got %d events", sub, len(evs))
		}
		var item map[string]any
		if err := json.Unmarshal(evs[0].Item, &item); err != nil {
			t.Fatal(err)
		}
		body, _ := item["body"].(string)
		m := withheldMarker.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s body %q", sub, body)
		}
		return got{event: evs[0].ID, id: core.WithheldID(m[1])}
	}
	a, b := of(f.sub), of(sub2)
	if a.id == b.id || a.event != b.event {
		t.Fatalf("subscribers share withheld id %s (events %s, %s)", a.id, a.event, b.event)
	}
	release := func(sub core.SubscriptionID, id core.WithheldID) error {
		var err error
		f.q(func(q *store.Queries) error {
			_, err = svc.Release(f.ctx, q, f.wsp, core.WithheldOwner{Subscription: sub, Event: a.event}, id)
			return nil
		})
		return err
	}
	if err := release(sub2, a.id); codeOf(err) != problem.NotFound {
		t.Fatalf("another subscription released the first's value: %v", err)
	}
	if err := release(f.sub, b.id); codeOf(err) != problem.NotFound {
		t.Fatalf("another subscription released the second's value: %v", err)
	}
	// The value is withheld like the event that it was taken out of, while whoever it came for has withdrawn.
	for _, withdrawn := range []bool{true, false} {
		storetest.SetConsents(t, f.db, string(f.wsp), string(f.con), "default", storetest.Consents(withdrawn, "app_planner"))
		if withdrawn {
			if err := release(f.sub, a.id); codeOf(err) != problem.UseNotPermitted {
				t.Fatalf("released after a withdrawal: %v", err)
			}
		}
	}
	// Not because nobody knows for whom it came.
	storetest.SetConsents(t, f.db, string(f.wsp), string(f.con), "default", appuse.Slot{Mode: appuse.Hosted, Caller: appuse.CallerNamed,
		Entries: []appuse.SlotEntry{{Workspace: true}, {Apps: []string{"app_planner"}, Withdrawn: true}}})
	for sub, id := range map[core.SubscriptionID]core.WithheldID{f.sub: a.id, sub2: b.id} {
		if err := release(sub, id); err != nil {
			t.Fatalf("%s releases its own value: %v", sub, err)
		}
	}
}
