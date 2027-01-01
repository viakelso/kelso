package routing_test

import (
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
)

// The gateway goes by what a broker said last of its own connections. A report that comes late, one of another broker and what
// a broker can't read or doesn't say change nothing, so content that was withheld doesn't come back by them.
func TestTheLastReportOfConsentsHolds(t *testing.T) {
	w := newWorld(t)
	brk, other, con := w.broker(), w.broker(), ids.New(ids.PrefixConnection)
	st := routing.NewState(w.st.WithWorkspace, nil)
	if _, err := sendReport(st, w.ctx, w.wsp, brk, 1, &brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{
		Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con, Object: record(t, con), Label: "work"}}}); err != nil {
		t.Fatal(err)
	}
	const app = "app_planner"
	slot := func(change func(*brokerv1.SlotConsents)) *brokerv1.SlotConsents {
		s := &brokerv1.SlotConsents{ConnectionId: con, Slot: "default", Caller: string(appuse.CallerNamed), Scopes: []string{"read"},
			Consents: []*brokerv1.SlotConsent{{Workspace: true, Scopes: []string{"read"}, Withdrawn: true}, {Apps: []string{app}, Scopes: []string{"read"}}}}
		if change != nil {
			change(s)
		}
		return s
	}
	agreed := slot(func(s *brokerv1.SlotConsents) { s.Consents[0].Withdrawn = false })
	unreadable := &brokerv1.SlotConsents{ConnectionId: con, Slot: "default", Unreadable: true}
	elsewhere := &brokerv1.SlotConsents{ConnectionId: "not an id", Slot: "default"}
	for _, step := range []struct {
		name          string
		brk           core.BrokerID
		run           int64
		number        uint64
		slots         []*brokerv1.SlotConsents
		programs, app appuse.Reason
	}{
		{"nothing said yet", brk, 1, 0, nil, appuse.Permitted, appuse.Permitted},
		{"withdrawn", brk, 1, 2, []*brokerv1.SlotConsents{elsewhere, slot(nil)}, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"an earlier one comes late", brk, 1, 1, []*brokerv1.SlotConsents{agreed}, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"a broker from before says nothing", brk, 1, 0, nil, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"another broker", other, 1, 9, []*brokerv1.SlotConsents{agreed}, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"another broker has nothing", other, 1, 10, nil, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"it doesn't open", brk, 1, 3, []*brokerv1.SlotConsents{unreadable}, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"agreed again", brk, 1, 4, []*brokerv1.SlotConsents{agreed}, appuse.Permitted, appuse.Permitted},
		{"a caller that this gateway doesn't know", brk, 1, 5, []*brokerv1.SlotConsents{slot(func(s *brokerv1.SlotConsents) { s.Caller = "later" })},
			appuse.NotAuthorizedForConsumer, appuse.NotAuthorizedForConsumer},
		{"no entry is left", brk, 1, 6, nil, appuse.Permitted, appuse.Permitted},
		{"after a restart", brk, 2, 1, []*brokerv1.SlotConsents{slot(nil)}, appuse.NotAuthorizedForConsumer, appuse.Permitted},
		{"one from before the restart", brk, 1, 7, nil, appuse.NotAuthorizedForConsumer, appuse.Permitted},
	} {
		r := &brokerv1.StateReport{}
		if step.number > 0 {
			r.Consents = &brokerv1.ConsentReport{Number: step.number, Slots: step.slots}
		}
		if _, err := sendReport(st, w.ctx, w.wsp, step.brk, step.run, r); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		for consumer, want := range map[string]appuse.Reason{grant.ConsumerPrograms: step.programs, app: step.app} {
			w.q(func(q *store.Queries) error {
				err := consents.Check(w.ctx, q, w.wsp, core.Origin{Connection: core.ConnectionID(con), Consumer: consumer, Scopes: []string{"read"}})
				got := consents.Withheld(err)
				if want == appuse.Permitted && err != nil || want != appuse.Permitted && (got == nil || got.Reason != string(want) || got.Detail == "") {
					t.Errorf("%s: for %s: %+v (%v), want %q", step.name, consumer, got, err, want)
				}
				return nil
			})
		}
	}
}
