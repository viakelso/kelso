package events

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Events wait at the gateway. When the consent is withdrawn for whoever they came for, they are dropped, and the reader gets a
// gap that says so and who can change it, instead of a silence that looks like a service where nothing happens. That is so too
// for what an earlier read held back. After they agreed again new ones come.
func TestEventsOfAWithdrawnConsentAreAGap(t *testing.T) {
	for name, held := range map[string]bool{"queued": false, "held back by the policy before": true} {
		t.Run(name, func(t *testing.T) {
			f := newFed(t)
			set := func(withdrawn bool) {
				storetest.SetConsents(t, f.db, string(f.wsp), string(f.con), "default", storetest.Consents(withdrawn, "app_planner"))
			}
			item := func(id int) json.RawMessage {
				return issue(id, "2026-12-01T10:00:00Z", "", map[string]any{"body": "the launch plans"})
			}
			send := func(seq uint64, items ...json.RawMessage) {
				t.Helper()
				if ack := f.send(batch(f.wt.Source, 1, seq, false, page(items...))); ack.GetRejected() {
					t.Fatalf("batch rejected: %s", ack.GetReason())
				}
			}
			set(false)
			send(1, item(1), item(2))
			if held {
				f.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no"}}
				}
				if got := f.readRaw(f.p, f.sub); len(got) != 0 {
					t.Fatalf("against the policy: %v", got)
				}
				f.policy.Func = nil
			}
			set(true)
			var got []map[string]any
			for range 2 { // the gap is written by the read that drops
				if got = f.readRaw(f.p, f.sub); len(got) > 0 {
					break
				}
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var gaps []struct {
				Data struct {
					Reason  string `json:"reason"`
					Dropped int    `json:"dropped"`
					Sources []struct {
						Withheld *core.Withheld `json:"withheld"`
					} `json:"sources"`
				} `json:"data"`
			}
			if err := json.Unmarshal(b, &gaps); err != nil {
				t.Fatal(err)
			}
			if len(gaps) != 1 || gaps[0].Data.Reason != gapWithheld || gaps[0].Data.Dropped != 2 || len(gaps[0].Data.Sources) != 1 ||
				strings.Contains(string(b), "launch plans") {
				t.Fatalf("withdrawn: %s", b)
			}
			if why := gaps[0].Data.Sources[0].Withheld; why == nil || why.Reason != string(appuse.NotAuthorizedForConsumer) || why.Detail == "" {
				t.Errorf("the gap says %s", b)
			}

			set(false)
			send(2, item(3))
			var ids []any
			for _, e := range f.readRaw(f.p, f.sub) {
				if s, _ := e["subject"].(map[string]any); s != nil {
					ids = append(ids, s["id"])
				}
			}
			if len(ids) != 1 || ids[0] != "3" {
				t.Errorf("after they agreed again: %v", ids)
			}
		})
	}
}

// Events come by the connection's credential or, where the service sends them, by that of the stream. They go when whoever they
// came for withdrew from one of these, and not because of what only a new read needs.
func TestEventsAreDecidedByTheSlotsOfTheirSource(t *testing.T) {
	w := newWorld(t)
	k := &Kind{Manifest: &manifest.Manifest{Ops: []manifest.Op{{ID: testOp, Version: 1, Scopes: []string{"history"}}},
		Streams: []manifest.Stream{{Kind: "socket", Slot: "app_token"}, {Kind: "other", Slot: "other_token"}}}}
	k.Spec.Op, k.Spec.Stream = testOp+"@1", "socket"
	slot := func(e ...appuse.SlotEntry) appuse.Slot {
		return appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, Scopes: []string{"history", "read"}, Entries: e}
	}
	const app = "app_planner"
	all, withdrawn := slot(appuse.SlotEntry{Workspace: true}), slot(appuse.SlotEntry{Workspace: true, Withdrawn: true})
	for name, c := range map[string]struct {
		slots    map[string]appuse.Slot
		consumer string
		withheld bool
	}{
		"nothing is known":                 {nil, "", false},
		"agreed":                           {map[string]appuse.Slot{"default": all, "app_token": all}, "", false},
		"withdrawn":                        {map[string]appuse.Slot{"default": withdrawn}, "", true},
		"withdrawn for the stream":         {map[string]appuse.Slot{"default": all, "app_token": withdrawn}, "", true},
		"withdrawn for another stream":     {map[string]appuse.Slot{"default": all, "other_token": withdrawn}, "", false},
		"a product withdrew":               {map[string]appuse.Slot{"default": slot(appuse.SlotEntry{Apps: []string{app}, Withdrawn: true})}, app, true},
		"which isn't the programs":         {map[string]appuse.Slot{"default": slot(appuse.SlotEntry{Workspace: true}, appuse.SlotEntry{Apps: []string{app}, Withdrawn: true})}, "", false},
		"agreed for a product only":        {map[string]appuse.Slot{"default": slot(appuse.SlotEntry{Apps: []string{app}})}, "", true},
		"it has fewer scopes by now":       {map[string]appuse.Slot{"default": slot(appuse.SlotEntry{Apps: []string{app}, Scopes: []string{"read"}})}, app, false},
		"for the programs, as it was said": {map[string]appuse.Slot{"default": withdrawn}, grant.ConsumerPrograms, true},
	} {
		storetest.DropConsents(t, w.db, string(w.con))
		for slot, s := range c.slots {
			storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), slot, s)
		}
		err := w.watches.permitted(w.ctx, w.wsp, k, store.WatchArgsOfSourceRow{ConnectionID: string(w.con), Consumer: c.consumer})
		if got := consents.Withheld(err); (got != nil) != c.withheld || !c.withheld && err != nil {
			t.Errorf("%s: %v, want withheld %v", name, err, c.withheld)
		}
	}
}
