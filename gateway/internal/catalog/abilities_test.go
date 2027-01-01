package catalog_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const longRead = "github.repo.activity.list"

func ptr[T any](v T) *T { return &v }

// What a connection says of whole histories is what its broker would answer, for whoever asks: the operation isn't offered where the
// broker would refuse it, and everything else is.
func TestHistories(t *testing.T) {
	own := appuse.SlotEntry{Workspace: true}
	hosted := appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, App: appuse.OwnApp, Entries: []appuse.SlotEntry{own}}
	with := func(change func(*appuse.Slot)) appuse.Slot { s := hosted; change(&s); return s }
	for name, c := range map[string]struct {
		slot     *appuse.Slot
		untied   bool
		consumer string
		scopes   []string
		want     catalog.Ability
	}{
		"nothing reported": {consumer: grant.ConsumerPrograms, want: catalog.Ability{Possible: true, Reason: string(consents.BrokerStateUnknown)}},
		"unreadable list": {slot: ptr(with(func(s *appuse.Slot) { s.NoList = true })), consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Reason: string(consents.BrokerStateUnknown)}},
		"unknown app, closed": {slot: ptr(with(func(s *appuse.Slot) { s.App = ""; s.Pasted = true })), consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Reason: string(appuse.AppNotVerified)}},
		"unknown app, opened": {slot: ptr(with(func(s *appuse.Slot) { s.App = ""; s.Pasted = true; s.OwnHistories = true })), consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Reason: string(appuse.AppNotVerified)}},
		"closed here": {slot: &hosted, consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Reason: string(appuse.OwnAppNotEnabled), App: appuse.OwnApp}},
		"opened": {slot: ptr(with(func(s *appuse.Slot) { s.OwnHistories = true })), consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Permitted: true, App: appuse.OwnApp}},
		"opened, for a product": {slot: ptr(with(func(s *appuse.Slot) { s.OwnHistories = true })), consumer: "app_planner",
			want: catalog.Ability{Possible: true, Reason: string(appuse.OwnAppOutsideProduct), App: appuse.OwnApp}},
		"somebody's own installation": {slot: ptr(with(func(s *appuse.Slot) { s.Mode = appuse.Standalone })), consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Permitted: true, App: appuse.OwnApp}},
		"a pasted token there": {slot: &appuse.Slot{Mode: appuse.Standalone, Occupied: true, Pasted: true}, consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Permitted: true}},
		"a service that ties nothing": {slot: &hosted, untied: true, consumer: grant.ConsumerPrograms,
			want: catalog.Ability{Possible: true, Permitted: true, App: appuse.OwnApp}},
		"a scope is missing": {slot: &hosted, consumer: grant.ConsumerPrograms, scopes: []string{"read"},
			want: catalog.Ability{Reason: catalog.AbilityMissingScope, Needed: []string{"history"}}},
	} {
		r := registryEdit(t, func(m *manifest.Manifest) {
			if !c.untied {
				m.TiedUses = []string{manifest.UseHistory}
			}
			for i := range m.Ops {
				if m.Ops[i].ID == longRead {
					m.Ops[i].Scopes = []string{"history"}
				}
			}
		})
		con := conn("con_a", "a", "shared", "", catalog.StatusActive)
		con.Scopes = c.scopes
		cat := catalog.New(r, conns{con, conn("con_off", "off", "shared", "", catalog.StatusDisabled)}, nil)
		cat.UseConsents(func(_ context.Context, _ core.WorkspaceID, cons ...core.ConnectionID) (consents.Known, error) {
			if !slices.Contains(cons, "con_a") {
				t.Errorf("%s: asked for %v", name, cons)
			}
			if c.slot == nil {
				return nil, nil
			}
			return consents.Known{"con_a": {"default": *c.slot}}, nil
		})
		p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}, ActsFor: c.consumer}
		all, err := cat.Histories(context.Background(), p, "con_a", "con_off")
		if err != nil {
			t.Fatal(err)
		}
		got := all["con_a"]
		if (got.Detail == "") != got.Permitted {
			t.Errorf("%s: permitted %v with %q", name, got.Permitted, got.Detail)
		}
		got.Detail = ""
		if got.Possible != c.want.Possible || got.Permitted != c.want.Permitted || got.Reason != c.want.Reason || got.App != c.want.App ||
			!slices.Equal(got.Needed, c.want.Needed) || len(all) != 1 {
			t.Errorf("%s: %+v of %d, want %+v", name, got, len(all), c.want)
		}
		ops, err := cat.Ops(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		offered := slices.ContainsFunc(ops, func(o core.OpDef) bool { return o.Op.ID == longRead })
		if offered != (got.Possible && got.Permitted) || !slices.ContainsFunc(ops, func(o core.OpDef) bool { return o.Op.ID == "github.issue.list" }) {
			t.Errorf("%s: %d ops, the long read among them %v", name, len(ops), offered)
		}
	}
}

// A connector without a long read for this account kind says so, whatever its broker reported.
func TestHistoriesNotSupported(t *testing.T) {
	r := registryEdit(t, func(m *manifest.Manifest) {
		for i := range m.Ops {
			if m.Ops[i].LongRead {
				m.Ops[i].Actors = []string{manifest.ActorBot}
			}
		}
	})
	got, err := catalog.New(r, conns{conn("con_a", "a", "shared", "", catalog.StatusActive)}, nil).Histories(context.Background(),
		core.Principal{Workspace: "wsp_x"}, "con_a")
	if a := got["con_a"]; err != nil || a.Possible || a.Permitted || a.Reason != catalog.AbilityNotSupported || !strings.Contains(a.Detail, "whole histories") {
		t.Errorf("%+v, %v", got, err)
	}
}
