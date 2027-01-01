package appuse

import (
	"testing"

	"viakelso.com/kelso/pkg/grant"
)

// What somebody has goes when they withdrew, or may have, and when people agreed for others only. Nothing else that refuses them a
// new use counts.
func TestWhatCameByASlotIsKept(t *testing.T) {
	const app, other = "app_planner", "app_other"
	workspace := func(withdrawn bool) SlotEntry { return SlotEntry{Workspace: true, Withdrawn: withdrawn} }
	product := func(withdrawn bool, apps ...string) SlotEntry { return SlotEntry{Apps: apps, Withdrawn: withdrawn} }
	named := func(e ...SlotEntry) Slot { return Slot{Mode: Hosted, Caller: CallerNamed, Entries: e} }
	sole := func(e ...SlotEntry) Slot { return Slot{Mode: Hosted, Caller: CallerSole, Entries: e} }
	for name, c := range map[string]struct {
		slot   Slot
		signed string
		want   bool
	}{
		"nobody":                                {named(), app, false},
		"the workspace, for its programs":       {named(workspace(true)), grant.ConsumerPrograms, true},
		"the workspace, for a person":           {named(workspace(true)), grant.ConsumerKelso, true},
		"the workspace, for a product":          {named(workspace(true), product(false, app)), app, false},
		"a product":                             {named(workspace(false), product(true, app)), app, true},
		"a product, for another":                {named(product(true, app), product(false, other)), other, false},
		"a product, for one without an entry":   {named(product(true, app)), other, true},
		"a product, for the programs":           {named(product(true, app)), grant.ConsumerPrograms, true},
		"one that the list no longer names":     {named(product(true)), app, true},
		"the same, for a product it does":       {named(product(true), product(false, app)), app, false},
		"somebody, and nobody knows who asks":   {named(product(true, app), workspace(false)), "", true},
		"nobody, and nobody knows who asks":     {named(workspace(false)), "", false},
		"a later sign-in is another product's":  {named(product(false, other)), app, true},
		"the same, where one runs it here":      {Slot{Mode: Standalone, Caller: CallerNamed, Entries: []SlotEntry{product(false, other)}}, app, false},
		"another product withdrew before":       {named(SlotEntry{Apps: []string{other}, Withdrawn: true, Earlier: true}), app, false},
		"the list no longer names any":          {named(product(false)), app, false},
		"the credential has more than agreed":   {Slot{Mode: Hosted, Caller: CallerNamed, Scopes: []string{"read", "write"}, Entries: []SlotEntry{{Apps: []string{app}, Scopes: []string{"read"}}}}, app, false},
		"nobody knows what the credential has":  {Slot{Mode: Hosted, Caller: CallerNamed, Entries: []SlotEntry{{Apps: []string{app}, Scopes: []string{"read"}}}}, app, false},
		"somebody, without the host's list":     {Slot{NoList: true, Caller: CallerNamed, Entries: []SlotEntry{product(true, other)}}, app, true},
		"the one consumer":                      {sole(SlotEntry{Sole: true, Withdrawn: true}), app, true},
		"another than the one consumer":         {sole(product(true), SlotEntry{Sole: true}), app, false},
		"somebody, and it says a later caller":  {Slot{Caller: "later", Entries: []SlotEntry{product(true, other)}}, app, true},
		"the workspace, where one runs it here": {Slot{Mode: Standalone, Caller: CallerNamed, Entries: []SlotEntry{workspace(true)}}, grant.ConsumerPrograms, true},
	} {
		if got := c.slot.Kept(c.signed); (got == NotAuthorizedForConsumer) != c.want || !c.want && got != Permitted {
			t.Errorf("%s: %q, want withheld %v", name, got, c.want)
		}
		// Whoever withdrew is refused a new use too, but for a product that the list doesn't name.
		if c.want && name != "one that the list no longer names" && c.slot.Decide(c.signed, UseFor(false, nil)) == Permitted {
			t.Errorf("%s: what they have is withheld, and a new use is permitted", name)
		}
	}
}
