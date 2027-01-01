package consents_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
)

const con, app = core.ConnectionID("con_a"), "app_planner"

func slot(mode appuse.Mode, pasted bool, entries ...appuse.SlotEntry) appuse.Slot {
	return appuse.Slot{Mode: mode, Pasted: pasted, Caller: appuse.CallerNamed, Scopes: []string{"read", "write"}, Entries: entries}
}

// Somebody with an OAuth app of their own or a pasted token, whose agents may do everything, notices nothing of the consents:
// nothing that came by it is refused or withheld, whoever asks and whether or not the operation says which scopes it needs.
func TestAnOwnAppNeedsNobodysConsent(t *testing.T) {
	workspace := appuse.SlotEntry{Workspace: true, Scopes: []string{"read", "write"}}
	for _, mode := range []appuse.Mode{appuse.Standalone, appuse.Hosted} {
		for name, known := range map[string]consents.Known{
			"nothing was reported":         {},
			"a sign-in with their own app": {con: {"default": slot(mode, false, workspace)}},
			"a pasted token":               {con: {"default": slot(mode, true, workspace)}},
			"a token from before":          {con: {"default": slot(mode, true)}},
		} {
			for _, who := range []string{grant.ConsumerPrograms, grant.ConsumerKelso, app} {
				for _, scopes := range [][]string{nil, {"write"}} {
					if err := known.Check(core.Origin{Connection: con, Consumer: who, Scopes: scopes}); err != nil {
						t.Errorf("%s, %s, for %s with %v: %v", mode, name, who, scopes, err)
					}
				}
			}
		}
	}
}

// What a call brought by one of several slots follows the first that its broker knows, which is the one the broker used.
func TestContentFollowsTheSlotItCameBy(t *testing.T) {
	agreed, withdrawn := slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true}), slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true, Withdrawn: true})
	for name, c := range map[string]struct {
		slots    map[string]appuse.Slot
		of       []string
		withheld bool
	}{
		"its own slot":                      {map[string]appuse.Slot{"default": withdrawn}, nil, true},
		"the first":                         {map[string]appuse.Slot{"mcp": withdrawn, "default": agreed}, []string{"mcp", "default"}, true},
		"the second isn't asked":            {map[string]appuse.Slot{"mcp": agreed, "default": withdrawn}, []string{"mcp", "default"}, false},
		"the second, if nothing is in one":  {map[string]appuse.Slot{"default": withdrawn}, []string{"mcp", "default"}, true},
		"another slot of the connection":    {map[string]appuse.Slot{"mcp": withdrawn}, nil, false},
		"another connection has withdrawn":  {nil, nil, false},
		"a caller that nobody knows by now": {map[string]appuse.Slot{"default": {Mode: appuse.Hosted, Entries: withdrawn.Entries}}, nil, true},
	} {
		k := consents.Known{con: c.slots, "con_b": {"default": withdrawn}}
		err := k.Check(core.Origin{Connection: con, Slots: c.of, Consumer: grant.ConsumerPrograms})
		if got := consents.Withheld(err) != nil; got != c.withheld || !got && err != nil {
			t.Errorf("%s: %v, want withheld %v", name, err, c.withheld)
		}
	}
}

// Only a refusal means withheld: a failure to read the consents must not look like a withdrawal.
func TestAFailureIsNoWithdrawal(t *testing.T) {
	for _, err := range []error{nil, errors.New("the database is away"), kelso.New("not_found", "connection")} {
		if w := consents.Withheld(err); w != nil {
			t.Errorf("%v: %+v", err, w)
		}
	}
	if w := consents.Withheld(consents.Refusal("a reason from later")); w == nil || w.Reason != "" || w.Detail == "" {
		t.Errorf("a reason that isn't known: %+v", w)
	}
}
