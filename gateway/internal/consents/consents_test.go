package consents_test

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
)

const con, app = core.ConnectionID("con_a"), "app_planner"

func slot(mode appuse.Mode, pasted bool, entries ...appuse.SlotEntry) appuse.Slot {
	return appuse.Slot{Mode: mode, Occupied: true, Pasted: pasted, Caller: appuse.CallerNamed, Scopes: []string{"read", "write"}, Entries: entries}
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
					if _, err := known.ToCome(core.SlotUse{Connection: con, Consumer: who, Scopes: scopes}); err != nil {
						t.Errorf("%s, %s, for %s with %v: %v", mode, name, who, scopes, err)
					}
				}
				if err := known.Kept(core.CameBy(con, who)); err != nil {
					t.Errorf("%s, %s, kept for %s: %v", mode, name, who, err)
				}
			}
		}
	}
}

// Content goes when whoever it came for withdrew from a slot that brought some of it. What the connection's other slots say, and
// which of them a call would use now, doesn't matter.
func TestContentFollowsTheSlotsItCameBy(t *testing.T) {
	agreed, withdrawn := slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true}), slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true, Withdrawn: true})
	emptied := withdrawn
	emptied.Occupied = false
	for name, c := range map[string]struct {
		slots    map[string]appuse.Slot
		of       []string
		withheld bool
	}{
		"its own slot":                       {map[string]appuse.Slot{"default": withdrawn}, nil, true},
		"another slot of the connection":     {map[string]appuse.Slot{"mcp": withdrawn, "default": agreed}, nil, false},
		"the sign-in for the tools":          {map[string]appuse.Slot{"mcp": withdrawn, "default": agreed}, []string{"mcp"}, true},
		"which was removed since":            {map[string]appuse.Slot{"mcp": emptied, "default": agreed}, []string{"mcp"}, true},
		"it was empty then, and is used now": {map[string]appuse.Slot{"mcp": agreed, "default": withdrawn}, []string{"default"}, true},
		"one of both":                        {map[string]appuse.Slot{"mcp": agreed, "default": withdrawn}, []string{"mcp", "default"}, true},
		"another connection has withdrawn":   {nil, nil, false},
		"a caller that nobody knows by now":  {map[string]appuse.Slot{"default": {Mode: appuse.Hosted, Entries: withdrawn.Entries}}, nil, true},
	} {
		k := consents.Known{con: c.slots, "con_b": {"default": withdrawn}}
		err := k.Kept(core.CameBy(con, grant.ConsumerPrograms, c.of...))
		if got := consents.Withheld(err) != nil; got != c.withheld || !got && err != nil {
			t.Errorf("%s: %v, want withheld %v", name, err, c.withheld)
		}
	}
}

// Who was permitted keeps what they fetched, until they withdraw or people agree for others only: that the credential holds more
// than they agreed to refuses them a new call, and is nobody's withdrawal.
func TestOnlyAWithdrawalWithholds(t *testing.T) {
	for name, s := range map[string]appuse.Slot{
		"the sign-in gave more than they use": slot(appuse.Hosted, false, appuse.SlotEntry{Apps: []string{app}, Scopes: []string{"read"}}),
	} {
		k := consents.Known{con: {"default": s}}
		if _, err := k.ToCome(core.SlotUse{Connection: con, Consumer: app}); consents.Withheld(err) == nil {
			t.Errorf("%s: a new call: %v", name, err)
		}
		if err := k.Kept(core.CameBy(con, app)); err != nil {
			t.Errorf("%s: what they have: %v", name, err)
		}
	}
}

// A call uses the first of its slots that holds a credential, whoever may use that one.
func TestACallToComeUsesTheFirstOccupiedSlot(t *testing.T) {
	free := slot(appuse.Hosted, false)
	agreed, withdrawn := slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true}), slot(appuse.Hosted, false, appuse.SlotEntry{Workspace: true, Withdrawn: true})
	emptied := withdrawn
	emptied.Occupied = false
	for name, c := range map[string]struct {
		slots   map[string]appuse.Slot
		used    string
		refused bool
	}{
		"nothing is known":               {nil, "", false},
		"the first":                      {map[string]appuse.Slot{"mcp": withdrawn, "default": agreed}, "mcp", true},
		"the first, which refuses none":  {map[string]appuse.Slot{"mcp": free, "default": withdrawn}, "mcp", false},
		"only the second is there":       {map[string]appuse.Slot{"default": withdrawn}, "default", true},
		"the first was emptied":          {map[string]appuse.Slot{"mcp": emptied, "default": agreed}, "default", false},
		"nothing is left but the record": {map[string]appuse.Slot{"mcp": emptied}, "mcp", true},
	} {
		used, err := consents.Known{con: c.slots}.ToCome(core.SlotUse{Connection: con, Slots: []string{"mcp", "default"}, Consumer: grant.ConsumerPrograms})
		if used != c.used || (consents.Withheld(err) != nil) != c.refused {
			t.Errorf("%s: by %q, %v, want %q, refused %v", name, used, err, c.used, c.refused)
		}
	}
}

// Content that was kept without what it came by isn't handed out, and isn't called withdrawn either.
func TestWithoutAnOriginNothingIsHandedOut(t *testing.T) {
	for _, o := range []core.Origin{{}, {Consumer: app}, {Connection: con, NoService: true}} {
		if err := (consents.Known{}).Kept(o); err == nil || consents.Withheld(err) != nil {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if err := (consents.Known{}).Kept(core.OfNoService()); err != nil {
		t.Errorf("kelso's own: %v", err)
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

// An absent broker report is no permission for a use tied to the app, even though untied uses remain available.
func TestATiedHistoryNeedsABrokerReport(t *testing.T) {
	for _, slots := range [][]string{nil, {"mcp", "default"}} {
		_, err := (consents.Known{}).ToCome(core.SlotUse{Connection: con, Consumer: grant.ConsumerPrograms, Slots: slots, History: true})
		if w := consents.Withheld(err); w == nil || w.Reason != string(consents.BrokerStateUnknown) || !strings.Contains(w.Detail, "check whether its broker is connected") {
			t.Fatalf("unreported history: %v", err)
		}
	}
}

// Unreadable state, unknown ownership, and a known own app that is closed need different remedies.
func TestHistoryRefusalsSayWhatIsKnown(t *testing.T) {
	for name, tc := range map[string]struct {
		slot appuse.Slot
		why  appuse.Reason
		text string
	}{
		"unreadable list": {appuse.Slot{NoList: true, App: appuse.OwnApp}, consents.BrokerStateUnknown, "check whether its broker is connected"},
		"unknown app":     {appuse.Slot{Mode: appuse.Hosted, Pasted: true}, appuse.AppNotVerified, "app behind this connection isn't known"},
		"known own app":   {appuse.Slot{Mode: appuse.Hosted, App: appuse.OwnApp}, appuse.OwnAppNotEnabled, "whoever runs kelso can open it"},
	} {
		k := consents.Known{con: {"default": tc.slot}}
		_, err := k.ToCome(core.SlotUse{Connection: con, Consumer: grant.ConsumerPrograms, History: true})
		w := consents.Withheld(err)
		if w == nil || w.Reason != string(tc.why) || !strings.Contains(w.Detail, tc.text) {
			t.Errorf("%s: %v", name, err)
		}
		if tc.slot.NoList && k.App(core.SlotUse{Connection: con}) != "" {
			t.Errorf("%s: claims to know the app", name)
		}
	}
}

// A future app classification remains unknown in the public ability rather than escaping the API's enum.
func TestAnUnknownAppClassificationIsNotShown(t *testing.T) {
	for _, whose := range []appuse.Whose{"", "future", appuse.OwnApp, appuse.SharedApp, appuse.SoleApp, appuse.OtherApp} {
		k := consents.Known{con: {"default": {App: whose, Occupied: true}}}
		want := whose
		if whose == "future" {
			want = ""
		}
		if got := k.App(core.SlotUse{Connection: con}); got != want {
			t.Errorf("%q: shown as %q", whose, got)
		}
	}
}
