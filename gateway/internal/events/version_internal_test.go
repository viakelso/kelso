package events

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// A service event names its item's version, full and thin, a time in RFC 3339 form; its id hashes the connector's spelling.
// A declared variant changes the id and shows in changes, thin events included. Mail's version is the item's id: where it
// doesn't read as a version it is left out, since subject.id shows it.
func TestSubjectVersion(t *testing.T) {
	const item, con = "gitlab.issue", "con_a"
	for _, tc := range []struct{ order, id, version, variant, hashed, shown string }{
		{manifest.VersionTime, "7", "2026-12-06T09:12:03Z", "", "2026-12-06T09:12:03Z", "2026-12-06T09:12:03Z"},
		{manifest.VersionTime, "7", "2026-12-06T09:12:03Z", "left", "2026-12-06T09:12:03Z#left", "2026-12-06T09:12:03Z"},
		{manifest.VersionTime, "7", "2026-12-06T09:12:03.000+0200", "left", "2026-12-06T09:12:03.000+0200#left", "2026-12-06T09:12:03.000+02:00"},
		{manifest.VersionEquality, "7", `"3181161784712000"`, "", `"3181161784712000"`, `"3181161784712000"`},
		{manifest.VersionFixed, "Sent Items/7/42", "Sent Items/7/42", "", "Sent Items/7/42", ""},
		{manifest.VersionFixed, "INBOX/7/42", "INBOX/7/42", "", "INBOX/7/42", "INBOX/7/42"},
	} {
		k := &Kind{Item: item, Spec: manifest.WatchSpec{Item: manifest.PollItem{VersionOrder: tc.order},
			Events: map[string]manifest.EventClass{"issue.updated": {Class: "activity"}}, IDVariants: map[string]string{"left": manifest.IDVariantChanges}}}
		n, ok := checkEvent(k, con, kit.Event{Type: "issue.updated", Subject: kit.Subject{Type: item, ID: tc.id},
			Version: tc.version, Variant: tc.variant, Changes: changesWith(tc.variant), Item: json.RawMessage(`{}`)})
		if !ok {
			t.Fatalf("%+v: refused", tc)
		}
		if want, err := eventref.EventID(eventref.Item{Connection: con, Type: item, ID: tc.id, Version: tc.hashed}); err != nil || n.id != want {
			t.Errorf("%+v: id %s, want %s (%v)", tc, n.id, want, err)
		}
		for _, thin := range []bool{false, true} {
			b, err := eventBody(n, core.ConnectionRef{ID: con}, "gitlab.issue.changed", "wat_a", time.Unix(0, 0), thin,
				json.RawMessage(`{}`), &screen.Screening{}, core.TaintNone, surface{}, eventAttribution{})
			if err == nil && thin {
				b, err = thinEvent(b, n.mark)
			}
			var got Body
			if err != nil || json.Unmarshal(b, &got) != nil || got.Subject.Version != tc.shown || got.Subject.ID != tc.id {
				t.Errorf("%+v, thin %v: %s, %v", tc, thin, b, err)
			}
			want := changesWith(tc.variant)
			if thin && tc.variant == "" {
				want = nil
			} else if thin {
				want = []string{tc.variant}
			}
			if !slices.Equal(got.Changes, want) {
				t.Errorf("%+v, thin %v: changes %v, want %v", tc, thin, got.Changes, want)
			}
		}
	}
}

// changesWith are an event's changes: its variant, if any, and a changed field.
func changesWith(variant string) []string {
	if variant == "" {
		return []string{"status"}
	}
	return []string{variant, "status"}
}

// An event whose version it wouldn't show is dropped: its id hashes the version, and says nothing its event doesn't.
func TestVersionIsShown(t *testing.T) {
	const item = "gitlab.issue"
	for _, tc := range []struct {
		order, version string
		want           bool
	}{
		{manifest.VersionTime, "2026-12-06T09:12:03Z", true},
		{manifest.VersionTime, "2026-12-06", false},
		{manifest.VersionTime, "2026-13-06T09:12:03Z", false},
		{manifest.VersionFixed, "Sent Items/7/42", false},
		{manifest.VersionEquality, "a\tb", false},
		{manifest.VersionEquality, "é1", false},
		{manifest.VersionEquality, strings.Repeat("a", manifest.MaxItemVersionLen), true},
		{manifest.VersionEquality, strings.Repeat("a", manifest.MaxItemVersionLen+1), false},
		{manifest.VersionEquality, strings.Repeat("a", eventref.MaxFieldLen), false},
		{manifest.VersionEquality, "", false},
	} {
		k := &Kind{Item: item, Spec: manifest.WatchSpec{Item: manifest.PollItem{VersionOrder: tc.order},
			Events: map[string]manifest.EventClass{"issue.updated": {Class: "activity"}}}}
		if _, ok := checkEvent(k, "con_a", kit.Event{Type: "issue.updated", Subject: kit.Subject{Type: item, ID: "7"},
			Version: tc.version, Item: json.RawMessage(`{}`)}); ok != tc.want {
			t.Errorf("%s %.40q: kept %v", tc.order, tc.version, ok)
		}
	}
}

// The id of an event says nothing its event doesn't: an event whose variant its kind doesn't declare, or that doesn't
// show the declared one, is dropped.
func TestIDVariantIsDeclaredAndShown(t *testing.T) {
	const item = "gitlab.issue"
	class := manifest.EventClass{Class: "activity"}
	k := &Kind{Item: item, Spec: manifest.WatchSpec{Item: manifest.PollItem{VersionOrder: manifest.VersionTime},
		Events:     map[string]manifest.EventClass{"issue.updated": class, "issue.closed": class},
		IDVariants: map[string]string{"left": manifest.IDVariantChanges, "closed": "issue.closed"}}}
	for _, tc := range []struct {
		name, typ, variant string
		changes            []string
		want               bool
		mark               string
	}{
		{"none", "issue.updated", "", nil, true, ""},
		{"in changes", "issue.updated", "left", []string{"left"}, true, "left"},
		{"not in changes", "issue.updated", "left", []string{"status"}, false, ""},
		{"said by the type", "issue.closed", "closed", nil, true, ""},
		{"another type", "issue.updated", "closed", []string{"closed"}, false, ""},
		{"not declared", "issue.updated", "added/u1/eyes", []string{"added/u1/eyes"}, false, ""},
	} {
		n, ok := checkEvent(k, "con_a", kit.Event{Type: tc.typ, Subject: kit.Subject{Type: item, ID: "7"},
			Version: "2026-12-06T09:12:03Z", Variant: tc.variant, Changes: tc.changes, Item: json.RawMessage(`{}`)})
		if ok != tc.want || n.mark != tc.mark {
			t.Errorf("%s: kept %v with mark %q", tc.name, ok, n.mark)
		}
	}
}
