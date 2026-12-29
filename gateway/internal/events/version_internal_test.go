package events

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// A service event names its item's version, full and thin, a time in RFC 3339 form; its id hashes the connector's spelling.
// A variant changes the id and never shows; a version that isn't one is left out.
func TestSubjectVersion(t *testing.T) {
	const item, con = "gitlab.issue", "con_a"
	for _, tc := range []struct{ order, version, variant, hashed, shown string }{
		{manifest.VersionTime, "2026-12-06T09:12:03Z", "", "2026-12-06T09:12:03Z", "2026-12-06T09:12:03Z"},
		{manifest.VersionTime, "2026-12-06T09:12:03Z", "left", "2026-12-06T09:12:03Z#left", "2026-12-06T09:12:03Z"},
		{manifest.VersionTime, "2026-12-06T09:12:03.000+0200", "left", "2026-12-06T09:12:03.000+0200#left", "2026-12-06T09:12:03.000+02:00"},
		{manifest.VersionEquality, `"3181161784712000"`, "", `"3181161784712000"`, `"3181161784712000"`},
		{manifest.VersionFixed, "Sent Items/7/42", "", "Sent Items/7/42", ""},
	} {
		k := &Kind{Item: item, Spec: manifest.WatchSpec{Item: manifest.PollItem{VersionOrder: tc.order},
			Events: map[string]manifest.EventClass{"issue.updated": {Class: "activity"}}}}
		n, ok := checkEvent(k, con, kit.Event{Type: "issue.updated", Subject: kit.Subject{Type: item, ID: "7"},
			Version: tc.version, Variant: tc.variant, Item: json.RawMessage(`{}`)})
		if !ok {
			t.Fatalf("%+v: refused", tc)
		}
		if want, err := eventref.EventID(eventref.Item{Connection: con, Type: item, ID: "7", Version: tc.hashed}); err != nil || n.id != want {
			t.Errorf("%+v: id %s, want %s (%v)", tc, n.id, want, err)
		}
		for _, thin := range []bool{false, true} {
			b, err := eventBody(n, core.ConnectionRef{ID: con}, "gitlab.issue.changed", "wat_a", time.Unix(0, 0), thin,
				json.RawMessage(`{}`), &screen.Screening{}, core.TaintNone, surface{}, eventAttribution{})
			if err == nil && thin {
				b, err = thinEvent(b)
			}
			var got Body
			if err != nil || json.Unmarshal(b, &got) != nil || got.Subject.Version != tc.shown {
				t.Errorf("%+v, thin %v: %s, %v", tc, thin, b, err)
			}
		}
	}
}
