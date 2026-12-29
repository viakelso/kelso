package filter_test

// what a withheld value carries to the store.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// Each withheld value carries the ttl of the rule that withheld it, for path rules and detector rules alike (a
// detector rule's marker names the detector's kind, not the rule), none for a rule without one; and whether it is a
// span's text or a field's JSON. (A ttl that doesn't parse fails the rules: everything is withheld unavailable.)
func TestWithheldValuesCarryTheirRule(t *testing.T) {
	rules := []screen.DataRule{
		{Name: "customer-emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionWithhold, TTL: "1h"},
		{Name: "titles", Match: screen.Match{Path: "title"}, Action: screen.ActionWithhold, TTL: "30m"},
		{Name: "notes", Match: screen.Match{Path: "notes"}, Action: screen.ActionWithhold},
	}
	out, _ := json.Marshal(map[string]any{"title": "Quarterly", "notes": "kept long",
		"body": "Please write to alice@example.com about the renewal next week."})
	f, _ := filter.New().FilterResponse(context.Background(), screen.Connection{ID: "con_x", Label: "x", Connector: "github",
		Mode: "enforce", Rules: rules}, screen.Op{ID: "github.issue.get", Version: 1, PrincipalKind: "agent"},
		screen.FieldMap{FreeText: []string{"body", "title", "notes"}}, out)
	got := map[string]screen.WithheldValue{}
	for _, v := range f.Withheld {
		got[v.Path] = v
	}
	if v := got["body"]; v.Reason != screen.KindEmail || v.TTL != time.Hour || !v.Span || string(v.Value) != "alice@example.com" {
		t.Errorf("detector rule's value: %+v", v)
	}
	if v := got["title"]; v.TTL != 30*time.Minute || v.Span || !json.Valid(v.Value) {
		t.Errorf("path rule's value: %+v", v)
	}
	if v := got["notes"]; v.TTL != 0 || v.Span {
		t.Errorf("no-ttl value: %+v", v)
	}
	if len(f.Withheld) != 3 {
		t.Fatalf("withheld %d values: %s", len(f.Withheld), f.JSON)
	}
}
