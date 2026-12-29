package filter_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// unwithheld is rules without their withhold rules, as a release screens.
func unwithheld(rules []screen.DataRule) []screen.DataRule {
	var out []screen.DataRule
	for _, r := range rules {
		if r.Action != screen.ActionWithhold {
			out = append(out, r)
		}
	}
	return out
}

// differential screens out with rules, and checks every withheld value that isn't a span: screened again from its
// reduced context (ContextDoc, its partitions) it must come out as it does screened in the full output, both with
// the withhold rules lifted. It returns how many values it compared.
func differential(t *testing.T, fm screen.FieldMap, rules []screen.DataRule, out []byte) int {
	t.Helper()
	ctx := context.Background()
	op := screen.Op{ID: "x.item.list", Version: 1, PrincipalKind: "agent"}
	c := screen.Connection{ID: "con_x", Label: "x", Connector: "x", Mode: "enforce", Rules: rules,
		Partition: map[string]string{"org": "acme"}}
	f := filter.New()
	read, _ := f.FilterResponse(ctx, c, op, fm, out)
	lift := c
	lift.Rules = unwithheld(rules)
	full, _ := f.FilterResponse(ctx, lift, op, fm, out)
	n := 0
	for _, w := range read.Withheld {
		if w.Span || w.Context == nil {
			continue
		}
		want, err := filter.ValueAt(full.JSON, w.Path)
		if err != nil {
			t.Fatalf("%s: not in the full screening: %v", w.Path, err)
		}
		doc, err := filter.ContextDoc(w.Context, w.Path)
		if err != nil {
			t.Fatalf("%s: %v", w.Path, err)
		}
		cc := lift
		cc.Partition = w.Context.Partition
		again, sc := f.FilterResponse(ctx, cc, op, w.Context.FieldMap, doc)
		if len(again.Withheld) > 0 || len(sc.Unscreened) > 0 {
			t.Fatalf("%s: the context screening withheld %d, left %d unscreened", w.Path, len(again.Withheld), len(sc.Unscreened))
		}
		got, err := filter.ValueAt(again.JSON, w.Path)
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: from its context %s (%v), in the full output %s\ncontext %s", w.Path, got, err, want, w.Context.Doc)
		}
		n++
	}
	return n
}

var mallory = screen.DataRule{Name: "from-mallory", Match: screen.Match{From: []string{"mallory"}}, Action: screen.ActionMask}

// differentialCases are field maps and rules whose reads leave the value's path: authors and scopes in other
// lists, pinned by a fixed index or by bindings, item-relative scopes, and fields with no bindings.
var differentialCases = []struct {
	name  string
	fm    screen.FieldMap
	rules []screen.DataRule
	doc   string
}{
	{"author-off-spine-fixed-index",
		screen.FieldMap{FreeText: []string{"projects[0].issues[*].body"},
			Authors: map[string]string{"projects[0].issues[*].body": "people[*].login"}},
		[]screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "projects[*].issues[*].body"}, Action: screen.ActionWithhold}, mallory},
		`{"people":[{"login":"x"},{"login":"y"},{"login":"mallory"}],"projects":[{"issues":[{"body":"a"},{"body":"b"},{"body":"c"}]}]}`},
	{"scope-off-spine-bound",
		screen.FieldMap{FreeText: []string{"items[*].body"}, Scope: map[string]string{"space": "spaces[*].id"}},
		[]screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "items[*].body"}, Action: screen.ActionWithhold},
			{Name: "s1", Match: screen.Match{Scope: map[string]string{"space": "s1"}}, Action: screen.ActionMask}},
		`{"spaces":[{"id":"s0"},{"id":"s1"},{"id":"s2"}],"items":[{"body":"a"},{"body":"b"},{"body":"c"}]}`},
	{"scope-item-relative-and-unmapped",
		screen.FieldMap{FreeText: []string{"items[*].body"}, Item: &manifest.ItemMap{Path: "items[*]"},
			Scope: map[string]string{"repo": "repo"}},
		[]screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "items[*]"}, Action: screen.ActionWithhold, Unit: screen.UnitItem},
			{Name: "secret-repo", Match: screen.Match{Scope: map[string]string{"repo": "acme/secret"}}, Action: screen.ActionMask}},
		`{"repo":"acme/root","items":[{"repo":"acme/web","body":"a"},{"repo":"acme/secret","body":"b"}]}`},
	{"unbound-unmapped-field", // a field with no bindings reads the first item's scope, at read and release
		screen.FieldMap{FreeText: []string{"rows[*].title"}, Scope: map[string]string{"repo": "rows[*].repo"}},
		[]screen.DataRule{{Name: "x", Match: screen.Match{Path: "rows[*].x"}, Action: screen.ActionWithhold},
			{Name: "secret-repo", Match: screen.Match{Scope: map[string]string{"repo": "acme/secret"}}, Action: screen.ActionMask}},
		`{"rows":[{"repo":"acme/secret","title":"t","x":"` + longText + `"},{"repo":"acme/web","title":"u","x":"` + longText + `"}]}`},
	{"author-and-detector",
		screen.FieldMap{FreeText: []string{"items[*].body"}, Authors: map[string]string{"items[*].body": "items[*].user"}},
		[]screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "items[*].body"}, Action: screen.ActionWithhold}, mallory,
			{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionMask}},
		`{"items":[{"user":"bob","body":"mail a@b.example"},{"user":"mallory","body":"hi"}]}`},
}

// longText is long enough that an unmapped string is screened.
const longText = "an unmapped field long enough to be screened as free text by the filter, with no field map entry at all"

func TestReducedContextScreensAsTheFullOutput(t *testing.T) {
	for _, c := range differentialCases {
		t.Run(c.name, func(t *testing.T) {
			if n := differential(t, c.fm, c.rules, []byte(c.doc)); n == 0 {
				t.Fatal("nothing withheld to compare")
			}
		})
	}
}

// The same check over any output, for each case's field map and rules.
func FuzzReducedContext(f *testing.F) {
	for _, c := range differentialCases {
		f.Add([]byte(c.doc))
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		if !json.Valid(doc) || len(doc) > 4096 {
			return
		}
		for _, c := range differentialCases {
			differential(t, c.fm, c.rules, doc)
		}
	})
}
