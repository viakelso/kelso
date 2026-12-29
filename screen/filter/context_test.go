package filter_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// restored is the value at path of the document a release screens.
func restored(t *testing.T, wc *screen.WithheldContext, path string) string {
	t.Helper()
	doc, err := filter.ContextDoc(wc, path)
	if err != nil {
		t.Fatalf("ContextDoc(%s): %v", path, err)
	}
	v, err := filter.ValueAt(doc, path)
	if err != nil {
		t.Fatalf("ValueAt(%s) in %s: %v", path, doc, err)
	}
	return string(v)
}

// A value's context keeps the path to it, its item whole and the scope paths the filter reads (pinned to its
// index); nothing else of the output. ContextDoc puts it back at its index.
func TestContextKeepsWhatScreeningReads(t *testing.T) {
	out := []byte(`{"repo":"acme/web","description":"unrelated text","n":12345678901234567890,` +
		`"spaces":[{"id":"s0","blob":"x"},{"id":"s1","blob":"y"}],` +
		`"items":[{"body":"other"},{"body":"mine","meta":{"k":"<b>"},"tags":[{"x":2}]}]}`)
	fm := screen.FieldMap{FreeText: []string{"items[*].body"}, Item: &manifest.ItemMap{Path: "items[*]"},
		Scope: map[string]string{"repo": "repo", "space": "spaces[*].id"}}
	c, err := filter.NewContexts(screen.Connection{Partition: map[string]string{"org": "acme"}},
		screen.Op{ID: "github.issue.list", Version: 2}, fm, out)
	if err != nil {
		t.Fatal(err)
	}
	wc, err := c.For("items[1].body", []int{1})
	if err != nil {
		t.Fatal(err)
	}
	if wc.Op.ID != "github.issue.list" || wc.Op.Version != 2 || wc.Partition["org"] != "acme" {
		t.Fatalf("context %+v", wc)
	}
	want := `{"items":[{"body":"mine","meta":{"k":"<b>"},"tags":[{"x":2}]}],"repo":"acme/web","spaces":[null,{"id":"s1"}]}`
	if string(wc.Doc) != want {
		t.Fatalf("doc %s\nwant %s", wc.Doc, want)
	}
	if got := restored(t, wc, "items[1].body"); got != `"mine"` {
		t.Fatalf("restored %s", got)
	}
	doc, _ := filter.ContextDoc(wc, "items[1].body")
	if !strings.HasPrefix(string(doc), `{"items":[null,{"body":"mine"`) {
		t.Fatalf("restored doc %s", doc)
	}
	for _, path := range []string{"items[9]", "items.x", "repo.x", "items[-1]", `["unterminated`, "a..b", "items.[0]", ".a", "a."} {
		if _, err := filter.ContextFor(screen.Connection{}, screen.Op{}, fm, out, path); err == nil {
			t.Errorf("ContextFor(%q) took a path that isn't there", path)
		}
	}
}

// A value whose item was replaced by a marker reads as the marker.
func TestValueAtReadsAMarker(t *testing.T) {
	v, err := filter.ValueAt([]byte(`{"items":["[kelso:removed rule:x]"]}`), "items[0].body")
	if err != nil || string(v) != `"[kelso:removed rule:x]"` {
		t.Fatalf("ValueAt = %s, %v", v, err)
	}
}

// 2000 withheld items next to a 100 KB field. Every value gets a context, and the
// contexts together stay the size of the values, not 2000 copies of the output.
func TestContextsOfManyValuesStayLinear(t *testing.T) {
	var items []map[string]any
	for i := range 2000 {
		items = append(items, map[string]any{"id": i, "title": "Issue", "body": fmt.Sprintf("body %d", i)})
	}
	out, _ := json.Marshal(map[string]any{"description": strings.Repeat("d", 100<<10), "items": items})
	rule := screen.DataRule{Name: "bodies", Match: screen.Match{Path: "items[*].body"}, Action: screen.ActionWithhold}
	r := runOp(t, conn(rule), agentOp, issueFM, out)
	if len(r.Response.Withheld) != 2000 {
		t.Fatalf("withheld %d", len(r.Response.Withheld))
	}
	total := 0
	for _, w := range r.Response.Withheld {
		if w.Context == nil {
			t.Fatalf("%s has no context", w.Path)
		}
		total += len(w.Context.Doc)
		if strings.Contains(string(w.Context.Doc), "ddd") {
			t.Fatalf("%s keeps unrelated content", w.Path)
		}
	}
	if total > 400<<10 {
		t.Fatalf("contexts total %d bytes for a %d-byte output", total, len(out))
	}
	last := r.Response.Withheld[1999]
	if got := restored(t, last.Context, last.Path); got != string(last.Value) {
		t.Fatalf("restored %s, value %s", got, last.Value)
	}
}

// The contexts of one output share a budget: past it a value gets none.
func TestContextsHaveABudget(t *testing.T) {
	big := strings.Repeat("x", 64<<10)
	var items []map[string]any
	for range 200 {
		items = append(items, map[string]any{"body": big})
	}
	out, _ := json.Marshal(map[string]any{"items": items})
	c, err := filter.NewContexts(screen.Connection{}, screen.Op{}, issueFM, out)
	if err != nil {
		t.Fatal(err)
	}
	total, refused := 0, 0
	for i := range 200 {
		wc, err := c.For(fmt.Sprintf("items[%d].body", i), []int{i})
		if err != nil {
			refused++
			continue
		}
		total += len(wc.Doc)
	}
	if refused == 0 || total > filter.MaxContextBytes {
		t.Fatalf("total %d, refused %d", total, refused)
	}
}

// The filter gives every withheld value its context: the restored context yields the value at its path.
func TestWithheldValuesCarryTheirContext(t *testing.T) {
	rule := screen.DataRule{Name: "bodies", Match: screen.Match{Path: "items[*].body"}, Action: screen.ActionWithhold}
	r := runOp(t, conn(rule), agentOp, issueFM, issues("first", "second"))
	if len(r.Response.Withheld) != 2 {
		t.Fatalf("withheld %d", len(r.Response.Withheld))
	}
	for _, w := range r.Response.Withheld {
		if w.Context == nil || w.Context.Op.ID != agentOp.ID {
			t.Fatalf("value %s has context %+v", w.ID, w.Context)
		}
		if got := restored(t, w.Context, w.Path); got != string(w.Value) {
			t.Fatalf("%s: context holds %s, value %s", w.Path, got, w.Value)
		}
	}
}

// Neither ContextFor, ContextDoc nor ValueAt panics on any input, and a context restores to JSON holding the value.
func FuzzValueAt(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":"c"}]}`), "a[1].b")
	f.Add([]byte(`{"x y":[["z"]]}`), `["x y"][0][0]`)
	f.Add([]byte(`[]`), "[0]")
	f.Add([]byte(`[{"a":1},{"a":2}]`), "[1].a")
	fm := screen.FieldMap{Item: &manifest.ItemMap{Path: "a[*]"}, Scope: map[string]string{"s": "s[*].id"},
		Authors: map[string]string{"a[*].b": "a[*].u"}}
	f.Fuzz(func(t *testing.T, doc []byte, path string) {
		_, _ = filter.ValueAt(doc, path)
		_, _ = filter.ContextDoc(&screen.WithheldContext{Doc: doc}, path)
		wc, err := filter.ContextFor(screen.Connection{}, screen.Op{}, fm, doc, path)
		if err != nil {
			return
		}
		back, err := filter.ContextDoc(wc, path)
		if err != nil || !json.Valid(back) {
			t.Fatalf("context %q does not restore: %v", wc.Doc, err)
		}
		if _, err := filter.ValueAt(back, path); err != nil {
			t.Fatalf("restored %q lost %s: %v", back, path, err)
		}
	})
}
