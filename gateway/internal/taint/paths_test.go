package taint

import (
	"encoding/json"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

func mustDecode(t testing.TB, s string) any {
	t.Helper()
	v, err := decode([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestResolveAndConcrete(t *testing.T) {
	doc := mustDecode(t, `{"items":[{"body":"a","author":"x"},{"body":"b","author":"y"}],
		"headers":[{"name":"From","value":"f"},{"name":"To","value":"t"}],"odd.key":{"v":"z"}}`)
	for _, c := range []struct {
		pattern string
		want    []string
	}{
		{"items[*].body", []string{"items[0].body", "items[1].body"}},
		{"items[1].author", []string{"items[1].author"}},
		{"headers[name=From].value", []string{"headers[0].value"}},
		{"missing", nil},
	} {
		segs, err := parsePattern(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range resolve(segs, doc, nil) {
			got = append(got, h.path)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.pattern, got, c.want)
		}
	}
	// Author paths follow the field's bindings.
	segs, _ := parsePattern("items[*].author")
	if h := resolve(segs, doc, []int{1}); len(h) != 1 || h[0].val != "y" {
		t.Fatalf("bound author: %+v", h)
	}
	// A key the grammar can't spell is quoted, and the concrete path parses back to it.
	var paths []string
	collectStrings(doc, "", func(p, _ string) { paths = append(paths, p) })
	if !slices.Contains(paths, `["odd.key"].v`) {
		t.Fatalf("quoted key path missing: %v", paths)
	}
	for _, p := range paths {
		steps, err := parseConcrete(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if _, _, ok := at(&doc, steps); !ok {
			t.Fatalf("%s does not resolve", p)
		}
	}
}

func TestParsePatternRejects(t *testing.T) {
	for _, s := range []string{"a.", ".a", "a[", "a[x]", "a]b", `a"b`, "a[=x]", "a..b", "a[1]b"} {
		if _, err := parsePattern(s); err == nil {
			t.Errorf("parsePattern(%q) accepted", s)
		}
	}
}

func TestPointerPath(t *testing.T) {
	doc := mustDecode(t, `{"items":[{"id":1},{"id":2}],"a/b":{"x":[0]}}`)
	for ptr, want := range map[string]string{"": "", "/items/1": "items[1]", "/a~1b/x/0": "a/b.x[0]"} {
		got, ok := pointerPath(doc, ptr)
		if !ok || got != want {
			t.Errorf("pointerPath(%q) = %q, %v; want %q", ptr, got, ok, want)
		}
	}
	for _, ptr := range []string{"items", "/items/2", "/items/x", "/nope"} {
		if _, ok := pointerPath(doc, ptr); ok {
			t.Errorf("pointerPath(%q) resolved", ptr)
		}
	}
	if got := pointerToPath("/items/3"); got != "items[3]" {
		t.Errorf("pointerToPath = %q", got)
	}
}

func TestUnder(t *testing.T) {
	for _, c := range []struct {
		p, parent string
		want      bool
	}{
		{"items[1].body", "items[1]", true}, {"items[10].body", "items[1]", false}, {"items[1]", "items[1]", true},
		{"x", "", true}, {"itemsx", "items", false}, {"items.a", "items", true},
	} {
		if got := under(c.p, c.parent); got != c.want {
			t.Errorf("under(%q, %q) = %v", c.p, c.parent, got)
		}
	}
}

// TestConcreteRoundTrip: every string leaf of any JSON document has a concrete path that resolves back to it.
func TestConcreteRoundTrip(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		keys := rapid.SliceOfN(rapid.String(), 1, 4).Draw(rt, "keys")
		doc := map[string]any{}
		for i, k := range keys {
			doc[k] = []any{map[string]any{k: rapid.String().Draw(rt, "v")}, float64(i)}
		}
		b, _ := json.Marshal(doc)
		root, err := decode(b)
		if err != nil {
			rt.Fatal(err)
		}
		collectStrings(root, "", func(p, s string) {
			steps, err := parseConcrete(p)
			if err != nil {
				rt.Fatalf("%q: %v", p, err)
			}
			v, _, ok := at(&root, steps)
			if !ok || v != s {
				rt.Fatalf("%q resolves to %v", p, v)
			}
		})
	})
}

func FuzzParseConcrete(f *testing.F) {
	for _, s := range []string{"items[0].body", `a["x.y"][1]`, "[", `["`, "a..b", ""} {
		f.Add(s)
	}
	doc := map[string]any{"items": []any{map[string]any{"body": "x"}}}
	f.Fuzz(func(t *testing.T, s string) {
		steps, err := parseConcrete(s)
		if err != nil {
			return
		}
		var root any = doc
		_, _, _ = at(&root, steps)
		_, _ = parsePattern(s)
	})
}
