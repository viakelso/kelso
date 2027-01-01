package manifest

import (
	"encoding/json"
	"fmt"
	"testing"
)

func scheduledFind() *Find {
	return &Find{Items: "/list/items", ID: "/id", At: "/at", Text: "/text", Show: []string{"/id", "/at"}, Keep: []string{"/ok", "/error", "/page/next"}}
}

func canon(t *testing.T, s string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// The answer names the wanted item alone and never a text, whatever else the service said.
func TestFindAnswersWithTheItemAlone(t *testing.T) {
	const body = `{"ok":true,"note":"secret","page":{"next":"c1","text":"secret"},"list":{"total":3,"items":[
		{"id":"A","at":100,"text":"a &amp; b","by":"secret"},{"id":"B","at":"200","text":"secret"},{"id":"C","at":100,"text":"secret"}]}}`
	digest := TextDigest("a & b")
	for _, c := range []struct{ name, wanted, want string }{
		{"by its id", `{"id":"B"}`, `{"id":"B","at":"200"}`},
		{"by time and text", `{"at":100,"digest":"` + digest + `"}`, `{"id":"A","at":100}`},
		{"both", `{"id":"B","at":100,"digest":"` + digest + `"}`, `{"id":"A","at":100},{"id":"B","at":"200"}`},
		{"another text", `{"at":100,"digest":"` + TextDigest("x") + `"}`, ``},
		{"the text at another time", `{"at":200,"digest":"` + digest + `"}`, ``},
		{"none", `{"id":"D"}`, ``},
	} {
		f := scheduledFind()
		w, err := f.Wants([]byte(c.wanted))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := `{"list":{"items":[` + c.want + `]},"ok":true,"page":{"next":"c1"}}`
		if got := string(f.Answer([]byte(body), w)); canon(t, got) != canon(t, want) {
			t.Errorf("%s: %s, want %s", c.name, got, want)
		}
	}
	for _, other := range []string{``, `secret`, `["secret"]`, `null`} {
		if got := scheduledFind().Answer([]byte(other), Wanted{ID: "A"}); got != nil {
			t.Errorf("%q: %s", other, got)
		}
	}
}

// A request that doesn't name one item asks for nothing.
func TestFindWantsOneItem(t *testing.T) {
	digest := TextDigest("x")
	for _, body := range []string{``, `{}`, `null`, `{"id":""}`, `{"at":1}`, `{"digest":"` + digest + `"}`, `{"at":1,"digest":"00"}`, `{"id":"A","at":1}`,
		`{"at":1,"digest":"zz"}`, `{"id":"A","all":true}`, `{"id":"A"}{"id":"B"}`, `{"id":["A","B"]}`} {
		if w, err := scheduledFind().Wants([]byte(body)); err == nil {
			t.Errorf("%s: %+v", body, w)
		}
	}
}

// The op that ends a kept item never gets a whole answer.
func TestTheEndOfAKeptItemReadsOnlyWithFind(t *testing.T) {
	route := func(change func(*Route)) Manifest {
		rt := Route{Method: "GET", Path: "/list", Find: scheduledFind()}
		change(&rt)
		return Manifest{Ops: []Op{{ID: "demo.keep", Kind: KindWrite, Keep: &Keep{Renew: "demo.keep", End: "demo.end"}},
			{ID: "demo.end", Kind: KindWrite, Routes: []Route{rt, {Method: "POST", Path: "/delete"}}}}}
	}
	for name, c := range map[string]struct {
		change func(*Route)
		bad    bool
	}{
		"as it should be":  {func(*Route) {}, false},
		"without find":     {func(r *Route) { r.Find = nil }, true},
		"a reading POST":   {func(r *Route) { r.Method, r.ReadPost, r.Find = "POST", true, nil }, true},
		"shows the text":   {func(r *Route) { r.Find.Show = append(r.Find.Show, "/text") }, true},
		"without the id":   {func(r *Route) { r.Find.Show = []string{"/at"} }, true},
		"an odd pointer":   {func(r *Route) { r.Find.Keep = []string{"ok"} }, true},
		"on another route": {func(r *Route) { r.Method = "DELETE" }, true},
	} {
		found := false
		for _, f := range Lint(route(c.change)) {
			found = found || f.Code == "op_find"
		}
		if found != c.bad {
			t.Errorf("%s: %v", name, fmt.Sprint(Lint(route(c.change))))
		}
	}
}

// Invalid collections and unrepresentable envelope fields never become an empty successful page.
func TestFindRejectsUnfaithfulAnswers(t *testing.T) {
	for _, body := range []string{
		`{"ok":true,"list":{"items":[]}}trailing`,
		`{"ok":true,"list":{"items":[]}}{}`,
		`{"ok":true,"list":{"items":null}}`,
		`{"ok":true,"list":{"items":{}}}`,
		`{"ok":true,"list":{"items":[7]}}`,
		`{"ok":true,"list":{"items":[{"at":1}]}}`,
		`{"ok":true,"list":{"items":[{"id":"A","at":{},"text":"x"}]}}`,
		`{"ok":true,"list":{"items":[{"id":7,"at":1,"text":"x"}]}}`,
		`{"ok":true,"list":{"items":[]},"error":{"text":"private"}}`,
		`{"ok":true,"list":{"items":[]},"page":7}`,
		`{"ok":true,"list":{"items":[]},"page":{"next":null}}`,
	} {
		if got := scheduledFind().Answer([]byte(body), Wanted{ID: "A"}); got != nil {
			t.Errorf("invalid answer projected: %s", got)
		}
	}
	for _, body := range []string{`{"ok":false,"error":"ratelimited"}`, `{"ok":false,"error":"missing_scope"}`} {
		if got := scheduledFind().Answer([]byte(body), Wanted{ID: "A"}); string(got) != canon(t, body) {
			t.Errorf("service error: %s", got)
		}
	}
}

func FuzzFindAnswer(f *testing.F) {
	for _, seed := range []string{`{}`, `{"ok":true,"list":{"items":[]}}`, `{"ok":false,"error":"ratelimited"}`, `{"list":{"items":[{"id":"A","at":1,"text":"private"}]}}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		got := scheduledFind().Answer([]byte(body), Wanted{ID: "A"})
		if got == nil {
			return
		}
		var doc map[string]any
		if err := json.Unmarshal(got, &doc); err != nil {
			t.Fatalf("invalid projection: %v", err)
		}
		if list, ok := pointerAt(doc, "/list/items"); ok {
			items, ok := list.([]any)
			if !ok {
				t.Fatal("projected list is not an array")
			}
			for _, item := range items {
				id, _ := pointerAt(item, "/id")
				if id != "A" {
					t.Fatal("unrelated item returned")
				}
				if _, ok := pointerAt(item, "/text"); ok {
					t.Fatal("text returned")
				}
			}
		}
	})
}

// Identification by ID needs no text; matching an unknown copy at its time needs its digest comparison.
func TestFindNeedsTextOnlyForAPossibleCopy(t *testing.T) {
	f := scheduledFind()
	for _, c := range []struct {
		body   string
		wanted Wanted
		want   string
	}{
		{`{"list":{"items":[{"id":"A","at":1}]}}`, Wanted{ID: "A"}, `{"list":{"items":[{"id":"A","at":1}]}}`},
		{`{"list":{"items":[{"id":"B"},{"id":"A","at":1,"future":{}}]}}`, Wanted{ID: "A"}, `{"list":{"items":[{"id":"A","at":1}]}}`},
		{`{"list":{"items":[{"id":"B","at":1}]}}`, Wanted{ID: "A", At: 2, Digest: TextDigest("copy")}, `{"list":{"items":[]}}`},
		{`{"list":{"items":[{"id":"A","at":2}]}}`, Wanted{ID: "A", At: 2, Digest: TextDigest("copy")}, `{"list":{"items":[{"id":"A","at":2}]}}`},
	} {
		got := f.Answer([]byte(c.body), c.wanted)
		if got == nil || string(got) != canon(t, c.want) {
			t.Errorf("projection %s, want %s", got, c.want)
		}
	}
	for _, body := range []string{`{"list":{"items":[{"id":"B","at":2}]}}`, `{"list":{"items":[{"id":"B","at":2,"text":7}]}}`, `{"list":{"items":[{"id":"B"}]}}`} {
		if got := f.Answer([]byte(body), Wanted{ID: "A", At: 2, Digest: TextDigest("copy")}); got != nil {
			t.Errorf("ambiguous copy: %s", got)
		}
	}
}
