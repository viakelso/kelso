package kit_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// A page lists every reason it is not complete, each once and in one order, so a reason met later never hides
// behind withheld: withheld alone says every other item is listed, which a timeout or a cap after it denies.
func TestPageListsEveryIncompleteReason(t *testing.T) {
	for _, tt := range []struct {
		name  string
		steps func(*kit.Page[int])
		want  kit.Incomplete
	}{
		{"withheld then timeout", func(p *kit.Page[int]) { p.Withhold(); p.Short(kit.IncompleteServiceTimeout) },
			kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceTimeout}},
		{"withheld then cap", func(p *kit.Page[int]) { p.Withhold(); p.Withhold(); p.Short(kit.IncompleteServiceCap) },
			kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceCap}},
		{"cap then timeout then withheld", func(p *kit.Page[int]) {
			p.Short(kit.IncompleteServiceCap)
			p.Short(kit.IncompleteServiceTimeout)
			p.Withhold()
		}, kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceTimeout, kit.IncompleteServiceCap}},
		{"withheld twice", func(p *kit.Page[int]) { p.Withhold(); p.Withhold() }, kit.Incomplete{kit.IncompleteWithheld}},
		{"timeout twice", func(p *kit.Page[int]) { p.Short(kit.IncompleteServiceTimeout); p.Short(kit.IncompleteServiceTimeout) },
			kit.Incomplete{kit.IncompleteServiceTimeout}},
	} {
		p := kit.Page[int]{Items: []int{}, Complete: true}
		tt.steps(&p)
		if p.Complete || !slices.Equal(p.Incomplete, tt.want) {
			t.Errorf("%s: complete %v, incomplete %v, want %v", tt.name, p.Complete, p.Incomplete, tt.want)
		}
	}
	p := kit.Page[int]{Items: []int{}, Complete: true}
	p.Withhold()
	p.Withhold()
	p.Short(kit.IncompleteServiceCap)
	b, _ := json.Marshal(p)
	if s := string(b); s != `{"items":[],"complete":false,"omitted":2,"incomplete":["withheld","service_cap"]}` {
		t.Errorf("json: %s", s)
	}
	if b, _ := json.Marshal(kit.Page[int]{Items: []int{}, Complete: true}); string(b) != `{"items":[],"complete":true}` {
		t.Errorf("a complete page says no reason: %s", b)
	}
}

type pageOneReason struct {
	Items      []int  `json:"items"`
	Next       string `json:"next,omitempty"`
	Complete   bool   `json:"complete"`
	Incomplete string `json:"incomplete,omitempty" doc:"Why."`
}

// pageShadow embeds PageState but declares complete again, which hides the embedded one.
type pageShadow struct {
	Items    []int  `json:"items"`
	Next     string `json:"next,omitempty"`
	Complete bool   `json:"complete"`
	kit.PageState
}

type pageOwn struct {
	Project string `json:"project"`
	Items   []int  `json:"items"`
	Next    string `json:"next,omitempty"`
	kit.PageState
}

type pageIn struct {
	kit.PageInput
}

func pageOp[Out any]() kit.AnyOp {
	return kit.Op[pageIn, Out]{ID: "demo.a.list", Version: 1, Title: "T", Summary: "S",
		Run: func(kit.Ctx, pageIn) (Out, error) { var o Out; return o, nil }}
}

// Every page says why it is not complete the same way: CheckOp refuses an output with complete, omitted or
// incomplete fields that are not an embedded kit.PageState's, such as one string that could hold only the first
// reason met.
func TestCheckOpPageState(t *testing.T) {
	for name, op := range map[string]kit.AnyOp{"kit.Page": pageOp[kit.Page[int]](), "own page": pageOp[pageOwn]()} {
		if p := kit.CheckOp(op); len(p) != 0 {
			t.Errorf("%s: %v", name, p)
		}
	}
	for name, op := range map[string]kit.AnyOp{"one string": pageOp[pageOneReason](), "shadowed": pageOp[pageShadow]()} {
		if p := strings.Join(kit.CheckOp(op), "; "); !strings.Contains(p, "kit.PageState") {
			t.Errorf("%s: %q", name, p)
		}
	}
	s := string(pageOp[pageOwn]().Definition().OutputSchema)
	if !strings.Contains(s, `"items":{"enum":["withheld","service_timeout","service_cap"],"type":"string"},"type":"array"`) || !strings.Contains(s, `"project"`) {
		t.Errorf("schema of incomplete: %s", s)
	}
}

// Invoke refuses a page whose state contradicts itself (a connector bug a client would read as a whole listing or
// could not explain) and passes one that is consistent.
func TestInvokeChecksPageState(t *testing.T) {
	ctx := newCtx(mThingList, nil)
	run := func(st kit.PageState) error {
		op := kit.Op[pageIn, kit.Page[int]]{ID: "demo.a.list", Version: 1, Title: "T", Summary: "S",
			Run: func(kit.Ctx, pageIn) (kit.Page[int], error) {
				return kit.Page[int]{Items: []int{1}, PageState: st}, nil
			}}
		_, err := op.Invoke(ctx, json.RawMessage(`{}`))
		return err
	}
	for name, st := range map[string]kit.PageState{
		"whole":                {Complete: true},
		"withheld":             {Omitted: 2, Incomplete: kit.Incomplete{kit.IncompleteWithheld}},
		"withheld uncounted":   {Incomplete: kit.Incomplete{kit.IncompleteWithheld}},
		"cap":                  {Incomplete: kit.Incomplete{kit.IncompleteServiceCap}},
		"withheld and timeout": {Omitted: 1, Incomplete: kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceTimeout}},
	} {
		if err := run(st); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, st := range map[string]kit.PageState{
		"complete with a reason":   {Complete: true, Incomplete: kit.Incomplete{kit.IncompleteServiceCap}},
		"complete with omitted":    {Complete: true, Omitted: 1},
		"incomplete without why":   {},
		"omitted without withheld": {Omitted: 1, Incomplete: kit.Incomplete{kit.IncompleteServiceCap}},
		"an unknown reason":        {Incomplete: kit.Incomplete{"partial"}},
		"an empty reason":          {Incomplete: kit.Incomplete{""}},
	} {
		var ce *kit.CallError
		if err := run(st); !errors.As(err, &ce) || ce.Code != problem.Internal {
			t.Errorf("%s: %v", name, err)
		}
	}
	var st kit.PageState
	st.Incomplete.Add("")
	st.WithholdUncounted()
	if st.Complete || st.Omitted != 0 || !slices.Equal(st.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) {
		t.Errorf("an empty reason is no reason; withheld uncounted: %+v", st)
	}
}
