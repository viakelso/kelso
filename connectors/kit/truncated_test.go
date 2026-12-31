package kit_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"

	"viakelso.com/kelso/connectors/kit"
)

type truncIn struct {
	ID string `json:"id" doc:"Id."`
}

// truncOut holds a nested truncated, as an item of a list carries one.
type truncOut struct {
	Items []truncItem `json:"items"`
}

type truncItem struct {
	To        []string      `json:"to"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type truncWrongType struct {
	Truncated []string `json:"truncated,omitempty" doc:"Ids."`
}

type truncWrongDoc struct {
	Inner struct {
		Truncated kit.Truncated `json:"truncated,omitempty" doc:"Cut."`
	} `json:"inner"`
}

type truncNoOmit struct {
	Truncated kit.Truncated `json:"truncated" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type truncOtherName struct {
	Cuts kit.Truncated `json:"cuts,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type truncInList struct {
	Cuts []kit.Truncated `json:"cuts"`
}

func truncOp[Out any]() kit.AnyOp {
	return kit.Op[truncIn, Out]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S",
		Run: func(kit.Ctx, truncIn) (Out, error) { var o Out; return o, nil }}
}

// Every output field named truncated is the one rule's: a kit.Truncated, omitempty, with kit.TruncatedDoc, at any
// depth; the name means nothing else on any object, and a kit.Truncated has no other name or place.
func TestCheckOpTruncated(t *testing.T) {
	if p := kit.CheckOp(truncOp[truncOut]()); len(p) != 0 {
		t.Errorf("the rule's own field: %v", p)
	}
	for name, op := range map[string]kit.AnyOp{"another type": truncOp[truncWrongType](), "another doc": truncOp[truncWrongDoc](),
		"no omitempty": truncOp[truncNoOmit](), "another name": truncOp[truncOtherName](), "in a list": truncOp[truncInList]()} {
		if p := strings.Join(kit.CheckOp(op), "; "); !strings.Contains(p, "kit.Truncated") {
			t.Errorf("%s: %q", name, p)
		}
	}
	if s := string(truncOp[truncOut]().Definition().OutputSchema); !strings.Contains(s, `"additionalProperties":{"type":["integer","null"]}`) {
		t.Errorf("schema of truncated: %s", s)
	}
}

// Cut and CutUnknown name a field with its count or null; an object with nothing cut has no truncated on the wire.
func TestTruncated(t *testing.T) {
	var it truncItem
	if b, _ := json.Marshal(it); string(b) != `{"to":null}` {
		t.Errorf("nothing cut: %s", b)
	}
	it.Truncated.Cut("to", 240)
	it.Truncated.CutUnknown("body")
	it.Truncated.Cut("links", 120)
	if b, _ := json.Marshal(it); string(b) != `{"to":null,"truncated":{"body":null,"links":120,"to":240}}` {
		t.Errorf("cut: %s", b)
	}
}

// viewedIn reads one item; its body shows in the full view only.
type viewedIn struct {
	ID string `json:"id" doc:"Id."`
	kit.View
}

type viewedOut struct {
	To        []string      `json:"to"`
	Body      string        `json:"body,omitempty" kelso:"view=full"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

func viewedOp(cuts ...string) kit.Op[viewedIn, viewedOut] {
	return kit.Op[viewedIn, viewedOut]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S",
		Run: func(kit.Ctx, viewedIn) (viewedOut, error) {
			o := viewedOut{To: []string{"a"}, Body: "b"}
			for _, c := range cuts {
				o.Truncated.Cut(c, 9)
			}
			return o, nil
		}}
}

// A cut a view hides the field of isn't shown either; an output whose truncated names a field its object doesn't
// have is refused as a connector bug.
func TestTruncatedFollowsView(t *testing.T) {
	ctx := newCtx(mThingList, nil)
	for _, c := range []struct {
		fields string
		cuts   []string
		want   string
	}{
		{"full", []string{"to", "body"}, `{"to":["a"],"body":"b","truncated":{"body":9,"to":9}}`},
		{"standard", []string{"to", "body"}, `{"to":["a"],"truncated":{"to":9}}`},
		{"minimal", []string{"body"}, `{"to":["a"]}`},
	} {
		out, err := viewedOp(c.cuts...).Invoke(ctx, json.RawMessage(`{"id":"x","fields":"`+c.fields+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(out); string(b) != c.want {
			t.Errorf("%s: %s, want %s", c.fields, b, c.want)
		}
	}
	for _, bad := range []string{"cc", "truncated"} {
		_, err := viewedOp(bad).Invoke(ctx, json.RawMessage(`{"id":"x"}`))
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.Internal {
			t.Errorf("a cut of %s: %v", bad, err)
		}
	}
}
