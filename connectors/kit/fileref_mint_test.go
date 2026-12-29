package kit_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/issued"
)

type refItem struct {
	Name  string            `json:"name"`
	File  *kit.FileRef      `json:"file,omitempty"`
	Files []kit.FileRef     `json:"files"`
	ByKey map[string]any    `json:"by_key,omitempty"`
	Raw   json.RawMessage   `json:"raw,omitempty"`
	Extra map[string]string `json:"extra,omitempty"`
}

type refOut struct {
	Items []refItem `json:"items"`
}

type refIn struct{}

// An op's output records the file references its code built (pointers, slices, maps and interfaces included) on the
// call's record, and EventItem does for a watch item; a reference that only the service's bytes spell is not
// recorded.
func TestFileRefsAreMinted(t *testing.T) {
	a := kit.FileRef{Op: "demo.file.download", Args: map[string]any{"id": "F1"}}
	b := kit.FileRef{Op: "demo.file.download", Args: map[string]any{"id": "F2", "name": "x y.txt"}}
	c := kit.FileRef{Op: "demo.file.download", Args: map[string]any{"id": "F3"}}
	op := kit.Op[refIn, refOut]{ID: "demo.item.list", Version: 1, Title: "t", Summary: "s",
		Run: func(kit.Ctx, refIn) (refOut, error) {
			return refOut{Items: []refItem{{File: &a, Files: []kit.FileRef{b}, ByKey: map[string]any{"c": c},
				Raw: json.RawMessage(`{"op":"demo.file.download","args":{"id":"F4"}}`)}}}, nil
		}}
	ctx := issued.WithMinted(context.Background())
	out, err := op.Invoke(plainCtx{ctx}, json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(out)
	var root any
	_ = json.Unmarshal(doc, &root)
	got := issued.FileRefArgs(ctx, root)
	// The name has a space: recorded, but not an id-like argument, so FileRefArgs leaves it text.
	for _, p := range []string{"items[0].file.args.id", "items[0].files[0].args.id", "items[0].by_key.c.args.id"} {
		if !got[p] {
			t.Errorf("%s not recorded: %v", p, got)
		}
	}
	if got["items[0].raw.args.id"] || got["items[0].files[0].args.name"] || len(got) != 3 {
		t.Errorf("recorded %v", got)
	}

	ectx := issued.WithMinted(context.Background())
	item, err := kit.EventItem(ectx, refItem{Name: "n", File: &a})
	if err != nil {
		t.Fatal(err)
	}
	var ev any
	_ = json.Unmarshal(item, &ev)
	if !issued.FileRefArgs(ectx, ev)["file.args.id"] {
		t.Errorf("event item not recorded: %s", item)
	}
}
