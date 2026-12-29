package events

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

func testKindOf(t testing.TB) *Kind {
	t.Helper()
	ws, err := NewWatchKinds(catalogSource())
	if err != nil {
		t.Fatal(err)
	}
	k, err := ws.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// FuzzNormalizePages: untrusted pages never panic, and every event that comes out has well-formed ids, a type of
// the kind and an item that is JSON.
func FuzzNormalizePages(f *testing.F) {
	f.Add(page(issue(1, "2026-12-01T10:00:00Z", "", nil)))
	f.Add(page(issue(1, "2026-12-01T10:00:00Z", "close", map[string]any{"author": "x"}), issue(1, "", "bogus", nil)))
	f.Add([]byte(`{"items":[{"id":"1e999"},{"id":-1},{}]}`))
	f.Add([]byte(`{"items":null}`))
	f.Add([]byte(`[`))
	k := testKindOf(f)
	f.Fuzz(func(t *testing.T, p []byte) {
		evs, _, err := normalizePages(context.Background(), k, kit.Connection{ID: "con_x", Connector: "gitlab"}, nil, [][]byte{p, p}, []uint32{1})
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, n := range evs {
			if seen[n.id] {
				t.Fatalf("duplicate id %s", n.id)
			}
			seen[n.id] = true
			if len(n.id) < 5 || n.id[:4] != "evt_" || len(n.ref) < 5 || n.ref[:4] != "itm_" {
				t.Fatalf("ids %q %q", n.id, n.ref)
			}
			if _, ok := k.Spec.Events[n.ev.Type]; !ok {
				t.Fatalf("type %q", n.ev.Type)
			}
			if !n.ev.Deleted && !json.Valid(n.ev.Item) {
				t.Fatalf("item %q", n.ev.Item)
			}
		}
	})
}

// FuzzArgs: canonical arguments decode back to what they encode, and canonicalising them again is stable.
func FuzzArgs(f *testing.F) {
	f.Add([]byte(`{"project":42,"labels":["a","b"]}`))
	f.Add([]byte(`{"a":{"b":{"c":[1,2,{"d":true}]}}}`))
	f.Add([]byte(`{"x":1.5}`))
	f.Add([]byte(`{"x":null,"y":"\u0000"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		args, err := decodeArgs(b)
		if err != nil {
			return
		}
		j, c, err := canonicalArgs(args)
		if err != nil {
			return
		}
		again, err := decodeArgs(j)
		if err != nil {
			t.Fatalf("canonical JSON doesn't decode: %s: %v", j, err)
		}
		j2, c2, err := canonicalArgs(again)
		if err != nil || !bytes.Equal(j, j2) || !bytes.Equal(c, c2) {
			t.Fatalf("not stable: %s / %s (%v)", j, j2, err)
		}
	})
}

// FuzzWrapItem: an item wrapped at a list pointer unwraps to itself.
func FuzzWrapItem(f *testing.F) {
	f.Add("/items", []byte(`{"id":1}`))
	f.Add("", []byte(`"s"`))
	f.Add("/a~1b/c~0d", []byte(`[1,2]`))
	f.Add("/0", []byte(`null`))
	f.Fuzz(func(t *testing.T, list string, item []byte) {
		if !json.Valid(item) {
			return
		}
		doc, err := wrapItem(list, item)
		if err != nil {
			return
		}
		if !json.Valid(doc) {
			t.Fatalf("wrapped doc isn't JSON: %s", doc)
		}
		got, err := unwrapItem(list, doc)
		if err != nil {
			t.Fatalf("unwrap(%q, %s): %v", list, doc, err)
		}
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal(item, &b) != nil {
			t.Fatalf("round trip %s -> %s", item, got)
		}
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if !bytes.Equal(ja, jb) {
			t.Fatalf("round trip %s -> %s", item, got)
		}
	})
}
