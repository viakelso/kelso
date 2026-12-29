package events

import (
	"context"
	"maps"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// recordingKind is a watch kind that records what the gateway hands it: the pages' arguments and the connection's
// account at canonicalisation.
type recordingKind struct {
	testWatchKind
	pages   []kit.RawPage
	account string
}

func (r *recordingKind) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	r.account = ctx.Connection().Account
	return map[string]any{"project": int64(7), "team": ctx.Connection().Account}, nil
}

func (r *recordingKind) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	seen := page
	seen.Args = maps.Clone(page.Args)
	r.pages = append(r.pages, seen)
	page.Args["project"] = "changed by the kind" // a kind can't alter what the next page gets
	return nil, nil
}

// TestNormalizeGetsSourceArgs: every page of a batch carries the source's canonical arguments, decoded from the
// source record's dCBOR as Canonicalize returned them, each page its own copy.
func TestNormalizeGetsSourceArgs(t *testing.T) {
	cb, err := brokerlocal.Marshal(map[string]any{"channel": "C0KELSOGEN", "team": "T0KELSO01"})
	if err != nil {
		t.Fatal(err)
	}
	args, err := brokerlocal.DecodeArgs(cb)
	if err != nil {
		t.Fatal(err)
	}
	rk := &recordingKind{}
	k := &Kind{Impl: rk, Item: testItem}
	if _, _, err := normalizePages(context.Background(), k, kit.Connection{ID: "con_x"}, args, [][]byte{[]byte(`{}`), []byte(`{}`)}, nil); err != nil {
		t.Fatal(err)
	}
	if len(rk.pages) != 2 {
		t.Fatalf("%d pages", len(rk.pages))
	}
	for i, p := range rk.pages[:1] {
		if p.Args["channel"] != "C0KELSOGEN" || p.Args["team"] != "T0KELSO01" {
			t.Errorf("page %d args %v", i, p.Args)
		}
	}
	for i, p := range rk.pages[1:] {
		if p.Args["channel"] != "C0KELSOGEN" || p.Args["team"] != "T0KELSO01" {
			t.Errorf("page args %v", p.Args)
		}
		if _, changed := p.Args["project"]; changed {
			t.Errorf("page %d sees the previous page's change: %v", i+1, p.Args)
		}
	}
	if args["project"] != nil {
		t.Errorf("the source's arguments changed: %v", args)
	}
}

// TestCanonicalizeGetsAccount: a watch kind's Canonicalize sees the connection's pinned account.
func TestCanonicalizeGetsAccount(t *testing.T) {
	rk := &recordingKind{}
	k := &Kind{Impl: rk}
	js, _, err := canonicalize(context.Background(), k, core.ConnectionRef{ID: "con_x", Connector: "slack"}, "T0KELSO01:U0KELSOUSR", nil, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if rk.account != "T0KELSO01:U0KELSOUSR" || string(js) != `{"project":7,"team":"T0KELSO01:U0KELSOUSR"}` {
		t.Errorf("account %q, args %s", rk.account, js)
	}
}

// TestNormalizeMarksStreamedPages: the pages a batch lists in streamed_pages, and only those, reach the normaliser
// with Streamed set; an index past the last page is ignored.
func TestNormalizeMarksStreamedPages(t *testing.T) {
	for _, tc := range []struct {
		name     string
		streamed []uint32
		want     []bool
	}{
		{"none", nil, []bool{false, false, false}},
		{"all", []uint32{0, 1, 2}, []bool{true, true, true}},
		{"some", []uint32{1}, []bool{false, true, false}},
		{"out of range", []uint32{2, 3, 1 << 31, ^uint32(0)}, []bool{false, false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rk := &recordingKind{}
			k := &Kind{Impl: rk, Item: testItem}
			pages := [][]byte{[]byte(`{}`), []byte(`{}`), []byte(`{}`)}
			if _, _, err := normalizePages(context.Background(), k, kit.Connection{ID: "con_x"}, map[string]any{}, pages, tc.streamed); err != nil {
				t.Fatal(err)
			}
			if len(rk.pages) != len(tc.want) {
				t.Fatalf("%d pages", len(rk.pages))
			}
			for i, p := range rk.pages {
				if p.Streamed != tc.want[i] {
					t.Errorf("page %d streamed %v, want %v", i, p.Streamed, tc.want[i])
				}
			}
		})
	}
}
