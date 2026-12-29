package notion

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
)

// TestSettableStatus: status.update sets a status property, or a select property named Status (databases made
// before Notion had status properties); never another select property or any other type.
func TestSettableStatus(t *testing.T) {
	for _, c := range []struct {
		name, typ string
		want      bool
	}{
		{"Status", "status", true},
		{"Stage", "status", true},
		{"Status", "select", true},
		{" status ", "select", true},
		{"Priority", "select", false},
		{"Visibility", "select", false},
		{"Status", "multi_select", false},
		{"Status", "rich_text", false},
	} {
		if got := settableStatus(c.name, nPropValue{Type: c.typ}); got != c.want {
			t.Errorf("%q %s: %v", c.name, c.typ, got)
		}
	}
}

// TestAppendSize: an append whose encoded body would pass the manifest's max_request_bytes is refused before the
// approval; the largest plain-ASCII input of the default max_items (50 blocks) fits, Notion's 100 of the longest
// text do not.
func TestAppendSize(t *testing.T) {
	ctx := &conformance.Ctx{}
	blocks := func(n int, s string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.Repeat(s, 2000)
		}
		return out
	}
	page := PageRef{Page: "7a5c0000-0000-4000-8000-000000000001"}
	if err := appendCheck(ctx, BlockAppendIn{PageRef: page, Blocks: blocks(defaultMaxItems, "a")}); err != nil {
		t.Errorf("ASCII: %v", err)
	}
	for _, s := range []string{"<", "😀", "\""} {
		if err := appendCheck(ctx, BlockAppendIn{Blocks: blocks(defaultMaxItems, s)}); err == nil {
			t.Errorf("%q × 100000 accepted", s)
		}
	}
	ctx.Conn.Config = map[string]string{"max_items": "100"}
	if err := appendCheck(ctx, BlockAppendIn{PageRef: page, Blocks: blocks(100, "a")}); err == nil || !strings.Contains(err.Error(), "too much text") {
		t.Errorf("100 × 2000 ASCII: %v", err)
	}
}
