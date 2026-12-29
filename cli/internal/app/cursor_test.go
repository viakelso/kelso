package app

import (
	"encoding/json"
	"strings"
	"testing"

	gen "viakelso.com/kelso/cli/internal/fakegw/gen"
)

// TestNextPageFromPrintedCursor: a page's next, as `kelso call <op> limit=1` prints it (JSON off a terminal, read back
// by `jq -r .next`), goes back to the gateway byte for byte as `cursor=<next>` with the same arguments (the
// CLI changes nothing on the way). The cursor is as long as a Jira one and uses every base64url character.
func TestNextPageFromPrintedCursor(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	op := &h.g.Catalog.Ops[0]
	op.Id = "jira.issue.search"
	op.InputSchema = gen.JSONObject{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"limit":  map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
		"cursor": map[string]any{"type": "string", "maxLength": 4096},
		"jql":    map[string]any{"type": "string", "maxLength": 2000},
	}}
	cursor := "kc1." + strings.Repeat("AZaz09-_", 39) + "Q"
	var inputs []map[string]any
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		inputs = append(inputs, *req.Body)
		if _, ok := (*req.Body)["cursor"]; ok {
			return okResult(map[string]any{"items": []any{}, "complete": true})
		}
		return okResult(map[string]any{"items": []any{map[string]any{"key": "KEL-1"}}, "next": cursor, "complete": false})
	}
	r := h.run("call", "jira.issue.search", "limit=1", "jql=status != Done")
	if r.code != 0 {
		t.Fatalf("page 1: exit %d: %s", r.code, r.err)
	}
	var page struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal([]byte(r.out), &page); err != nil || page.Next != cursor {
		t.Fatalf("printed next %q (%v), want the cursor byte for byte:\n%s", page.Next, err, r.out)
	}
	if r := h.run("call", "jira.issue.search", "limit=1", "jql=status != Done", "cursor="+page.Next); r.code != 0 {
		t.Fatalf("page 2: exit %d: %s", r.code, r.err)
	}
	if len(inputs) != 2 || inputs[1]["cursor"] != cursor || inputs[1]["jql"] != inputs[0]["jql"] {
		t.Fatalf("inputs %v, want page 2 with the cursor byte for byte and the same arguments", inputs)
	}
}
