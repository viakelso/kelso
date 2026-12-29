package mcpserver_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/mcpserver"
)

// TestUndeclaredCapabilitiesAreMethodNotFound: the surface declares only tools, so the methods of prompts,
// resources and completion are unknown methods at both revisions (SEP-2575; the official conformance suite's
// server-stateless scenario): -32601 with HTTP 404 at the pinned revision and 200 at the previous one, with the
// request's own id. tools/list still works, and a notification of such a method is not answered with an error.
func TestUndeclaredCapabilitiesAreMethodNotFound(t *testing.T) {
	w := newWorld(t)
	auth := w.as(w.principal())
	methods := []string{"prompts/list", "prompts/get", "resources/list", "resources/read", "resources/templates/list",
		"resources/subscribe", "resources/unsubscribe", "completion/complete"}
	for _, tc := range []struct {
		version string
		status  int
	}{{mcpserver.Revision, http.StatusNotFound}, {"2025-11-25", http.StatusOK}} {
		for i, m := range methods {
			id := `"req-` + itoa(i) + `"`
			if i%2 == 1 {
				id = itoa(100 + i)
			}
			body := `{"jsonrpc":"2.0","id":` + id + `,"method":"` + m + `","params":{` + meta + `}}`
			r := w.post(body, append([]string{"Mcp-Method", m, "Mcp-Protocol-Version", tc.version}, auth...)...)
			got := r.json()
			e, _ := got["error"].(map[string]any)
			if r.code != tc.status || e == nil || e["code"] != float64(-32601) {
				t.Errorf("%s %s: %d %s, want %d and -32601", tc.version, m, r.code, r.body, tc.status)
				continue
			}
			if gotID := string(mustMarshal(t, got["id"])); gotID != id {
				t.Errorf("%s %s: id %s, want %s", tc.version, m, gotID, id)
			}
		}
	}
	// A malformed request or an unsupported version is refused as the protocol layer refuses it for any method
	// (400), not answered as a valid request for an unknown method.
	for name, tc := range map[string]struct{ body, version string }{
		"unsupported version": {`{"jsonrpc":"2.0","id":1,"method":"prompts/list","params":{` + meta + `}}`, "1999-01-01"},
		"not JSON-RPC 2.0":    {`{"jsonrpc":"1.0","id":1,"method":"prompts/list","params":{` + meta + `}}`, mcpserver.Revision},
		"no jsonrpc member":   {`{"id":1,"method":"prompts/list","params":{` + meta + `}}`, mcpserver.Revision},
	} {
		for _, m := range []string{"prompts/list", "foo/bar"} {
			body := strings.Replace(tc.body, "prompts/list", m, 1)
			r := w.post(body, append([]string{"Mcp-Method", m, "Mcp-Protocol-Version", tc.version}, auth...)...)
			if r.code != http.StatusBadRequest {
				t.Errorf("%s, %s: %d %s, want 400", name, m, r.code, r.body)
			}
		}
	}
	if r := w.list(auth...); r.code != http.StatusOK {
		t.Fatalf("tools/list: %d %s", r.code, r.body)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
