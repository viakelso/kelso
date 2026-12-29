package mcpserver_test

import (
	"strconv"
	"testing"

	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// TestResponsesNameTheResponseSize: every response of /mcp, a refusal at the boundary included, names the gateway's
// response size, so the CLI's shim reads by it; without one configured it is the default.
func TestResponsesNameTheResponseSize(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.MaxResponse = 3 << 20 })
	if r := w.post(`{}`, "Authorization", ""); r.h.Get(tunnelwire.Header) != strconv.Itoa(3<<20) {
		t.Fatalf("refusal: %q (%d)", r.h.Get(tunnelwire.Header), r.code)
	}
	if r := w.post(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+meta+`}}`, append(w.as(w.principal()), "Mcp-Method", "tools/list")...); r.code != 200 ||
		r.h.Get(tunnelwire.Header) != strconv.Itoa(3<<20) {
		t.Fatalf("answer: %q (%d)", r.h.Get(tunnelwire.Header), r.code)
	}
	d := newWorld(t)
	if r := d.post(`{}`, "Authorization", ""); r.h.Get(tunnelwire.Header) != strconv.Itoa(tunnelwire.DefaultMaxResponse) {
		t.Fatalf("default: %q", r.h.Get(tunnelwire.Header))
	}
}
