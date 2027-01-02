package approvals_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// An approval names the vendor tool it is about, with anything hidden in the vendor's name made visible.
func TestAnApprovalNamesItsVendorTool(t *testing.T) {
	w := newWorld(t)
	h := w.holdRequest(w.comment("hello"))
	h.Descriptor.Op, h.Descriptor.Tier, h.Descriptor.MCP = nil, core.TierMCP, &core.MCPRef{Server: "github", Tool: "create\u200b_event", Class: "write"}
	a, err := w.svc.Hold(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	if a.Op != "mcp.tool@1" || a.Tool != `create\u{200B}_event` {
		t.Fatalf("op %q, tool %q", a.Op, a.Tool)
	}
	if other := w.hold(w.comment("bye")); other.Tool != "" {
		t.Fatalf("another operation names the tool %q", other.Tool)
	}
}
