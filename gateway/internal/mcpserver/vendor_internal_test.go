package mcpserver

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/pipeline"
)

func vendorList(n int) pipeline.MCPToolList {
	l := pipeline.MCPToolList{Connection: "con_x", Servers: []pipeline.MCPServer{{URL: "https://mcp.example/mcp"}}}
	for i := range n {
		name := fmt.Sprintf("tool_%02d", i)
		def := fmt.Sprintf(`{"name":%q,"title":"Tool %d","description":"%s","inputSchema":{"type":"object"},`+
			`"annotations":{"readOnlyHint":true}}`, name, i, strings.Repeat("long text ", 200))
		l.Tools = append(l.Tools, pipeline.MCPTool{Name: name, Pin: pipeline.PinUnpinned, Definition: json.RawMessage(def)})
	}
	return l
}

// kelso_mcp_tools answers in brief by default (no description or schema), filters by name, gives whole definitions of
// the tools named, and pages without dropping a tool silently.
func TestVendorListing(t *testing.T) {
	l := vendorList(30)
	brief, err := vendorListing(l, vendorQuery{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(brief)
	if strings.Contains(string(b), "long text") || strings.Contains(string(b), "inputSchema") ||
		!strings.Contains(string(b), "Tool 29") || len(brief["tools"].([]any)) != 30 {
		t.Fatalf("brief listing: %s", b)
	}
	whole, err := vendorListing(l, vendorQuery{Tools: []string{"tool_03", "tool_07"}})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(whole); len(whole["tools"].([]any)) != 2 || !strings.Contains(string(b), "inputSchema") {
		t.Fatalf("named tools: %s", b)
	}
	m, _ := vendorListing(l, vendorQuery{Match: "TOOL_1"})
	if len(m["tools"].([]any)) != 10 {
		t.Fatalf("match: %v", m["tools"])
	}
	var seen []string
	after := ""
	for range 10 {
		p, err := vendorListing(l, vendorQuery{Limit: 7, After: after})
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range p["tools"].([]any) {
			seen = append(seen, x.(map[string]any)["name"].(string))
		}
		next, _ := p["next"].(string)
		if next == "" {
			break
		}
		after = next
	}
	if len(seen) != 30 || seen[29] != "tool_29" {
		t.Fatalf("paged: %v", seen)
	}
	if _, err := vendorListing(l, vendorQuery{After: "nope"}); err == nil {
		t.Fatal("after an unknown tool: no error")
	}
}
