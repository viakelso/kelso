package mcpserver_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// An operation that a service's rule keeps AI agents off is no tool, and an agent that looks for it learns whose rule that is before
// it calls. It goes by the principal's use, so one without an agent has everything (none has a token for /mcp, tokens.Service).
func TestBarredOperationsAreNamed(t *testing.T) {
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: "2020-01-01T00:00:00Z", Provider: "Demo", URL: "https://demo.example/terms"}}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldOn(t, reg, connection("work-github"))
	const op, rule = "github.issue.get", "This is Demo's rule (https://demo.example/terms)"
	for _, without := range []bool{false, true} {
		p := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite)
		p.WithoutAgent = without
		cs := w.client(p, mcpserver.Revision, nil)
		tools, err := cs.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		offered := slices.ContainsFunc(tools.Tools, func(tl *mcp.Tool) bool { return tl.Name == mcpserver.ToolOpRead || strings.Contains(tl.Name, "issue") })
		if offered != without {
			t.Errorf("without an agent %t: offered %t", without, offered)
		}
		for name, args := range map[string]any{mcpserver.ToolSessionInfo: nil, mcpserver.ToolOpsSearch: map[string]any{"query": "issue get"},
			mcpserver.ToolOpDescribe: map[string]any{"op": op}} {
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(res)
			if got := strings.Contains(string(b), rule); got == without || !without && name != mcpserver.ToolOpDescribe && !strings.Contains(string(b), op) {
				t.Errorf("without an agent %t, %s: %s", without, name, b)
			}
		}
	}
}
