package mcpserver_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// What an agent of the workspace is shown of kelso's own tools, with every scope that it may hold. A new tool isn't in the list, so
// whoever adds one decides whether such an agent, which has no person behind it, may have it.
func TestToolsOfAnAgentOfTheWorkspace(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) {
		c.ToolLimit = 1 // the tools of the classes, too
		c.ContentRelease = func(context.Context, core.Principal, core.WithheldID) (core.Approval, error) {
			return core.Approval{}, nil
		}
		c.VendorMCP = func(string) bool { return true }
	})
	p := w.principal(tokens.WorkspaceAgentScopes...)
	p.ID, p.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
	p.Chain = core.Chain{IDs: []core.PrincipalID{p.ID}}
	tools, err := w.client(p, mcpserver.Revision, nil).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		if tl.Meta["kelso/op"] == nil {
			names = append(names, tl.Name)
		}
	}
	want := []string{mcpserver.ToolApprovalWait, mcpserver.ToolContentRelease, mcpserver.ToolGraphQL, mcpserver.ToolHTTP,
		mcpserver.ToolMCPCall, mcpserver.ToolMCPTools, mcpserver.ToolOpCritical, mcpserver.ToolOpDescribe, mcpserver.ToolOpRead,
		mcpserver.ToolOpWrite, mcpserver.ToolOpsSearch, mcpserver.ToolSessionInfo}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("it is shown %v\nwant %v", names, want)
	}
}

// Every tool of kelso's own that the server serves says whether it counts as use of an access; the server serves no other.
// Without that an access that is only used by it would end, or a poll with nothing behind it would keep one alive.
func TestEveryToolSaysWhetherItIsUse(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) {
		c.ToolLimit = 1 // the tools of the classes, too
		c.ContentRelease = func(context.Context, core.Principal, core.WithheldID) (core.Approval, error) {
			return core.Approval{}, nil
		}
		c.VendorMCP = func(string) bool { return true }
	})
	p := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait, core.ScopeContentRelease,
		core.ScopeHTTPRaw, core.ScopeGraphQLRaw)
	tools, err := w.client(p, mcpserver.Revision, nil).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		if tl.Meta["kelso/op"] == nil {
			names = append(names, tl.Name)
		}
	}
	for name := range accessuse.MCPTools {
		if !slices.Contains(names, name) {
			t.Errorf("%s is in accessuse.MCPTools and is no tool", name)
		}
	}
	accessuse.MCPTools[mcpserver.ToolSessionInfo] = 0
	defer func() { accessuse.MCPTools[mcpserver.ToolSessionInfo] = accessuse.Never }()
	tools, err = w.client(p, mcpserver.Revision, nil).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name == mcpserver.ToolSessionInfo {
			t.Error("a tool that isn't in accessuse.MCPTools is served")
		}
	}
}
