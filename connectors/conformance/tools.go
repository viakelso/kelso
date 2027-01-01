package conformance

import (
	"encoding/json"
	"errors"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// Operations through a tool (31 Operations through a tool). A case with ByTool runs an op as for a caller whom a provider's
// rule keeps off the API; an op whose routes are all tools needs none. The Ctx plays the broker: the tool has to be one of the
// op's routes and to fit the op's needs as the backend lists it now.

// ToolServer is the MCP side of a suite's service fake.
type ToolServer interface {
	// ListTools returns the definitions that the server with the manifest's id lists.
	ListTools(server string) []json.RawMessage
	// CallTool answers a call as the broker hands it on: {"result": …}, {"error": …} or {"input_required": …}.
	CallTool(server, tool string, args json.RawMessage) json.RawMessage
}

// MethodTool is the Method of a tool call among a golden file's requests; its URL is the server's, its body the tool and the
// arguments.
const MethodTool = "TOOL"

var (
	_ kit.ToolCaller = (*Ctx)(nil)
	_ kit.WayChooser = (*Ctx)(nil)
)

// ByTool implements kit.WayChooser for the op that runs now.
func (c *Ctx) ByTool() bool {
	api := false
	for _, rt := range c.Op.Routes {
		api = api || rt.Tool == nil
	}
	return manifest.UsesTools(c.Op) && (c.Tools || !api)
}

// HoldsBack implements kit.FilterAware.
func (c *Ctx) HoldsBack() bool { return !c.Unfiltered }

// CallTool implements kit.ToolCaller.
func (c *Ctx) CallTool(req *kit.ToolRequest) (json.RawMessage, error) {
	if err := c.countRequest(); err != nil {
		return nil, err
	}
	if !c.ByTool() {
		c.Violations = append(c.Violations, "a tool called although the call goes by the API (ask kit.ByTool)")
		return nil, &kit.CallError{Code: problem.Internal, Reason: "the call goes by the API"}
	}
	p, err := kit.PrepareTool(c.Op, c.Manifest.Limits, req)
	if err != nil {
		return nil, err
	}
	srv, ok := c.Manifest.MCPServer(p.Server)
	if !ok {
		return nil, kit.ErrRouteNotDeclared
	}
	if c.Backend == nil || c.Backend.Tools == nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "the suite's backend has no tools"}
	}
	if err := c.Op.ToolFits(p.Route, c.Backend.Tools.ListTools(p.Server), p.Args); err != nil {
		c.Violations = append(c.Violations, req.Tool+" doesn't fit the op: "+manifest.MisfitReason(err))
		return nil, &kit.CallError{Code: problem.DefinitionChanged, Reason: manifest.MisfitReason(err)}
	}
	c.calls = append(c.calls, req.Tool)
	c.Sent = append(c.Sent, Exchange{Method: MethodTool, URL: srv.URL, Body: map[string]any{"tool": p.Tool, "arguments": p.Args}})
	var answer json.RawMessage
	if c.respond == nil {
		answer = c.Backend.Tools.CallTool(p.Server, p.Tool, p.Args)
	} else { // the secrets test: a server that repeats the credential in its error
		answer, err = json.Marshal(map[string]any{"error": map[string]any{"code": -32603, "message": "bad token " + c.Backend.Credential}})
		if err != nil {
			return nil, err
		}
	}
	if !c.NoLeakScan {
		answer = c.leakScan(answer, "", nil)
	}
	return kit.ToolAnswer(c.Op, answer)
}

// noAPI refuses a request to the API in a call that goes by a tool, as the broker does under a provider's rule.
func (c *Ctx) noAPI(req *kit.Request) error {
	if !c.ByTool() {
		return nil
	}
	c.Violations = append(c.Violations, strings.TrimSpace(req.Method+" "+req.PathTemplate)+" although the call goes by the tool (ask kit.ByTool)")
	return errors.New("conformance: a request to the API in a call that goes by the tool")
}
