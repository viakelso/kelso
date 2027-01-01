package kit

import (
	"bytes"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Operations through a tool (31 Operations through a tool). A route may be a tool of one of the connector's MCP servers.
// Op code calls it with CallTool, as it sends a request with Do; the runtime signs the call for the op, and the broker
// refuses it (definition_changed, nothing called) when the server's tool no longer fits the op.
//
//	var page struct{ Files []file `json:"files"` }
//	err := kit.CallTool(ctx, "files/search", map[string]any{"query": in.Query}, &page)

// WayChooser is implemented by a Ctx that knows which way the call takes. Connector code calls the package function ByTool.
type WayChooser interface {
	ByTool() bool
}

// ByTool reports whether the call goes by the op's tool and not by the service's API: for an op with both ways, when a
// provider's rule keeps this caller off the API (manifest.ProviderRule). The runtime and the broker refuse the other way, so
// op code with both asks here first.
func ByTool(ctx Ctx) bool {
	c, ok := ctx.(WayChooser)
	return ok && c.ByTool()
}

// FilterAware is implemented by a Ctx that knows whether the connection holds sensitive text back. Connector code calls the
// package function HoldsBack.
type FilterAware interface {
	HoldsBack() bool
}

// HoldsBack reports whether the content filter takes sensitive text out of what the call returns (10 Sensitive text). Op code
// whose service gives the filter less to go by asks it before it reads something a second time to fill that gap. It is true
// when that isn't known.
func HoldsBack(ctx Ctx) bool {
	c, ok := ctx.(FilterAware)
	return !ok || c.HoldsBack()
}

// ToolRequest is one tool call an op wants to make.
type ToolRequest struct {
	Tool string          // the tool's address, as the op's route names it
	Args json.RawMessage // a JSON object
}

// ToolCaller is implemented by a Ctx that calls tools. Connector code calls the package function CallTool. The result is
// the tool's structured answer, nil without one.
type ToolCaller interface {
	CallTool(req *ToolRequest) (json.RawMessage, error)
}

// ErrNoToolCaller: CallTool on a Ctx that calls no tools (a test Ctx, a declared read).
var ErrNoToolCaller = &CallError{Code: problem.Internal, Reason: "this runtime calls no tools"}

// CallTool calls a tool of the op's routes with args, a value that encodes as a JSON object (nil for none), and decodes
// the tool's structured answer into out unless out is nil. The errors of ToolAnswer are the service's.
func CallTool(ctx Ctx, tool string, args, out any) error {
	c, ok := ctx.(ToolCaller)
	if !ok {
		return ErrNoToolCaller
	}
	req := &ToolRequest{Tool: tool}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return &CallError{Code: problem.Internal, Reason: "tool arguments"}
		}
		req.Args = b
	}
	answer, err := c.CallTool(req)
	if err != nil || out == nil {
		return err
	}
	if len(answer) == 0 || json.Unmarshal(answer, out) != nil {
		return ErrUpstreamBody
	}
	return nil
}

// PreparedTool is a tool call checked against its op.
type PreparedTool struct {
	Server string // the server's id in the manifest
	Tool   string // the tool's own name
	Args   json.RawMessage
	AH     []byte // the arguments hash the grant binds
	Route  manifest.Route
}

// PrepareTool checks req against op: the tool is one of the op's routes, and the arguments are a JSON object within the
// manifest's request limit.
func PrepareTool(op manifest.Op, lim *manifest.Limits, req *ToolRequest) (*PreparedTool, error) {
	if req == nil {
		return nil, ErrRouteNotDeclared
	}
	rt, ok := manifest.OpTool(op, req.Tool)
	if !ok {
		return nil, ErrRouteNotDeclared
	}
	args := json.RawMessage(bytes.TrimSpace(req.Args))
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	if args[0] != '{' {
		return nil, &CallError{Code: problem.Internal, Reason: "tool arguments are a JSON object"}
	}
	maxBytes := int64(DefaultMaxRequestBytes)
	if lim != nil && lim.MaxRequestBytes > 0 {
		maxBytes = lim.MaxRequestBytes
	}
	if int64(len(args)) > maxBytes {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "the request is larger than this connector sends"}
	}
	ah, err := grant.JSONHash(args)
	if err != nil {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "the arguments aren't JSON a tool can be sent"}
	}
	id, name := manifest.SplitTool(req.Tool)
	return &PreparedTool{Server: id, Tool: name, Args: args, AH: ah, Route: rt}, nil
}

// JSON-RPC errors a server gives before it runs a tool.
var toolNotRun = map[int]bool{-32700: true, -32600: true, -32601: true, -32602: true}

// codeMissingCapability is a server without sessions that needs to ask the person something, which the broker doesn't
// announce it can pass on.
const codeMissingCapability = -32021

// ErrToolAsks: the service wants to ask the person something before it runs the tool.
var ErrToolAsks = &Error{Class: ErrSourceForbidden, Message: "the service asks for a confirmation",
	Reason: "the service wants the person to confirm this with it, which kelso can't pass on; nothing was changed"}

// ToolAnswer reads the broker's answer to an op's tool call and returns the tool's structured content. A tool that failed
// may have done a part of its work, and nothing in the answer says so: for a write the error is transient, which leaves
// an at_most_once write unknown unless op code knows better (NotDone). A call the server refused before it ran the tool,
// and any failure of a read, is invalid_input.
func ToolAnswer(op manifest.Op, answer []byte) (json.RawMessage, error) {
	var a struct {
		Result *struct {
			IsError    bool            `json:"isError"`
			Structured json.RawMessage `json:"structuredContent"`
			Content    []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Asks json.RawMessage `json:"input_required"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		return nil, ErrUpstreamBody
	}
	failed := &Error{Class: ErrInvalidInput}
	if op.Kind != manifest.KindRead {
		failed.Class = ErrTransient
	}
	switch {
	case a.Asks != nil:
		return nil, ErrToolAsks
	case a.Error != nil:
		if a.Error.Code == codeMissingCapability {
			return nil, ErrToolAsks
		}
		if toolNotRun[a.Error.Code] {
			failed.Class = ErrInvalidInput
		}
		failed.Message = Scrub(a.Error.Message, MaxErrorMessage)
		return nil, failed
	case a.Result == nil:
		return nil, ErrUpstreamBody
	case a.Result.IsError:
		failed.FromTool = true
		for _, c := range a.Result.Content {
			if c.Text != "" {
				failed.Message = Scrub(c.Text, MaxErrorMessage)
				break
			}
		}
		return nil, failed
	}
	return a.Result.Structured, nil
}
