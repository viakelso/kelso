package pipeline

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Vendor MCP tools (tier 2r; 31 Custom MCP servers): a call of a tool on the remote MCP server a connector's manifest
// names (manifest.MCP), with the connection's credential, which the broker holds and injects. It runs through the
// same fixed stages as an op call. Describe classifies the tool: a tool the owner pinned (policy
// permissions.services.<label>.tools) is classified by the manifest's tool patterns, then the owner's; any other
// tool, and a pinned one no pattern classifies, is an unknown write, which the unknown-requests setting decides.
// Where the settings let tools run on any definition (tool_definitions: any) the pins decide nothing: the patterns
// classify every tool, and a call binds the definition the server lists right before it.
// Annotations a server sends (readOnlyHint) are shown, never trusted. A held call shows the approver the tool, its
// class and the arguments, and runs as that one call once approved. Execute sends one mcp action whose grant names
// the tool, the pinned definition hash and the arguments hash: the broker lists the tools, refuses the call when
// the tool's definition no longer hashes to the pin (definition_changed), checks the class against its own copy of
// the manifest and calls it. The answer ({"result": …} or {"error": …}) is screened like a raw response: every
// string through the detectors, long text as free text, so injection is marked and filtered content removed.

// MCPServers gives the manifest of a connection's connector: *opruntime.Runtime implements it.
type MCPServers interface {
	MCPManifest(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (*manifest.Manifest, map[string]string, error)
}

// PinSource returns the vendor tools the owner pinned for a connection, and whether its tools run on any definition
// instead (policy.ToolDefinitionsAny). latest reads the settings from the database, never from a cache. *policy.Engine
// implements it.
type PinSource interface {
	Pins(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) (pins map[string][]byte, anyDefinition bool, err error)
	// HoldsSensitive reports whether the connection holds recognised sensitive text back.
	HoldsSensitive(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) (bool, error)
}

// MCPCallRequest is one tool call as the API received it.
type MCPCallRequest struct {
	Principal  core.Principal
	Connection string // id or label
	Tool       string
	Arguments  json.RawMessage // a JSON object; empty means {}
	DryRun     bool
}

// MCPListRequest asks for a connection's vendor tools.
type MCPListRequest struct {
	Principal  core.Principal
	Connection string // id or label
}

// Pin states of a listed tool.
const (
	PinPinned   = "pinned"   // pinned, and the definition is the pinned one
	PinChanged  = "changed"  // pinned, and the definition changed since: calls are refused until it is pinned again, or run on any
	PinUnpinned = "unpinned" // not pinned: calls are unknown writes, unless tools run on any definition
)

// MCPTool is one tool of a listing: its screened definition, its current definition hash, whether the owner pinned
// it, and the class its calls get once pinned (Known: they have it now).
type MCPTool struct {
	Name           string          `json:"name"`
	DefinitionHash string          `json:"definition_hash"`
	Pin            string          `json:"pin"`
	PinnedHash     string          `json:"pinned_hash,omitempty"`
	Class          MCPToolClass    `json:"class"`
	Known          bool            `json:"known"`
	Definition     json.RawMessage `json:"definition"`
}

// MCPToolClass is a tool's class: by a pattern (its id) or the protocol default, an unknown write.
type MCPToolClass struct {
	Kind    string   `json:"kind"`
	Risk    int      `json:"risk"`
	Effects []string `json:"effects"`
	By      string   `json:"by"`
	Pattern string   `json:"pattern,omitempty"`
}

// MCPToolList is the output of a listing: the tools of every MCP server of the connector that answered.
type MCPToolList struct {
	Connection string      `json:"connection"`
	Servers    []MCPServer `json:"servers"`
	Complete   bool        `json:"complete"` // no server is missing
	Tools      []MCPTool   `json:"tools"`

	size int64 // of the server's answer
}

// MCPServer is a server of a listing. Error is the problem code of a server whose tools are missing from it; Reason says that
// the listing's own time or size is why.
type MCPServer struct {
	ID     string `json:"id,omitempty"`
	URL    string `json:"url"`
	Error  string `json:"error,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Closed: the connection holds sensitive text back, so only operations call this server's tools now (toolsOpen).
	Closed bool `json:"closed,omitempty"`
}

// mcpListOp names a listing in descriptors and decisions: a read of the server's tool definitions.
const mcpListOp = "mcp.tools_list"

// mcpInput is a tool call's stored input: what the approver approves and the descriptor hash covers.
type mcpInput struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

// CallMCP runs a vendor tool call through steps 1 to 12. A refused call returns a *kelso.Error carrying the call
// id; a held one returns StatusApprovalRequired.
func (p *Pipeline) CallMCP(ctx context.Context, req MCPCallRequest) (CallResponse, error) {
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: req.Principal}
	ctx = r.with(ctx)
	resp, err := r.mcp1to6(ctx, req)
	if err != nil {
		return CallResponse{}, r.refuse(ctx, err)
	}
	if resp != nil {
		return *resp, nil
	}
	return r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Input: r.input, DH: r.dh, MCP: r.mcp})
}

// mcpConnection resolves the connection of a tool call or listing and its connector's manifest, which must name an
// MCP server.
func (r *run) mcpConnection(ctx context.Context, con string) (core.ConnectionRef, *manifest.Manifest, error) {
	p := r.p
	if p.cfg.RawConnections == nil || p.cfg.MCPServers == nil {
		return core.ConnectionRef{}, nil, kelso.New(problem.NotFound, "op")
	}
	conn, err := p.cfg.RawConnections.RawConnection(ctx, r.pr, con, manifest.ToolOp)
	if err != nil {
		return core.ConnectionRef{}, nil, err
	}
	m, config, err := p.cfg.MCPServers.MCPManifest(ctx, r.pr.Workspace, conn.ID)
	if err != nil {
		return core.ConnectionRef{}, nil, err
	}
	if len(m.MCP) == 0 {
		return core.ConnectionRef{}, nil, kelso.New(problem.NotFound, "the connector has no MCP server")
	}
	r.mcpConfig = config
	return conn, m, nil
}

func (r *run) mcp1to6(ctx context.Context, req MCPCallRequest) (*CallResponse, error) {
	p := r.p
	r.enter(StepAuthenticate)
	if r.pr.ID == "" || r.pr.Workspace == "" {
		return nil, kelso.New(problem.Unauthenticated, "")
	}
	r.desc.Tier = core.TierMCP
	if !manifest.ValidToolAddress(req.Tool) {
		return nil, kelso.New(problem.InvalidInput, "tool: 1 to 128 letters, digits, '_', '-' and '.', after the server's id and a / if it has one")
	}
	args, err := mcpArguments(req.Arguments)
	if err != nil {
		return nil, err
	}
	if !r.pr.HasScope(core.ScopeOpsRead) && !r.pr.HasScope(core.ScopeOpsWrite) {
		return nil, core.MissingScope(r.pr, core.ScopeOpsWrite)
	}
	r.enter(StepResolve)
	conn, m, err := r.mcpConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	srv, tool, err := serverOf(m, req.Tool)
	if err != nil {
		return nil, err
	}
	r.enter(StepDescribe)
	pinned, err := r.describeMCP(ctx, conn, m, srv, tool, args, nil)
	if err != nil {
		return nil, err
	}
	// A known read needs ops:read; every other call ops:write (an unknown tool is a write).
	scope := core.ScopeOpsWrite
	if r.desc.Op.Known() && r.desc.Op.Kind == manifest.KindRead {
		scope = core.ScopeOpsRead
	}
	if !r.pr.HasScope(scope) {
		return nil, core.MissingScope(r.pr, scope)
	}
	r.enter(StepOutbound)
	if err := p.checkOutbound(ctx, r.desc, r.input); err != nil {
		return nil, err
	}
	r.enter(StepDecide)
	r.decision = p.cfg.Policy.Decide(ctx, r.desc, core.DecisionContext{DryRun: req.DryRun})
	r.decided = true
	if err := r.usable(ctx); err != nil {
		return nil, err
	}
	if req.DryRun {
		if err := r.logDryRun(ctx); err != nil {
			return nil, err
		}
		return &CallResponse{Call: r.call, Status: StatusDryRun, Decision: r.decision, DH: r.dh}, nil
	}
	switch r.decision.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
	default:
		return nil, core.Denial(r.decision)
	}
	// A tool that isn't bound to a pin runs on the definition the server lists now: the grant (and an approval)
	// binds that hash, so a tool changed after it was shown is refused.
	var def json.RawMessage
	if !pinned {
		tool, err := r.currentTool(ctx, conn, srv, req.Tool)
		if err != nil {
			return nil, err
		}
		r.mcp.TDH, _ = manifest.ParseToolHash(tool.DefinitionHash)
		r.desc.MCP.DefinitionHash = tool.DefinitionHash
		def = tool.Definition
	}
	if r.decision.Outcome == core.OutcomeAllow {
		return nil, nil
	}
	r.decision.Outcome = core.OutcomeAsk
	r.enter(StepApprove)
	h := core.HoldRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, DH: r.dh, Summary: r.summary,
		Input: r.input, N: 1, RH: r.mcp.AH, Preview: r.maskPreview(ctx, kit.Preview{Text: mcpPreview(r.desc, args, def)})}
	h.Origin, h.Scopes = r.origin(), r.def.Scopes
	a, err := p.cfg.Approvals.Hold(ctx, h)
	if err != nil {
		return nil, err
	}
	r.emit(ctx, Event{Type: "approval.requested", Approval: a.ID})
	return &CallResponse{Call: r.call, Status: StatusApprovalRequired, Decision: r.decision, DH: r.dh, Approval: &a}, nil
}

// mcpArguments checks a call's arguments: a JSON object, {} when empty.
func mcpArguments(in json.RawMessage) (json.RawMessage, error) {
	in = bytes.TrimSpace(in)
	if len(in) == 0 || string(in) == "null" {
		return json.RawMessage(`{}`), nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(in, &obj); err != nil || obj == nil {
		return nil, kelso.New(problem.InvalidInput, "arguments: a JSON object")
	}
	return in, nil
}

// serverOf returns the server of the tool at address and the tool's name there.
func serverOf(m *manifest.Manifest, address string) (*manifest.MCP, string, error) {
	id, tool := manifest.SplitTool(address)
	srv, ok := m.MCPServer(id)
	switch {
	case ok:
		return srv, tool, nil
	case id == "":
		return nil, "", kelso.New(problem.InvalidInput, "tool: write it as it is listed, <server>/<tool>, because this service's MCP servers have names")
	}
	return nil, "", kelso.New(problem.NotFound, "the connector has no MCP server "+id)
}

// describeMCP classifies a call of srv's tool with the owner's pins and patterns and sets the run's descriptor, input,
// summary, dh and MCP call. pinned reports whether the call is bound to the owner's pin; tdh is then the pin, else
// zero (or, for an approved call, held: the definition hash the approval bound). It returns pinned.
func (r *run) describeMCP(ctx context.Context, conn core.ConnectionRef, m *manifest.Manifest, srv *manifest.MCP, tool string,
	args json.RawMessage, held []byte) (bool, error) {
	p, address := r.p, manifest.ToolAddress(srv.ID, tool)
	if tool != manifest.ToolsList {
		if err := r.toolsOpen(ctx, conn, srv, len(held) == 32); err != nil {
			return false, err
		}
	}
	is, err := r.classifyTool(ctx, conn, m, address, len(held) == 32) // an approved call runs with no listing in between
	if err != nil {
		return false, err
	}
	pinned, op := is.pin != nil, is.op
	tdh := make([]byte, 32)
	switch {
	case pinned:
		tdh = append([]byte(nil), is.pin...)
	case len(held) == 32:
		tdh = append([]byte(nil), held...)
	}
	ah, err := grant.JSONHash(args)
	if err != nil {
		return false, hashRefusal("arguments", err)
	}
	input, err := json.Marshal(mcpInput{Tool: address, Arguments: args})
	if err != nil {
		return false, kelso.New(problem.InvalidInput, "arguments")
	}
	var argMap map[string]any
	_ = decodeNumbers(args, &argMap)
	if argMap == nil {
		argMap = map[string]any{}
	}
	ref := &core.MCPRef{Server: m.MCPServerName(srv), Tool: tool, Class: is.class(), Unpinned: is.unpinned}
	if tdh != nil && !bytes.Equal(tdh, make([]byte, 32)) {
		ref.DefinitionHash = manifest.ToolHashString(tdh)
	}
	r.desc = core.Descriptor{Workspace: r.pr.Workspace, Connection: conn, Tier: core.TierMCP, Action: core.ActionCall,
		Op: &op, MCP: ref, Args: argMap, Targets: map[string][]string{}, Principal: r.pr,
		Session: core.SessionRef{ID: r.pr.Session, Taint: core.TaintNone}, Now: p.cfg.Clock.Now(), Slots: m.SlotsOf(srv, r.mcpConfig)}
	r.def = core.OpDef{Connection: conn, Op: core.OpRef{ID: manifest.ToolOp, Version: 1, Kind: op.Kind, Risk: op.Risk,
		Effects: op.Effects, Wire: manifest.WireSingle}}
	r.input, r.mcpManifest, r.mcpTool, r.pinned = input, m, address, pinned
	r.mcp = &core.MCPCall{Server: ref.Server, Tool: tool, Arguments: args, TDH: tdh, AH: ah}
	r.summary = SafeSummary("MCP " + address)
	r.def.Title = r.summary
	dh, err := dhOf(r.pr.Workspace, r.def, input)
	if err != nil {
		return false, hashRefusal("arguments", err)
	}
	r.dh = [32]byte(dh)
	return pinned, nil
}

// toolIs is what the settings make of a tool: its class, the pinned definition it runs on (nil: none), and whether it
// would need one that nobody gave (core.MCPRef.Unpinned).
type toolIs struct {
	op       core.OpRef
	pin      []byte
	unpinned bool
}

func (t toolIs) class() string {
	if !t.op.Known() {
		return "unknown"
	}
	return t.op.Kind
}

// toolsClosed reports whether srv's tools are for kelso's operations alone now (manifest.MCP.Tools).
func (p *Pipeline) toolsClosed(ctx context.Context, wsp core.WorkspaceID, conn core.ConnectionRef, srv *manifest.MCP, latest bool) (bool, error) {
	if srv.Tools != manifest.MCPToolsFiltered {
		return false, nil
	}
	if p.cfg.Pins == nil {
		return true, nil
	}
	holds, err := p.cfg.Pins.HoldsSensitive(ctx, wsp, conn, latest)
	if kelso.CodeOf(err) == problem.NotFound { // no policy lets anything through
		return true, nil
	}
	return holds, err
}

// toolsOpen refuses a call of one of srv's tools as such while they are closed.
func (r *run) toolsOpen(ctx context.Context, conn core.ConnectionRef, srv *manifest.MCP, latest bool) error {
	closed, err := r.p.toolsClosed(ctx, r.pr.Workspace, conn, srv, latest)
	if err != nil || !closed {
		return err
	}
	return kelso.New(problem.PolicyDenied, "the tool wasn't called: this connection holds back sign-in codes, links and keys, and "+
		"kelso can't recognise them as well in what this server's own tools return. Use kelso's operations for the service, or "+
		"let somebody who may change this connection's setting for sign-in codes, links and keys let them through, which opens "+
		"the tools too")
}

// toolsOpenNow is toolsOpen for a running tool call.
func (r *run) toolsOpenNow(ctx context.Context) error {
	id, _ := manifest.SplitTool(r.mcpTool)
	srv, ok := r.mcpManifest.MCPServer(id)
	if !ok {
		return kelso.New(problem.NotFound, "the connector has no such MCP server")
	}
	return r.toolsOpen(ctx, r.desc.Connection, srv, true)
}

// classifyTool classifies the tool at address tool with the owner's pins and patterns; latest reads them from the database.
func (r *run) classifyTool(ctx context.Context, conn core.ConnectionRef, m *manifest.Manifest, tool string, latest bool) (toolIs, error) {
	p := r.p
	var owner []manifest.Pattern
	var pins map[string][]byte
	var anyDefinition bool
	var err error
	if p.cfg.Patterns != nil {
		if owner, err = p.cfg.Patterns.Patterns(ctx, r.pr.Workspace, conn, latest); err != nil && kelso.CodeOf(err) != problem.NotFound {
			return toolIs{}, err
		}
	}
	if p.cfg.Pins != nil {
		if pins, anyDefinition, err = p.cfg.Pins.Pins(ctx, r.pr.Workspace, conn, latest); err != nil && kelso.CodeOf(err) != problem.NotFound {
			return toolIs{}, err
		}
	}
	cls := m.ClassifyTool(tool, owner)
	if anyDefinition {
		return toolIs{op: mcpOpRef(cls)}, nil
	}
	if pin, ok := pins[tool]; ok {
		return toolIs{op: mcpOpRef(cls), pin: pin}, nil
	}
	return toolIs{op: mcpOpRef(manifest.Class{Kind: manifest.KindWrite, By: manifest.ByDefault}), unpinned: true}, nil
}

// toolNow is d, a running tool call, as the settings classify its tool now. The definition it is bound to stays: one that
// isn't the pinned one any more is refused.
func (r *run) toolNow(ctx context.Context, d core.Descriptor) (core.Descriptor, error) {
	if err := r.toolsOpenNow(ctx); err != nil {
		return d, err
	}
	is, err := r.classifyTool(ctx, d.Connection, r.mcpManifest, r.mcpTool, true)
	if err != nil {
		return d, err
	}
	if is.pin != nil && !bytes.Equal(is.pin, r.mcp.TDH) {
		return d, kelso.New(problem.DefinitionChanged, "the tool was pinned on another definition while the call ran")
	}
	ref := *d.MCP
	ref.Class, ref.Unpinned = is.class(), is.unpinned
	d.Op, d.MCP = &is.op, &ref
	return d, nil
}

// toolChanged is err, of a tool call: the broker's refusal of a definition that isn't the bound one speaks of the owner's pin,
// but a call that isn't bound to one runs when it is made again.
func (r *run) toolChanged(err error) error {
	var ke *kelso.Error
	if r.mcp == nil || r.pinned || !errors.As(err, &ke) || ke.Refusal != grant.RefusalDefinitionChanged || ke.Unanswered {
		return err
	}
	c := *ke
	c.Detail = "the server changed the tool's definition right before the call, so the tool wasn't called; call it again"
	return &c
}

// mcpOpRef is the descriptor's op part of a tool's class: a pattern by its id, or an unknown write.
func mcpOpRef(c manifest.Class) core.OpRef {
	o := core.OpRef{Kind: c.Kind, Risk: c.Risk, Effects: append([]string{}, c.Effects...), Wire: manifest.WireSingle,
		ClassifiedBy: c.By, Version: 1}
	if o.Risk == 0 {
		o.Risk = 2
		if c.Kind == manifest.KindRead {
			o.Risk = 1
		}
	}
	if c.By == manifest.ByPattern && len(c.Ops) > 0 {
		o.ID = c.Ops[0]
	} else {
		o.ID = manifest.ToolOp
	}
	return o
}

// mcpPreview is what the approver sees of a held tool call: the tool and its class, the definition the server
// lists now for a tool the owner hasn't pinned, and the arguments as sent.
func mcpPreview(d core.Descriptor, args, def json.RawMessage) string {
	var b strings.Builder
	b.WriteString("MCP tool " + d.MCP.Tool + " on " + d.MCP.Server + " (" + d.MCP.Class + ")")
	if len(def) > 0 {
		var head struct {
			Title       string `json:"title"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(def, &head)
		if head.Title != "" {
			b.WriteString("\n" + head.Title)
		}
		if head.Description != "" {
			b.WriteString("\n\n" + head.Description)
		}
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, args, "", "  ") == nil {
		args = pretty.Bytes()
	}
	b.WriteString("\n\narguments:\n")
	b.Write(args)
	return b.String()
}

// currentTool lists the tools of srv (a call of its own, logged as one) and returns the one at address as the server lists
// it now. The listing serves the call, which has passed its own scope check: it needs no scope of its own (an agent
// with ops:write alone can call a tool it may not list).
func (r *run) currentTool(ctx context.Context, conn core.ConnectionRef, srv *manifest.MCP, address string) (MCPTool, error) {
	list, err := r.p.listTools(ctx, MCPListRequest{Principal: r.pr, Connection: string(conn.ID)}, srv.ID, true, time.Time{})
	if err != nil {
		return MCPTool{}, err
	}
	for _, t := range list.Tools {
		if t.Name == address {
			return t, nil
		}
	}
	return MCPTool{}, kelso.New(problem.NotFound, "the server lists no tool "+address)
}

// approvedMCP prepares an approved tool call's run: the connection must still be visible, the call must classify
// as it did when it was held (a pin, a pattern or the manifest may have changed since), and a pinned tool's pin
// must be the definition the approval bound. It then runs as the one call the approver saw.
func (r *run) approvedMCP(ctx context.Context, cl core.Claimed) (core.RunRequest, error) {
	r.enter(StepResolve)
	if cl.Descriptor.Op == nil || cl.Descriptor.MCP == nil {
		return core.RunRequest{}, kelso.New(problem.NotFound, "op")
	}
	conn, m, err := r.mcpConnection(ctx, string(cl.Descriptor.Connection.ID))
	if err != nil {
		return core.RunRequest{}, err
	}
	r.enter(StepDescribe)
	var in mcpInput
	if err := json.Unmarshal(cl.Input, &in); err != nil {
		return core.RunRequest{}, kelso.New(problem.InvalidInput, "input")
	}
	srv, tool, err := serverOf(m, in.Tool)
	if err != nil {
		return core.RunRequest{}, err
	}
	held, _ := manifest.ParseToolHash(cl.Descriptor.MCP.DefinitionHash)
	if _, err := r.describeMCP(ctx, conn, m, srv, tool, in.Arguments, held); err != nil {
		return core.RunRequest{}, err
	}
	if !sameClass(*r.desc.Op, *cl.Descriptor.Op) {
		return core.RunRequest{}, kelso.New(problem.Conflict, "the tool classifies differently than when it was approved")
	}
	if r.desc.MCP.DefinitionHash != cl.Descriptor.MCP.DefinitionHash {
		return core.RunRequest{}, kelso.New(problem.DefinitionChanged, "the tool was pinned again since it was approved")
	}
	if !bytes.Equal(r.mcp.AH, cl.RH) {
		return core.RunRequest{}, kelso.New(problem.Conflict, "the call is not the one that was approved")
	}
	r.desc, r.summary = cl.Descriptor, cl.Approval.Summary
	if cl.Decision.Outcome != core.OutcomeAllow {
		return core.RunRequest{}, core.Denial(cl.Decision)
	}
	return core.RunRequest{Call: r.call, Descriptor: cl.Descriptor, Decision: cl.Decision, Def: r.def,
		Input: cl.Input, DH: r.dh, Approval: r.approval, MCP: r.mcp}, nil
}

// listAtOnce is how many servers of a connector are listed at a time: a connection runs four requests at once unless its
// ceiling says otherwise, and the broker refuses the rest.
const listAtOnce = 4

// Why a server is missing from a listing although it may be well (MCPServer.Reason).
const (
	ListingTimeout  = "timeout"   // the listing's time was over before the server had answered
	ListingTooLarge = "too_large" // its tools don't fit beside the others' in the listing's size
)

// ListMCPTools lists a connection's vendor tools: for each server one read of its tool definitions under its own call,
// decided and logged as one. Together they get the time to answer and the size that the listing of one server has: once the lists that
// arrived use the size up, no further server is asked, so at most the listAtOnce running then come on top. A server that
// can't be listed, or not within them, is named with its error and doesn't hide the others; if none can, the first one's
// error is the answer. Each definition is screened like a tool's answer (a description is text the server
// wrote: injection in it is marked, filtered content removed); its hash, pin state and class are kelso's.
func (p *Pipeline) ListMCPTools(ctx context.Context, req MCPListRequest) (MCPToolList, error) {
	r := p.listing(req, false)
	conn, m, err := r.listed(r.with(ctx), req)
	if err != nil {
		return MCPToolList{}, err
	}
	most := p.cfg.MaxResponse
	if l := m.Limits; l != nil && l.MaxResponseBytes > 0 {
		most = min(most, l.MaxResponseBytes)
	}
	by := time.Now().Add(p.cfg.ListTimeout)
	over := func() bool { return ctx.Err() != nil || !time.Now().Before(by) }
	lists, errs, reasons := make([]MCPToolList, len(m.MCP)), make([]error, len(m.MCP)), make([]string, len(m.MCP))
	var mu sync.Mutex
	// fetched counts every list that arrived, also one that is then left out: otherwise each server after a nearly full
	// list would still be asked for one of its own.
	var fetched, kept int64
	one := func(i int) {
		mu.Lock()
		full := fetched >= most
		mu.Unlock()
		if !full && !over() {
			lists[i], errs[i] = p.listTools(ctx, req, m.MCP[i].ID, false, by)
		}
		if over() && lists[i].size == 0 && !full { // nothing arrived in time
			lists[i], reasons[i] = MCPToolList{}, ListingTimeout
			if errs[i] == nil {
				errs[i] = kelso.New(problem.Transient, "the service's MCP servers took too long to list their tools")
			}
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fetched += lists[i].size
		if errs[i] != nil {
			return
		}
		// The first list always fits: the broker holds each to the same limit.
		if full || kept > 0 && kept+lists[i].size > most {
			lists[i], reasons[i] = MCPToolList{}, ListingTooLarge
			errs[i] = kelso.New(problem.LimitExceeded, "the tool lists of the service's MCP servers are too large together")
			return
		}
		kept += lists[i].size
	}
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(listAtOnce, len(m.MCP)) {
		wg.Go(func() {
			for i := range next {
				one(i)
			}
		})
	}
	for i := range m.MCP {
		next <- i
	}
	close(next)
	wg.Wait()
	list := MCPToolList{Connection: string(conn.ID), Complete: true, Servers: []MCPServer{}, Tools: []MCPTool{}}
	ok := false
	for i, s := range m.MCP {
		listed := MCPServer{ID: s.ID, URL: s.URL, Reason: reasons[i]}
		if listed.Closed, err = p.toolsClosed(ctx, req.Principal.Workspace, conn, &s, false); err != nil {
			return MCPToolList{}, r.refuse(ctx, err)
		}
		if errs[i] != nil {
			listed.Error, list.Complete = string(kelso.CodeOf(errs[i])), false
		}
		if listed.Reason == ListingTimeout {
			listed.Error = string(problem.Transient) // a cut read is no unknown outcome: asking again is safe
		}
		ok = ok || errs[i] == nil
		list.Servers = append(list.Servers, listed)
		list.Tools = append(list.Tools, lists[i].Tools...)
	}
	if !ok {
		return MCPToolList{}, errs[0]
	}
	return list, nil
}

func (p *Pipeline) listing(req MCPListRequest, forCall bool) *run {
	return &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: req.Principal, forCall: forCall}
}

// listTools lists the tools of one server. forCall marks the listing a tool call makes for itself (currentTool), which the
// call's own scope check covers. by, unless zero, is when the server must have answered.
func (p *Pipeline) listTools(ctx context.Context, req MCPListRequest, server string, forCall bool, by time.Time) (MCPToolList, error) {
	r := p.listing(req, forCall)
	r.answerBy = by
	return r.listMCP(r.with(ctx), req, server)
}

// listed is the connection of a listing and its connector's manifest, for a caller who may list its tools. A refusal is
// logged.
func (r *run) listed(ctx context.Context, req MCPListRequest) (core.ConnectionRef, *manifest.Manifest, error) {
	r.enter(StepAuthenticate)
	refuse := func(err error) (core.ConnectionRef, *manifest.Manifest, error) {
		return core.ConnectionRef{}, nil, r.refuse(ctx, err)
	}
	if r.pr.ID == "" || r.pr.Workspace == "" {
		return refuse(kelso.New(problem.Unauthenticated, ""))
	}
	r.desc.Tier = core.TierMCP
	if !r.forCall && !r.pr.HasScope(core.ScopeOpsRead) && !r.pr.HasScope(core.ScopeAdminConnections) &&
		!r.pr.HasScope(core.ScopeAdminPersonalConnections) {
		return refuse(core.MissingScope(r.pr, core.ScopeOpsRead))
	}
	r.enter(StepResolve)
	conn, m, err := r.mcpConnection(ctx, req.Connection)
	if err != nil {
		return refuse(err)
	}
	return conn, m, nil
}

func (r *run) listMCP(ctx context.Context, req MCPListRequest, server string) (MCPToolList, error) {
	p := r.p
	conn, m, err := r.listed(ctx, req)
	if err != nil {
		return MCPToolList{}, err
	}
	fail := func(err error) (MCPToolList, error) { return MCPToolList{}, err }
	srv, ok := m.MCPServer(server)
	if !ok {
		return fail(r.refuse(ctx, kelso.New(problem.NotFound, "the connector has no such MCP server")))
	}
	r.enter(StepDescribe)
	if _, err := r.describeMCP(ctx, conn, m, srv, manifest.ToolsList, json.RawMessage(`{}`), nil); err != nil {
		return fail(r.refuse(ctx, err))
	}
	// A listing is a known read of the server's definitions, whatever the pins say.
	op := core.OpRef{ID: mcpListOp, Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
		Wire: manifest.WireSingle, ClassifiedBy: manifest.ByOp}
	r.desc.Op = &op
	r.desc.MCP.Class = manifest.KindRead
	r.def.Op.Kind, r.def.Op.Risk, r.def.Op.Effects = op.Kind, op.Risk, op.Effects
	r.summary = SafeSummary("MCP " + manifest.ToolAddress(srv.ID, manifest.ToolsList))
	r.mcp.TDH = make([]byte, 32)
	// A login that may write and not read here still has to learn which tools it can write with: it gets the definitions of those.
	r.desc.Principal.Constraints = r.desc.Principal.Constraints.WithRead(conn.ID)
	r.enter(StepDecide)
	r.decision = p.cfg.Policy.Decide(ctx, r.desc, core.DecisionContext{})
	r.decided = true
	if r.decision.Outcome != core.OutcomeAllow {
		// A listing is never held: reads of this connection must be allowed to see its tools.
		return fail(r.refuse(ctx, core.Denial(r.decision)))
	}
	var pins map[string][]byte
	var anyDefinition bool
	if p.cfg.Pins != nil {
		if pins, anyDefinition, err = p.cfg.Pins.Pins(ctx, r.pr.Workspace, conn, false); err != nil && kelso.CodeOf(err) != problem.NotFound {
			return fail(r.refuse(ctx, err))
		}
	}
	var owner []manifest.Pattern
	if p.cfg.Patterns != nil {
		if owner, err = p.cfg.Patterns.Patterns(ctx, r.pr.Workspace, conn, false); err != nil && kelso.CodeOf(err) != problem.NotFound {
			return fail(r.refuse(ctx, err))
		}
	}
	var tools []MCPTool
	var size int64
	r.shape = func(out json.RawMessage) (json.RawMessage, error) {
		size = int64(len(out))
		var res struct {
			Tools []json.RawMessage `json:"tools"`
		}
		if err := json.Unmarshal(out, &res); err != nil {
			return nil, kelso.New(problem.UnknownOutcome, "the tool list doesn't parse")
		}
		defs := make([]json.RawMessage, 0, len(res.Tools))
		for _, def := range res.Tools {
			// Only the hashed part of a definition is shown (manifest.ToolDefinition): what the agent and the
			// reviewer read is what the pin covers.
			def, name, err := manifest.ToolDefinition(def)
			if err != nil || !manifest.ValidToolName(name) {
				continue // a tool kelso can't name can't be called
			}
			h, err := manifest.ToolDefinitionHash(def)
			if err != nil {
				continue
			}
			name = manifest.ToolAddress(srv.ID, name)
			t := MCPTool{Name: name, DefinitionHash: manifest.ToolHashString(h), Pin: PinUnpinned}
			cls := m.ClassifyTool(name, owner)
			t.Class = MCPToolClass{Kind: cls.Kind, Risk: mcpOpRef(cls).Risk, Effects: append([]string{}, cls.Effects...), By: cls.By}
			if cls.By == manifest.ByPattern && len(cls.Ops) > 0 {
				t.Class.Pattern = cls.Ops[0]
			}
			t.Known = anyDefinition && cls.By != manifest.ByDefault
			if pin, ok := pins[name]; ok {
				t.PinnedHash = manifest.ToolHashString(pin)
				t.Pin = PinChanged
				if bytes.Equal(pin, h) {
					t.Pin = PinPinned
					t.Known = cls.By != manifest.ByDefault
				}
			}
			if !r.forCall && r.pr.Constraints.LeavesOut(conn.ID, toolCategories(t)) != "" {
				continue // its caller may not call it here; the listing before a call keeps it, so that the call says why
			}
			tools = append(tools, t)
			defs = append(defs, def)
		}
		return json.Marshal(defs)
	}
	r.wrap = func(screened json.RawMessage) (json.RawMessage, error) {
		var defs []json.RawMessage
		if err := json.Unmarshal(screened, &defs); err != nil || len(defs) != len(tools) {
			return nil, kelso.New(problem.Internal, "screened tool list")
		}
		for i := range tools {
			tools[i].Definition = defs[i]
		}
		if tools == nil {
			tools = []MCPTool{}
		}
		return json.Marshal(MCPToolList{Connection: string(conn.ID), Tools: tools})
	}
	resp, err := r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Input: r.input, DH: r.dh, MCP: r.mcp})
	if err != nil {
		return MCPToolList{size: size}, err // a list that arrived counts, whatever became of it
	}
	var list MCPToolList
	if err := json.Unmarshal(resp.Output, &list); err != nil {
		return fail(kelso.New(problem.Internal, "tool list"))
	}
	list.size = size
	return list, nil
}

// toolCategories are the action categories of a call of t: one that isn't known counts as every kind of write.
func toolCategories(t MCPTool) []string {
	if !t.Known {
		return manifest.OpCategories("", 0, nil)
	}
	return manifest.OpCategories(t.Class.Kind, t.Class.Risk, t.Class.Effects)
}

// mcpFields are a tool call's audit fields: the class, the tool, its definition hash and the arguments hash, never
// the arguments.
func (r *run) mcpFields(f map[string]any) {
	if o := r.desc.Op; o != nil {
		c := map[string]any{"by": o.ClassifiedBy, "kind": o.Kind, "risk": o.Risk, "effects": nonNil(o.Effects)}
		if o.ClassifiedBy != manifest.ByDefault {
			c["id"] = o.ID
		}
		f["class"] = c
	}
	if m := r.desc.MCP; m != nil {
		mf := map[string]any{"server": m.Server, "tool": m.Tool}
		if m.DefinitionHash != "" {
			mf["definition_hash"] = m.DefinitionHash
		}
		if r.mcp != nil && len(r.mcp.AH) == 32 {
			mf["arguments_hash"] = hex.EncodeToString(r.mcp.AH)
		}
		f["mcp"] = mf
	}
}

// mcpFieldMap is the field map of a tool's answer and of tool definitions: every string runs through the detectors
// whatever its length, and long text is free text (the injection layer marks it), as for a raw response.
func mcpFieldMap() *manifest.ContentMap { return &manifest.ContentMap{AllStrings: true} }

// mcpResultFieldMap is the field map of a tool's answer: mcpFieldMap, and its binaries (every blob, the data of
// image and audio content or of a block with a mimeType; manifest.MCPAnswerEncoded) are encoded fields, as a raw response's binary body
// is: what decodes to text is screened, and what doesn't is withheld under a never_pass lock of the connection,
// else passed and listed unscreened (the session's taint goes high). The files rules have checked them before
// (opruntime checkMCPBinaries). A question the server asked is free text by an outsider, so it is delimited however
// short and harmless it reads.
func mcpResultFieldMap() *manifest.ContentMap {
	fm := mcpFieldMap()
	fm.Encoded = manifest.MCPAnswerEncoded()
	fm.FreeText = []string{"input_required.questions[*].message"}
	return fm
}

// mcpToolFailed reports whether a tool call's answer is a tool error: the server's result says isError: true (MCP
// tools/call), the server answered with a JSON-RPC error, or it asked a question instead of finishing.
func mcpToolFailed(out json.RawMessage) bool {
	var a struct {
		Result *struct {
			IsError bool `json:"isError"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(out, &a) != nil {
		return false
	}
	return a.Result != nil && a.Result.IsError || len(a.Error) > 0 && string(a.Error) != "null" || MCPToolAsked(out)
}

// MCPToolAsked reports whether a tool call's answer is a question of the server ({"input_required": …}, a member only
// the broker writes). Nothing has answered it.
func MCPToolAsked(out json.RawMessage) bool {
	var a struct {
		Asked *struct{} `json:"input_required"`
	}
	return json.Unmarshal(out, &a) == nil && a.Asked != nil
}
