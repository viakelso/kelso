package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/manifest"
)

// Built-in tool names (13 MCP surface) and the discovery-mode call tools (09 Catalog conventions).
const (
	ToolApprovalWait   = "kelso_approval_wait"
	ToolContentRelease = "kelso_content_release"
	ToolOpsSearch      = "kelso_ops_search"
	ToolOpDescribe     = "kelso_op_describe"
	ToolSessionInfo    = "kelso_session_info"
	ToolOpRead         = "kelso_op_read"
	ToolOpWrite        = "kelso_op_write"
	ToolOpCritical     = "kelso_op_critical"
)

// Op classes: what an MCP client can confirm by (24 The shape).
const (
	ClassRead     = "read"
	ClassWrite    = "write"
	ClassCritical = "critical"
)

// MetaDryRun is the tools/call _meta key that asks for a dry run (08 Dry run): the outcome without an approval or
// an execution.
const MetaDryRun = "kelso/dry_run"

// toolName is what MCP clients accept everywhere (the strictest common limit is 64 characters).
var toolName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// metaOp names the op in the metadata of an op's own tool. The tools without it are kelso's own.
const metaOp = "kelso/op"

// opGroup is one op version visible on one or more accounts (connections).
type opGroup struct {
	def      core.OpDef // the first visible connection's definition
	service  string     // the connector, the op id's first segment
	accts    []acct     // the accounts the op version is visible on, sorted by reference
	acctArg  string     // the argument naming the account; "" when only one is usable
	dflt     string     // the reference of the view's default for the service, when it is one of accts
	dfltFrom string     // where that default comes from: env, folder or profile
	name     string     // the op's own tool, when it is listed as one (direct mode or pinned)
}

func (g *opGroup) ref() string { return g.def.Op.ID + "@" + strconv.Itoa(g.def.Op.Version) }

func (g *opGroup) class() string {
	switch {
	case g.def.Op.Kind == manifest.KindRead:
		return ClassRead
	case g.def.Op.Critical():
		return ClassCritical
	}
	return ClassWrite
}

// scope is the scope a call of the op needs (05 Scopes); an unknown kind counts as a write.
func (g *opGroup) scope() string {
	if g.def.Op.Kind == manifest.KindRead {
		return core.ScopeOpsRead
	}
	return core.ScopeOpsWrite
}

// entry is one tool of a session.
type entry struct {
	tool    *mcp.Tool
	handler mcp.ToolHandler
	scopes  []string // a call needs one of them; the first is the one to ask for
	sig     string   // SHA-256 of the tool's JSON: a changed tool is re-announced
	size    int      // estimated tokens of the tool in tools/list (estimate)
}

// toolSet is a principal's tools at one moment.
type toolSet struct {
	entries   map[string]*entry
	groups    []*opGroup          // every visible op version, by ref
	byRef     map[string]*opGroup // "id@v" → group
	latest    map[string]*opGroup // id → the highest visible version
	discovery bool
	budget    int      // the tool list's budget in estimated tokens
	tokens    int      // the tool list's estimated size
	pinned    []string // op refs served as direct tools in discovery mode
	unpinned  []string // pins that are not served: not visible, or over the budget or the tool cap
	accounts  []serviceAccounts
	barred    []core.OpDef // what a rule of a service's provider keeps the principal off (core.OpDef.Barred): named, and no tools
	noCatalog bool         // the principal can't read the catalog: no ops, no accounts
}

// session is one request's view of the endpoint: its principal and the tools it may see.
type session struct {
	s    *Server
	p    core.Principal
	srv  *mcp.Server
	gate listGate        // one notifications/tools/list_changed per refresh (notify.go)
	req  context.Context // the HTTP request's context: a tool call ends with it, on every revision
	view *view.View      // the request's Kelso-View, nil without one (gateway/internal/view)

	mu  sync.Mutex
	set *toolSet
}

// catalogScopes are the scopes that let a principal see the catalog (as GET /v1/catalog).
var catalogScopes = []string{core.ScopeCatalogRead, core.ScopeOpsRead, core.ScopeOpsWrite}

// toolMethods are the methods that need the principal's tools; any other request (server/discover, initialize,
// ping, notifications) is answered without reading the catalog.
// initialize and server/discover read it too: the server instructions name the accounts (24 Server instructions).
var toolMethods = map[string]bool{"tools/list": true, "tools/call": true, "subscriptions/listen": true,
	"initialize": true, "server/discover": true}

// newSession builds the request's view for method. pinned is a request of the pinned revision, the only one whose
// clients can receive notifications/tools/list_changed (subscriptions/listen; the legacy GET stream is refused).
func (s *Server) newSession(ctx context.Context, p core.Principal, method string, pinned bool) (*session, error) {
	sess := &session{s: s, p: p}
	if v, ok := view.FromContext(ctx); ok {
		sess.view = &v
	}
	set := &toolSet{entries: map[string]*entry{}, byRef: map[string]*opGroup{}, latest: map[string]*opGroup{},
		budget: sess.budget(), noCatalog: true}
	if toolMethods[method] {
		built, err := sess.build(ctx)
		switch {
		case err == nil:
			set = built
		case method == "initialize" || method == "server/discover":
			// They read the catalog only for the instructions' accounts: without it they still answer, with the
			// instructions that name none, rather than fail the client's start.
			s.cfg.Log.WarnContext(ctx, "mcp instructions without accounts: catalog unavailable", "err", err)
		default:
			return nil, err
		}
	}
	sess.srv = mcp.NewServer(&mcp.Implementation{Name: "kelso", Title: "kelso gateway", Version: s.cfg.Version},
		&mcp.ServerOptions{
			Instructions: sess.instructions(set),
			Capabilities: sess.capabilities(pinned),
			// Tool lists are per principal: only this client may cache them, and only until it asks again.
			SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
				c.CacheScope, c.TTLMs = "private", 0
			},
			SupportedProtocolVersions: []string{Revision, legacyRevision, olderRevision},
			Logger:                    s.cfg.Log,
		})
	if s.cfg.Files != nil {
		sess.srv.AddReceivingMiddleware(sess.resources)
	}
	sess.srv.AddSendingMiddleware(sess.gate.middleware)
	sess.install(ctx, set, nil)
	sess.set = set
	return sess, nil
}

// capabilities are the server's: tools, and resources (without subscribe or listChanged) only for kelso-file:
// reads (files.go).
func (sess *session) capabilities(pinned bool) *mcp.ServerCapabilities {
	c := &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: pinned}}
	if sess.s.cfg.Files != nil {
		c.Resources = &mcp.ResourceCapabilities{}
	}
	return c
}

// scopeFor is the scope a tools/call of tool needs and the principal lacks, or "" (it holds one, or the tool isn't
// listed and the protocol layer answers that it's unknown).
func (sess *session) scopeFor(tool string) string {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	e, ok := sess.set.entries[tool]
	if !ok || len(e.scopes) == 0 || hasAny(sess.p, e.scopes) {
		return ""
	}
	return e.scopes[0]
}

// build reads the principal's catalog, narrowed by the request's view, and makes its tools: one per op while they
// fit the budget (direct mode), else the discovery tools and the pinned ops that fit (24 The shape).
func (sess *session) build(ctx context.Context) (*toolSet, error) {
	p := sess.p
	set := &toolSet{entries: map[string]*entry{}, byRef: map[string]*opGroup{}, latest: map[string]*opGroup{},
		budget: sess.budget(), noCatalog: !hasAny(p, catalogScopes)}
	if !set.noCatalog {
		defs, err := sess.s.cfg.Catalog.Ops(ctx, p)
		if err != nil {
			return nil, err
		}
		if sess.view != nil {
			defs = catalog.InView(defs, *sess.view)
		}
		for _, d := range defs {
			if d.Barred != "" {
				set.barred = append(set.barred, d)
			}
		}
		defs = slices.DeleteFunc(defs, func(d core.OpDef) bool { return d.Barred != "" })
		set.groupOps(defs, sess.view, sess.identities(ctx))
		set.accounts = set.accountsByService(sess.view)
	}
	mk := func(t *mcp.Tool, h mcp.ToolHandler, scopes ...string) *entry {
		if !toolName.MatchString(t.Name) {
			sess.s.cfg.Log.WarnContext(ctx, "mcp tool skipped: invalid name", "tool", t.Name)
			return nil
		}
		if _, op := t.Meta[metaOp]; !op && accessuse.MCPTools[t.Name] == 0 {
			sess.s.cfg.Log.ErrorContext(ctx, "mcp tool skipped: accessuse.MCPTools doesn't say whether it counts as use", "tool", t.Name)
			return nil
		}
		b, err := json.Marshal(t)
		if err != nil {
			sess.s.cfg.Log.WarnContext(ctx, "mcp tool skipped", "tool", t.Name, "err", err)
			return nil
		}
		sum := sha256.Sum256(b)
		return &entry{tool: t, handler: sess.guard(t.Name, scopes, h), scopes: scopes, sig: hex.EncodeToString(sum[:]),
			size: estimate(len(b))}
	}
	put := func(e *entry) bool {
		if e == nil {
			return false
		}
		if _, dup := set.entries[e.tool.Name]; dup {
			sess.s.cfg.Log.WarnContext(ctx, "mcp tool skipped: duplicate name", "tool", e.tool.Name)
			return false
		}
		set.entries[e.tool.Name] = e
		set.tokens += e.size
		return true
	}

	// The tools every mode has.
	var fixed []*entry
	if !set.noCatalog {
		fixed = append(fixed, mk(searchTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.search(ctx, req, set), nil
		}, core.ScopeCatalogRead, core.ScopeOpsRead, core.ScopeOpsWrite))
		fixed = append(fixed, mk(describeTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.describe(ctx, req, set), nil
		}, core.ScopeCatalogRead, core.ScopeOpsRead, core.ScopeOpsWrite))
	}
	waitScopes := []string{core.ScopeApprovalsWait, core.ScopeOpsRead, core.ScopeOpsWrite}
	if hasAny(p, waitScopes) {
		fixed = append(fixed, mk(waitTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.wait(ctx, req), nil
		}, waitScopes...))
	}
	// Without a releaser the tool would only ever answer that release isn't available.
	if p.HasScope(core.ScopeContentRelease) && sess.s.cfg.ContentRelease != nil {
		fixed = append(fixed, mk(releaseTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.release(ctx, req), nil
		}, core.ScopeContentRelease))
	}
	// raw.go: raw requests, only for a token with the tier's scope.
	if p.HasScope(core.ScopeHTTPRaw) {
		fixed = append(fixed, mk(httpTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.callHTTP(ctx, req), nil
		}, core.ScopeHTTPRaw))
	}
	if p.HasScope(core.ScopeGraphQLRaw) {
		fixed = append(fixed, mk(graphqlTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.callGraphQL(ctx, req), nil
		}, core.ScopeGraphQLRaw))
	}
	// 2r (vendor.go): a connected service's own MCP tools, when the session sees a service that has an MCP server.
	if vc, ok := sess.s.cfg.Pipeline.(VendorCaller); ok && sess.s.cfg.VendorMCP != nil && set.hasVendorMCP(sess.s.cfg.VendorMCP) {
		opsScopes := []string{core.ScopeOpsRead, core.ScopeOpsWrite}
		if hasAny(p, opsScopes) {
			fixed = append(fixed, mk(mcpToolsTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return sess.listVendorTools(ctx, req, vc), nil
			}, opsScopes...))
			fixed = append(fixed, mk(mcpCallTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return sess.callVendorTool(ctx, req, vc), nil
			}, opsScopes...))
		}
	}
	fixed = append(fixed, mk(sessionTool(), func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return sess.sessionInfo(ctx, set), nil
	}))
	fixed = slices.DeleteFunc(fixed, func(e *entry) bool { return e == nil })

	// Direct mode when every op's tool fits the budget and the cap together with the fixed tools.
	direct := make([]*entry, 0, len(set.groups))
	size := 0
	for _, e := range fixed {
		size += e.size
	}
	for _, g := range set.groups {
		e := sess.opEntry(ctx, set, g, mk)
		if e == nil {
			continue
		}
		direct = append(direct, e)
		size += e.size
	}
	set.discovery = len(fixed)+len(direct) > sess.s.cfg.ToolLimit || size > set.budget
	for _, e := range fixed {
		put(e)
	}
	if !set.discovery {
		for _, e := range direct {
			put(e)
		}
		return set, nil
	}
	for _, g := range set.groups {
		g.name = ""
	}
	for _, class := range []string{ClassRead, ClassWrite, ClassCritical} {
		if !slices.ContainsFunc(set.groups, func(g *opGroup) bool { return g.class() == class }) {
			continue
		}
		scope := core.ScopeOpsWrite
		if class == ClassRead {
			scope = core.ScopeOpsRead
		}
		put(mk(classTool(class), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return sess.callClass(ctx, req, set, class), nil
		}, scope))
	}
	set.pin(ctx, sess, mk, put)
	return set, nil
}

// pin adds the view's pinned ops as direct tools, in the view's order, while they fit the budget and the tool cap
// (24 Pinned tools). A pin that names no visible op, or doesn't fit, is reported by kelso_session_info.
func (set *toolSet) pin(ctx context.Context, sess *session, mk func(*mcp.Tool, mcp.ToolHandler, ...string) *entry,
	put func(*entry) bool) {
	if sess.view == nil {
		return
	}
	for _, ref := range sess.view.Pin {
		g, ok := set.find(ref)
		if !ok {
			set.unpinned = append(set.unpinned, ref)
			continue
		}
		if g.name != "" { // pinned twice (id and id@v)
			continue
		}
		e := sess.opEntry(ctx, set, g, mk)
		if e == nil || len(set.entries) >= sess.s.cfg.ToolLimit || set.tokens+e.size > set.budget || !put(e) {
			set.unpinned = append(set.unpinned, ref)
			continue
		}
		set.pinned = append(set.pinned, g.ref())
	}
	for _, g := range set.groups {
		if !slices.Contains(set.pinned, g.ref()) {
			g.name = ""
		}
	}
}

// opEntry is the direct tool of g; g.name is set to its name.
func (sess *session) opEntry(ctx context.Context, set *toolSet, g *opGroup,
	mk func(*mcp.Tool, mcp.ToolHandler, ...string) *entry) *entry {
	t, err := opTool(g, set.latest[g.def.Op.ID] == g)
	if err != nil {
		sess.s.cfg.Log.WarnContext(ctx, "mcp tool skipped", "op", g.ref(), "err", err)
		return nil
	}
	e := mk(t, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return sess.callOp(ctx, req, g), nil
	}, g.scope())
	if e != nil {
		g.name = t.Name
	}
	return e
}

// estimate is the conservative token estimate of n bytes of tool list (24 The shape: bytes/3).
func estimate(n int) int { return (n + 2) / 3 }

// DefaultBudget is the tool list's budget in estimated tokens when neither the view nor Config.Budget sets one.
const DefaultBudget = 5000

// budget is the request's tool list budget: the view's, else the server's.
func (sess *session) budget() int {
	if sess.view != nil && sess.view.Budget > 0 {
		return sess.view.Budget
	}
	return sess.s.cfg.Budget
}

// groupOps groups the catalog's definitions (one per op version and connection) by op version, with the accounts
// each runs on and the view's default for its service.
func (set *toolSet) groupOps(defs []core.OpDef, v *view.View, ids map[core.ConnectionID]string) {
	for _, d := range defs {
		ref := d.Op.ID + "@" + strconv.Itoa(d.Op.Version)
		g, ok := set.byRef[ref]
		if !ok {
			g = &opGroup{def: d, service: routing.Service(d.Op.ID)}
			set.byRef[ref] = g
			set.groups = append(set.groups, g)
		}
		a := acct{ref: refOf(d.Connection), id: d.Connection.ID, label: d.Connection.Label,
			identity: cleanIdentity(ids[d.Connection.ID]), kind: d.Connection.AccountKind}
		if !slices.ContainsFunc(g.accts, func(x acct) bool { return x.id == a.id }) {
			g.accts = append(g.accts, a)
		}
	}
	sort.Slice(set.groups, func(i, j int) bool {
		a, b := set.groups[i].def.Op, set.groups[j].def.Op
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Version < b.Version
	})
	for _, g := range set.groups {
		slices.SortFunc(g.accts, func(x, y acct) int { return strings.Compare(x.ref, y.ref) })
		if v != nil {
			if id, from, ok := v.Default(g.service); ok {
				if i := slices.IndexFunc(g.accts, func(a acct) bool { return string(a.id) == id }); i >= 0 {
					g.dflt, g.dfltFrom = g.accts[i].ref, string(from)
				}
			}
		}
		if len(g.accts) > 1 {
			g.acctArg = freeArg(g.def.InputSchema)
		}
		if l, ok := set.latest[g.def.Op.ID]; !ok || l.def.Op.Version < g.def.Op.Version {
			set.latest[g.def.Op.ID] = g
		}
	}
}

// find resolves "id" (the highest visible version) or "id@v".
func (set *toolSet) find(ref string) (*opGroup, bool) {
	if g, ok := set.byRef[ref]; ok {
		return g, true
	}
	g, ok := set.latest[ref]
	return g, ok
}

// install puts set's tools on the session's server: every tool when prev is nil, else only what changed, which the
// protocol layer announces with notifications/tools/list_changed. A tool the protocol layer rejects (it panics on a
// tool it considers malformed; tools are checked before, so this is a bug) is left out and logged, so one bad op
// doesn't take the principal's whole surface down.
func (sess *session) install(ctx context.Context, set, prev *toolSet) {
	var gone []string
	if prev != nil {
		for name := range prev.entries {
			if _, ok := set.entries[name]; !ok {
				gone = append(gone, name)
			}
		}
	}
	step := func() {
		if prev != nil && sess.s.installStep != nil {
			sess.s.installStep()
		}
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		step()
		sess.srv.RemoveTools(gone...)
	}
	names := make([]string, 0, len(set.entries))
	for name := range set.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		e := set.entries[name]
		if prev != nil {
			if old, ok := prev.entries[name]; ok && old.sig == e.sig {
				continue
			}
		}
		step()
		if !addTool(sess.srv, e) {
			sess.s.cfg.Log.ErrorContext(ctx, "mcp tool skipped: rejected by the protocol layer", "tool", name)
			delete(set.entries, name)
			if prev != nil {
				if _, ok := prev.entries[name]; ok {
					sess.srv.RemoveTools(name)
				}
			}
		}
	}
}

// addTool adds one tool, reporting false when the protocol layer panics on it.
func addTool(srv *mcp.Server, e *entry) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	srv.AddTool(e.tool, e.handler)
	return true
}

// fingerprint identifies a tool set: equal sets have equal fingerprints.
func (set *toolSet) fingerprint() string {
	names := make([]string, 0, len(set.entries))
	for n := range set.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write([]byte(set.entries[n].sig))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// guard wraps every tool handler. It checks the tool's scopes again (the boundary checked them on the body it read;
// this holds whatever the protocol layer decoded), ties the call to the HTTP request, and turns a panic into an
// internal error result: the protocol layer runs handlers on its own goroutines, where a panic would end the
// process. A panic is logged by its type and stack, never its value, which may hold arguments.
func (sess *session) guard(name string, scopes []string, h mcp.ToolHandler) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		if callTool(name) {
			ctx = context.WithValue(ctx, handedKey{}, new(bool))
		}
		defer func() {
			if r := recover(); r != nil {
				sess.s.cfg.Log.ErrorContext(ctx, "mcp tool handler panic", "tool", name,
					"panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
				res, err = sess.errorResult(ctx, kelso.Wrap(problem.Internal, errors.New("panic"), "")), nil
			}
		}()
		if len(scopes) > 0 && !hasAny(sess.p, scopes) {
			return sess.errorResult(ctx, core.MissingScope(sess.p, scopes[0])), nil
		}
		if sess.req != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(sess.req, cancel)()
		}
		if req == nil || req.Params == nil {
			return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "params")), nil
		}
		if res, err = h(ctx, req); err != nil {
			return res, err
		}
		return sess.withOwnEnd(ctx, res), nil
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------------------------------------------

// OpToolName is the MCP tool name of an op: dots become underscores (github.issue.get → github_issue_get). An older
// version visible next to a newer one gets a _v<version> suffix.
func OpToolName(id string, version int, latest bool) string {
	n := strings.ReplaceAll(id, ".", "_")
	if !latest {
		n += "_v" + strconv.Itoa(version)
	}
	return n
}

// opTool is an op's direct tool, compact (24 The shape): the input schema with its field descriptions, annotations
// and no outputSchema (the output schema is one kelso_op_describe away; structuredContent without an outputSchema is
// valid MCP).
func opTool(g *opGroup, latest bool) (*mcp.Tool, error) {
	var arg map[string]any
	if g.acctArg != "" {
		arg = accountArgSchema(g)
	}
	in, err := inputSchema(g.def.InputSchema, g.acctArg, arg, g.dflt == "")
	if err != nil {
		return nil, err
	}
	d := g.def
	return &mcp.Tool{
		Name:        OpToolName(d.Op.ID, d.Op.Version, latest),
		Title:       cleanText(d.Title, maxTitle),
		Description: opDescription(g),
		InputSchema: in,
		Annotations: compact(annotations(d)),
		Meta:        mcp.Meta{metaOp: g.ref()}, // the hash is one kelso_op_describe away
	}, nil
}

func cleanList(xs []string) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = cleanText(x, maxTitle)
	}
	return strings.Join(out, ", ")
}

// opDescription is the tool's description. Every piece that comes from a connector (title, effects) or an
// administrator (connection labels) is cleaned first. With several accounts the account argument describes them.
func opDescription(g *opGroup) string {
	d := g.def
	var b strings.Builder
	b.WriteString(strings.TrimSuffix(cleanText(d.Title, maxTitle), "."))
	b.WriteString(". Op ")
	b.WriteString(g.ref())
	b.WriteString(" (")
	b.WriteString(g.class())
	if len(d.Op.Effects) > 0 {
		b.WriteString("; effects: ")
		b.WriteString(cleanList(d.Op.Effects))
	}
	b.WriteString(").")
	if g.acctArg == "" && len(g.accts) == 1 {
		b.WriteString(" Account: ")
		b.WriteString(cleanText(g.accts[0].ref, maxTitle))
		if id := cleanIdentity(g.accts[0].identity); id != "" {
			b.WriteString(" (" + id + ")")
		}
		b.WriteString(".")
	}
	if g.def.Op.Kind != manifest.KindRead {
		b.WriteString(" May be held for a person's approval (status approval_required).")
	}
	return b.String()
}

// compact drops the annotations' title, which repeats the tool's.
func compact(a *mcp.ToolAnnotations) *mcp.ToolAnnotations {
	a.Title = ""
	return a
}

// annotations are the tool hints from the op definition (24 The shape).
func annotations(d core.OpDef) *mcp.ToolAnnotations {
	open := true
	a := &mcp.ToolAnnotations{Title: cleanText(d.Title, maxTitle), OpenWorldHint: &open}
	if d.Op.Kind == manifest.KindRead {
		a.ReadOnlyHint, a.IdempotentHint = true, true
		return a
	}
	// Policy may let a critical op run without asking: a client that confirms only destructive tools must confirm it,
	// whatever its effects.
	destructive := d.Op.Critical() || slices.ContainsFunc(d.Op.Effects, func(e string) bool {
		return e == manifest.EffectDestructive || e == manifest.EffectIrreversible
	})
	a.DestructiveHint = &destructive
	a.IdempotentHint = d.Idempotency == "natural"
	return a
}

// inputSchema is the op's input schema as the tool's, with the account argument (arg named name) when several
// accounts are usable, required when no default applies. MCP requires an object schema; x-mcp-header annotations
// are dropped, since kelso doesn't mirror arguments into headers.
func inputSchema(raw json.RawMessage, name string, arg map[string]any, required bool) (json.RawMessage, error) {
	m := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		v, err := decodeJSON(raw)
		if err != nil {
			return nil, err
		}
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("input schema is not an object")
		}
		m = obj
	}
	switch t := m["type"]; t {
	case nil:
		m["type"] = "object"
	case "object":
	default:
		return nil, errors.New("input schema is not of type object")
	}
	strip(m, "x-mcp-header")
	strip(m, "x-kelso") // kelso's own field roles (summary, target): for the gateway, not the model
	// The tool's schema is JSON Schema 2020-12 by MCP's default: the dialect line only costs context.
	if m["$schema"] == "https://json-schema.org/draft/2020-12/schema" {
		delete(m, "$schema")
	}
	cleanSchemaText(m)
	if name != "" {
		props, _ := m["properties"].(map[string]any)
		if props == nil {
			props = map[string]any{}
		}
		props[name] = arg
		m["properties"] = props
		if required {
			req, _ := m["required"].([]any)
			m["required"] = append(slices.Clone(req), name)
		}
	}
	return json.Marshal(m)
}

// outputSchema wraps the op's output schema as the data property of the result (MCP: structuredContent must
// match outputSchema). Screening changes values after the connector's schema was written (10 Markers): it drops
// fields, puts a marker string ([kelso:masked …], [kelso:withheld …], a pseudonym) where any value was, and replaces
// whole items. So the data schema keeps its shape (types, properties, items) for the model to read, and loses
// whatever a marker can break: required lists, value constraints (pattern, format, lengths, enum, const, ranges,
// counts), closed objects and negations; every typed schema also admits a string, and oneOf becomes anyOf (a marker
// may match several branches). A schema with references is replaced by an open one, since references don't survive
// the embedding.
func outputSchema(raw json.RawMessage) (json.RawMessage, error) {
	data := any(map[string]any{})
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		v, err := decodeJSON(raw)
		if err != nil {
			return nil, err
		}
		if obj, ok := v.(map[string]any); ok && !hasReferences(obj) {
			loosen(obj, false)
			cleanSchemaText(obj)
			data = obj
		}
	}
	return json.Marshal(resultSchema(data))
}

// constraintKeywords are the keywords a screened value can violate; loosen drops them.
var constraintKeywords = []string{
	"required", "x-mcp-header", "pattern", "format", "minLength", "maxLength", "enum", "const",
	"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
	"minItems", "maxItems", "uniqueItems", "contains", "minContains", "maxContains",
	"minProperties", "maxProperties", "propertyNames", "dependentRequired", "dependencies",
	"not", "if", "then", "else", "contentEncoding", "contentMediaType", "contentSchema",
}

// loosen makes every schema in v accept a screened value (see outputSchema), in place.
func loosen(v any, names bool) {
	switch x := v.(type) {
	case map[string]any:
		if names {
			for _, c := range x {
				loosen(c, false)
			}
			return
		}
		for _, k := range constraintKeywords {
			delete(x, k)
		}
		// Closed objects and arrays refuse what screening may add; their schemas, when they are schemas, still
		// describe extra members.
		for _, k := range []string{"additionalProperties", "unevaluatedProperties", "additionalItems", "unevaluatedItems", "items"} {
			if b, ok := x[k].(bool); ok && !b {
				delete(x, k)
			}
		}
		if one, ok := x["oneOf"]; ok {
			delete(x, "oneOf")
			if prev, ok := x["anyOf"]; ok {
				x["allOf"] = append(asList(x["allOf"]), map[string]any{"anyOf": prev}, map[string]any{"anyOf": one})
				delete(x, "anyOf")
			} else {
				x["anyOf"] = one
			}
		}
		switch t := x["type"].(type) {
		case string:
			if t != "string" {
				x["type"] = []any{t, "string"}
			}
		case []any:
			if !slices.Contains(t, any("string")) {
				x["type"] = append(slices.Clone(t), "string")
			}
		}
		for k, c := range x {
			if !dataKeywords[k] {
				loosen(c, nameMaps[k])
			}
		}
	case []any:
		for _, c := range x {
			loosen(c, false)
		}
	}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func resultSchema(data any) map[string]any {
	str := map[string]any{"type": "string"}
	obj := map[string]any{"type": "object"}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"status":      map[string]any{"type": "string", "enum": []any{"ok", "dry_run", "approval_required", "error"}},
			"call":        str,
			"data":        data,
			"screening":   obj,
			"notice":      map[string]any{"type": "string"},
			"decision":    obj,
			"approval_id": str,
			"summary":     str,
			"expires_at":  str,
			"problem":     obj,
			"account": map[string]any{"type": "object", "properties": map[string]any{
				"ref": str, "id": str, "label": str, "identity": str, "chosen_by": str}},
		},
		"required": []any{"status"},
	}
}

func classTool(class string) *mcp.Tool {
	name := map[string]string{ClassRead: ToolOpRead, ClassWrite: ToolOpWrite, ClassCritical: ToolOpCritical}[class]
	open := true
	a := &mcp.ToolAnnotations{OpenWorldHint: &open}
	desc := "Call a " + class + " op found with " + ToolOpsSearch + " (arguments: op, account, input)."
	switch class {
	case ClassRead:
		a.ReadOnlyHint, a.IdempotentHint = true, true
	case ClassWrite:
		f := false
		a.DestructiveHint = &f
		desc += " Policy may hold the call for approval."
	case ClassCritical:
		t := true
		a.DestructiveHint = &t
		desc += " Critical ops move money, destroy something, change security or can't be undone. Policy may run the call, hold it for approval or refuse it."
	}
	a.Title = "Call a " + class + " op"
	out, _ := json.Marshal(resultSchema(map[string]any{}))
	return &mcp.Tool{Name: name, Title: a.Title, Description: desc, Annotations: a, OutputSchema: json.RawMessage(out),
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"op":{"type":"string","description":"op id, optionally with @version, e.g. github.issue.get"},` +
			`"account":{"type":"string","description":"account reference (github@work); needed when the op's ` +
			`service has several accounts and no default applies"},` +
			`"input":{"type":"object","description":"the op's input"}},"required":["op"],"additionalProperties":false}`)}
}

func searchTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolOpsSearch, Title: "Search ops",
		Description: "Find the ops this agent can call: matches every word of query against op ids, titles and " +
			"accounts. Returns each op's id, fields, class, accounts and the tool to call it with.",
		Annotations: &mcp.ToolAnnotations{Title: "Search ops", ReadOnlyHint: true, IdempotentHint: true},
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},` +
			`"limit":{"type":"integer","minimum":1,"maximum":50}}}`)}
}

func describeTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolOpDescribe, Title: "Describe an op",
		Description: "Describe one op: its input and output schemas, effects, accounts and the tool to call it with.",
		Annotations: &mcp.ToolAnnotations{Title: "Describe an op", ReadOnlyHint: true, IdempotentHint: true},
		InputSchema: json.RawMessage(`{"type":"object","properties":{"op":{"type":"string"}},"required":["op"]}`)}
}

func waitTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolApprovalWait, Title: "Wait for an approval",
		Description: "Wait for the decision on an approval this agent asked for (apr_…), up to timeout_s seconds " +
			"(default 30, at most 60). Once the approved call has run, returns its result; while it is pending, " +
			"call this again (never the op itself).",
		Annotations: &mcp.ToolAnnotations{Title: "Wait for an approval", ReadOnlyHint: true},
		InputSchema: json.RawMessage(`{"type":"object","properties":{"approval_id":{"type":"string"},` +
			`"timeout_s":{"type":"integer","minimum":0,"maximum":60}},"required":["approval_id"]}`)}
}

func releaseTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolContentRelease, Title: "Ask to release withheld content",
		Description: "Ask a person to release a value the gateway withheld ([kelso:withheld … w_…]). The release " +
			"is an approval; wait for it with " + ToolApprovalWait + ".",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"withheld_id":{"type":"string"}},"required":["withheld_id"]}`)}
}

func sessionTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolSessionInfo, Title: "Work session",
		Description: "Show this agent's profile, note, accounts per service with their defaults, focus and tool " +
			"mode, and its work session (id, taint, confidentiality high-water mark).",
		Annotations: &mcp.ToolAnnotations{Title: "Work session", ReadOnlyHint: true, IdempotentHint: true},
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)}
}

// ---------------------------------------------------------------------------------------------------------------
// JSON schema helpers
// ---------------------------------------------------------------------------------------------------------------

// decodeJSON decodes with numbers kept as written.
func decodeJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// dataKeywords hold instance values, not schemas; the walkers below don't look inside them.
var dataKeywords = map[string]bool{"enum": true, "const": true, "default": true, "examples": true}

// nameMaps are the keywords whose value maps names (not keywords) to schemas.
var nameMaps = map[string]bool{"properties": true, "patternProperties": true, "$defs": true, "definitions": true,
	"dependentSchemas": true}

// strip removes the keyword key from every schema in v. A property named like the keyword is a name, not the
// keyword, and stays.
func strip(v any, key string) { stripIn(v, key, false) }

func stripIn(v any, key string, names bool) {
	switch x := v.(type) {
	case map[string]any:
		if names {
			for _, c := range x {
				stripIn(c, key, false)
			}
			return
		}
		delete(x, key)
		for k, c := range x {
			if !dataKeywords[k] {
				stripIn(c, key, nameMaps[k])
			}
		}
	case []any:
		for _, c := range x {
			stripIn(c, key, false)
		}
	}
}

// hasReferences reports a schema that refers within itself; such a schema can't be embedded as a property.
func hasReferences(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			switch k {
			case "$ref", "$dynamicRef", "$recursiveRef", "$defs", "definitions", "$id", "$anchor", "$dynamicAnchor":
				return true
			}
			if !dataKeywords[k] && hasReferences(c) {
				return true
			}
		}
	case []any:
		for _, c := range x {
			if hasReferences(c) {
				return true
			}
		}
	}
	return false
}

func schemaHasProperty(raw json.RawMessage, name string) bool {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return false
	}
	_, ok := s.Properties[name]
	return ok
}

// freeArg is the account argument's name for an op: account, else kelso_account when the op's input has an account
// property, else the first free kelso_account_<n>: the op's own properties are never shadowed.
func freeArg(schema json.RawMessage) string {
	if !schemaHasProperty(schema, accountArg) {
		return accountArg
	}
	name := "kelso_" + accountArg
	for n := 2; schemaHasProperty(schema, name); n++ {
		name = "kelso_" + accountArg + "_" + strconv.Itoa(n)
	}
	return name
}
