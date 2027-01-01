package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// Policy is a compiled policy document: matchers indexed by connection and CEL programs planned. It is immutable
// and safe for concurrent use.
type Policy struct {
	doc       *Document
	hash      [32]byte
	unmatched core.Outcome
	workspace []*compiledRule
	conns     map[string]*compiledConn
	perms     *Permissions   // the permissions section, normalised (permissions.go)
	content   *contentConfig // the masking section, compiled for the content filter
	fieldMaps *FieldMapIndex // the connectors' field maps, for content fixtures (nil: none)
	covers    *CoverIndex    // the ops each op covers (nil: none)
	warnings  []string       // save-time checks the version fails, when compiled as stored (loading)
	// topDirectInert: the workspace confirms upstream, where top_direct relaxations are inert (ADR-0027 §4;
	// WithTopDirectInert, personal.go).
	topDirectInert bool
}

type compiledConn struct {
	rules     []*compiledRule // the connection's own
	topDirect map[string]bool
}

// Document returns the source document. Callers must not modify it.
func (p *Policy) Document() *Document { return p.doc }

// Hash returns the policy version hash.
func (p *Policy) Hash() [32]byte { return p.hash }

// Warnings returns the save-time checks a stored version fails (see loading): rules that may not work as written,
// e.g. a matchesTarget value that isn't canonical any more. A version saved now never has any.
func (p *Policy) Warnings() []string { return slices.Clone(p.warnings) }

// Option configures compilation.
type Option func(*options)

type options struct {
	targets   *TargetCanon
	fieldMaps *FieldMapIndex
	covers    *CoverIndex
	// report, when set, gets the save-time checks a stored version fails instead of refusing it (loading).
	report func(error)
}

// loading compiles a version that was saved already: checks that only guard what an author writes (matchesTarget
// values in canonical form) go to report instead of refusing the version, so a gateway upgrade whose canonicaliser
// changed doesn't silently make the active policy unloadable, which would deny everything.
func loading(report func(error)) Option { return func(o *options) { o.report = report } }

// WithTargetCanon canonicalises rule target values with the connectors' canonicalisers (see TargetCanon).
func WithTargetCanon(t *TargetCanon) Option { return func(o *options) { o.targets = t } }

func newOptions(opts []Option) *options {
	o := &options{}
	for _, f := range opts {
		f(o)
	}
	return o
}

// Compile checks a document and compiles it. ParseDocument already calls it; use it directly for documents built in
// code (connection entries). The document must have been normalised by ParseDocument or come from it.
func Compile(doc *Document, opts ...Option) (*Policy, error) {
	o := newOptions(opts)
	h, err := doc.Hash()
	if err != nil {
		return nil, perr("", "document can't be encoded")
	}
	p := &Policy{doc: doc, hash: h, unmatched: doc.Defaults.Unmatched, conns: map[string]*compiledConn{}, perms: doc.Permissions}
	if p.perms == nil {
		p.perms = defaultPermissions() // a document built in code without normalising
	}
	if p.unmatched == "" {
		p.unmatched = core.OutcomeDeny
	}
	if report := o.report; report != nil {
		o.report = func(err error) {
			p.warnings = append(p.warnings, strings.TrimPrefix(err.Error(), "policy: "))
			report(err)
		}
	}
	p.fieldMaps, p.covers = o.fieldMaps, o.covers
	if p.content, err = compileContent(doc, o.covers); err != nil {
		return nil, err
	}
	if err := o.fieldMaps.check(o, doc); err != nil {
		return nil, err
	}
	if err := checkPartitions(o, doc); err != nil {
		return nil, err
	}
	for i := range doc.Rules {
		r, err := compileRule(o, &doc.Rules[i], doc.Rules[i].ID, "", fmt.Sprintf("rules[%d]", i))
		if err != nil {
			return nil, err
		}
		p.workspace = append(p.workspace, r)
	}
	labels := make([]string, 0, len(doc.Connections))
	for l := range doc.Connections {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	for _, label := range labels {
		cp := doc.Connections[label]
		cc := &compiledConn{topDirect: map[string]bool{}}
		for i := range cp.Rules {
			path := fmt.Sprintf("connections.%s.rules[%d]", label, i)
			r, err := compileRule(o, &cp.Rules[i], "connections."+label+"."+cp.Rules[i].ID, label, path)
			if err != nil {
				return nil, err
			}
			cc.rules = append(cc.rules, r)
		}
		for _, op := range cp.TopDirect {
			cc.topDirect[op] = true
		}
		p.conns[label] = cc
	}
	return p, nil
}

// compiledRule is one rule ready to match.
type compiledRule struct {
	id          string // display id: the rule id, or connections.<connection id>.<id> for connection rules
	src         *Rule
	outcome     core.Outcome
	restrictive bool   // outcome is not allow: missing data makes it hold (fail closed)
	scope       string // connection id for connection rules
	generated   bool   // generated from the permission settings (top_direct may relax its high-risk ask)
	owners      bool   // generated from what the owner of a personal connection set

	connIDs, connectors, connScopes, connEnvs set
	tiers, actions                            set
	hasOp                                     bool
	opKnown                                   *bool // op.known (31)
	opIDs                                     globs
	opKinds, opEffects, opFlows               set
	opRisks                                   []int
	hasHTTP                                   bool
	httpMethods                               set
	httpPaths                                 globs
	hasGQL                                    bool
	gqlTypes                                  set
	gqlRoots                                  globs
	hasMCP                                    bool
	mcpServers, mcpTools                      globs
	hasPrincipal                              bool
	pKinds, pLevels, pRoles, pApps, pOf       set
	sessTaints                                set
	targets                                   map[string]set
	args                                      map[string]*compiledComparison
	when                                      *celProgram
	files                                     *fileMatcher // files.go
	approvers                                 core.ApproverSpec
	expires                                   time.Duration
}

// allowsByName reports whether c is an allow somebody wrote for the op with this exact id, not for a pattern or a class.
// An owner's rule doesn't count while the admin limits the connection: it would set aside what the admin set for an op
// the call covers.
func (c *compiledRule) allowsByName(id string) bool {
	return c.outcome == core.OutcomeAllow && !c.generated && !c.src.limited && c.src.Match.Op != nil && slices.Contains(c.src.Match.Op.ID, id)
}

// set is a small string set; nil means "no constraint".
type set map[string]bool

func newSet(l List) set {
	if l == nil {
		return nil
	}
	s := make(set, len(l))
	for _, v := range l {
		s[v] = true
	}
	return s
}

// ok reports whether v satisfies the constraint (always, when there is none).
func (s set) ok(v string) bool { return s == nil || s[v] }

// any reports whether any of vs is in the set (always, when there is no constraint).
func (s set) any(vs []string) bool {
	if s == nil {
		return true
	}
	for _, v := range vs {
		if s[v] {
			return true
		}
	}
	return false
}

func compileRule(o *options, r *Rule, id, scope, path string) (*compiledRule, error) {
	c := &compiledRule{
		id: id, src: r, outcome: r.Outcome, restrictive: r.Outcome != core.OutcomeAllow, scope: scope,
		tiers: newSet(r.Match.Tier), actions: newSet(r.Match.Action),
	}
	m := r.Match
	if cm := m.Connection; cm != nil {
		c.connIDs, c.connectors, c.connScopes, c.connEnvs = newSet(cm.ID), newSet(cm.Connector), newSet(cm.Scope), newSet(cm.Env)
	}
	var err error
	if o := m.Op; o != nil {
		c.hasOp = true
		if c.opIDs, err = compileGlobs(o.ID, globID); err != nil {
			return nil, perr(path+".match.op.id", "invalid glob")
		}
		if len(o.ID) == 0 {
			c.opIDs = nil
		}
		c.opKinds, c.opEffects, c.opFlows = newSet(o.Kind), newSet(o.Effects), newSet(o.Flow)
		c.opRisks = o.Risk
		c.opKnown = o.Known
	}
	if h := m.HTTP; h != nil {
		c.hasHTTP = true
		c.httpMethods = newSet(h.Methods)
		if len(h.Path) > 0 {
			if c.httpPaths, err = compileGlobs(h.Path, globPath); err != nil {
				return nil, perr(path+".match.http.path", "invalid glob")
			}
		}
	}
	if g := m.GraphQL; g != nil {
		c.hasGQL = true
		c.gqlTypes = newSet(g.Type)
		if len(g.Roots) > 0 {
			if c.gqlRoots, err = compileGlobs(g.Roots, globID); err != nil {
				return nil, perr(path+".match.graphql.roots", "invalid glob")
			}
		}
	}
	if x := m.MCP; x != nil {
		c.hasMCP = true
		if len(x.Server) > 0 {
			if c.mcpServers, err = compileGlobs(x.Server, globID); err != nil {
				return nil, perr(path+".match.mcp.server", "invalid glob")
			}
		}
		if len(x.Tool) > 0 {
			if c.mcpTools, err = compileGlobs(x.Tool, globID); err != nil {
				return nil, perr(path+".match.mcp.tool", "invalid glob")
			}
		}
	}
	if p := m.Principal; p != nil {
		c.hasPrincipal = true
		c.pKinds, c.pLevels, c.pRoles, c.pApps, c.pOf = newSet(p.Kind), newSet(p.Level), newSet(p.Roles), newSet(p.App), newSet(p.Of)
	}
	if s := m.Session; s != nil {
		c.sessTaints = newSet(s.Taint)
	}
	c.files = compileFileMatch(m) // files.go
	if len(m.Targets) > 0 {
		c.targets = make(map[string]set, len(m.Targets))
		fields := make([]string, 0, len(m.Targets))
		for f := range m.Targets {
			fields = append(fields, f)
		}
		slices.Sort(fields)
		for _, f := range fields {
			vs, err := o.targets.canonical(f, m.Targets[f], c.opIDs, c.connectors)
			if err != nil {
				return nil, perr(path+".match.targets."+f, "%s", err.Error())
			}
			c.targets[f] = newSet(vs)
		}
	}
	if len(m.Args) > 0 {
		c.args = make(map[string]*compiledComparison, len(m.Args))
		for f, cmp := range m.Args {
			cc, err := compileComparison(cmp)
			if err != nil {
				return nil, perr(path+".match.args."+f, "invalid comparison")
			}
			c.args[f] = cc
		}
	}
	if r.When != "" {
		// Literal matchesTarget values must be written in canonical form: unlike match.targets they are compared as
		// written, so "Acme/API" would never match the request target "acme/api" and a deny would fail open. For the
		// same reason any rule may only list string literals for a field a connector canonicalises: a negated call
		// (!matchesTarget) in an allow fails open on a value that never matches, just as a deny does.
		check := func(field string, values []string, dynamic bool) error {
			err := o.targets.checkLiterals(field, values, dynamic, c.opIDs, c.connectors)
			if err != nil && o.report != nil {
				o.report(perr(path+".when", "%s", err.Error()))
				return nil
			}
			return err
		}
		if c.when, err = compileWhen(r.When, c.restrictive, exactOpIDs(m.Op), check); err != nil {
			// CEL messages quote the expression; the author wrote it, so the location is enough.
			return nil, perr(path+".when", "does not compile: %s", celMessage(err))
		}
	}
	if a := r.Approvers; a != nil {
		c.approvers = core.ApproverSpec{
			Roles: slices.Clone([]string(a.Roles)), ConnectionOwner: a.ConnectionOwner, Reviewers: a.Reviewers,
			Min: a.Min, AllowSelf: a.AllowSelf, KelsoPageOnly: a.KelsoPageOnly,
			ClientStepUp: slices.Clone([]string(a.ClientStepUp)),
		}
		for _, u := range a.Users {
			c.approvers.Users = append(c.approvers.Users, core.UserID(u))
		}
	}
	c.expires = time.Duration(r.Expires)
	if c.expires == 0 {
		c.expires = DefaultExpires
	}
	return c, nil
}

// exactOpIDs reports whether an op matcher limits the rule to exact op ids (no glob).
func exactOpIDs(o *OpMatch) bool {
	if o == nil || len(o.ID) == 0 {
		return false
	}
	for _, id := range o.ID {
		if strings.Contains(id, "*") {
			return false
		}
	}
	return true
}

// celMessage keeps the first line of CEL's error text (the problem and the column, e.g. "undefined field 'x'"),
// not the quoted expression that follows, and bounds its length.
func celMessage(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	s = strings.TrimPrefix(s, "ERROR: ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// structural reports whether the structured matchers hold for d. The connection label check for connection rules is
// done by the caller (rules are indexed by connection).
func (c *compiledRule) structural(d *core.Descriptor) bool {
	return c.callMatches(d) && c.callerMatches(d)
}

// callMatches reports whether the matchers on the call itself hold for d: connection, tier, action, op, http,
// graphql and mcp. Coverage uses it alone, before any caller, argument or condition is known.
func (c *compiledRule) callMatches(d *core.Descriptor) bool {
	if !c.doorMatches(d) {
		return false
	}
	if c.hasOp {
		o := d.Op
		if o == nil || c.opKnown != nil && *c.opKnown != o.Known() {
			return false
		}
		// An unknown request has a synthetic op (kind raw) that no op matcher matches but one on known alone: op
		// rules describe actions, and a rule about unknown requests says so (`op: {known: false}`, 31).
		if o.Kind == opKindRaw {
			if c.opKnown == nil || c.opIDs != nil || c.opKinds != nil || c.opEffects != nil || c.opFlows != nil ||
				c.opRisks != nil {
				return false
			}
		} else {
			if c.opIDs != nil && !c.opIDs.match(o.ID) {
				return false
			}
			if !c.opKinds.ok(o.Kind) || !c.opEffects.any(o.Effects) || !c.opFlows.any(o.Flow) {
				return false
			}
			if c.opRisks != nil && !slices.Contains(c.opRisks, o.Risk) {
				return false
			}
		}
	}
	if c.hasHTTP {
		h := d.HTTP
		if h == nil || !c.httpMethods.ok(strings.ToUpper(h.Method)) {
			return false
		}
		if c.httpPaths != nil && !c.httpPaths.match(h.Path) {
			return false
		}
	}
	if c.hasGQL {
		g := d.GraphQL
		if g == nil || !c.gqlTypes.ok(g.Type) {
			return false
		}
		if c.gqlRoots != nil && !rootsMatch(c.gqlRoots, g.Roots, c.restrictive) {
			return false
		}
	}
	if c.hasMCP {
		x := d.MCP
		if x == nil {
			return false
		}
		if c.mcpServers != nil && !c.mcpServers.match(x.Server) {
			return false
		}
		if c.mcpTools != nil && !c.mcpTools.match(x.Tool) {
			return false
		}
	}
	return true
}

// doorMatches reports whether the matchers on the connection, the tier and the action hold for d.
func (c *compiledRule) doorMatches(d *core.Descriptor) bool {
	conn := d.Connection
	if c.connIDs != nil && !c.connIDs.names(conn) {
		return false
	}
	return c.connectors.ok(conn.Connector) && c.connScopes.ok(conn.Scope) && c.connEnvs.ok(conn.Env) &&
		c.tiers.ok(string(d.Tier)) && c.actions.ok(string(d.Action))
}

// mayReach reports whether c, a rule that names ops, could hold for d if d were one of them: its op, http, graphql and mcp
// matchers and its condition are left out, as they say which action it is about.
func (c *compiledRule) mayReach(d *core.Descriptor) bool {
	return c.doorMatches(d) && c.callerMatches(d)
}

// callerMatches reports whether the matchers on who calls and with what hold for d: principal, session taint, files,
// targets and args.
func (c *compiledRule) callerMatches(d *core.Descriptor) bool {
	if c.hasPrincipal {
		p := d.Principal
		if !c.pKinds.ok(string(p.Kind)) || !c.pLevels.ok(string(p.Level)) || !c.rolesMatch(p) ||
			!c.pApps.ok(p.App) || !c.pOf.ok(p.Of()) {
			return false
		}
	}
	if !c.sessTaints.ok(string(effectiveTaint(d.Session.Taint))) {
		return false
	}
	if !c.files.holds(d) { // files.go
		return false
	}
	for f, allowed := range c.targets {
		if !targetHolds(d.Targets[f], allowed, c.restrictive) {
			return false
		}
	}
	for f, cmp := range c.args {
		v, found := lookupArg(d.Args, f)
		if !cmp.holds(v, found, c.restrictive) {
			return false
		}
	}
	return true
}

// rolesMatch reports whether p has one of the rule's roles. An agent of the workspace has no role to compare: a rule that restricts
// holds for it, and one that allows doesn't.
func (c *compiledRule) rolesMatch(p core.Principal) bool {
	if c.pRoles != nil && p.Of() == core.OfWorkspace {
		return c.restrictive
	}
	return c.pRoles.any(p.Roles)
}

// rootsMatch applies the list rule to GraphQL roots: an allow needs every root to match, a restrictive rule any.
func rootsMatch(gs globs, roots []string, restrictive bool) bool {
	if len(roots) == 0 {
		return restrictive
	}
	for _, r := range roots {
		m := gs.match(r)
		if restrictive && m {
			return true
		}
		if !restrictive && !m {
			return false
		}
	}
	return !restrictive
}

// targetHolds is the targets matcher (07 Matchers): on a list, an allow holds only if every element is listed, a
// deny or ask if any is; a missing or empty field counts as "all values", so a restrictive rule holds and an allow
// does not.
func targetHolds(values []string, allowed map[string]bool, restrictive bool) bool {
	if len(values) == 0 {
		return restrictive
	}
	for _, v := range values {
		in := allowed[v]
		if restrictive && in {
			return true
		}
		if !restrictive && !in {
			return false
		}
	}
	return !restrictive
}

// lookupArg finds a possibly dotted field in the arguments.
func lookupArg(args map[string]any, field string) (any, bool) {
	var cur any = args
	for _, part := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// compiledComparison is an args matcher.
type compiledComparison struct {
	src  Comparison
	glob *glob
}

func compileComparison(c Comparison) (*compiledComparison, error) {
	cc := &compiledComparison{src: c}
	if c.Glob != "" {
		g, err := compileGlob(c.Glob, globID)
		if err != nil {
			return nil, err
		}
		cc.glob = &g
	}
	return cc, nil
}

// holds applies the comparison with the list and missing-value rules of targets: a missing, null or empty value, or
// one of the wrong type, holds for a restrictive rule and not for an allow; on a list an allow needs every element,
// a restrictive rule any.
func (c *compiledComparison) holds(v any, found bool, restrictive bool) bool {
	if !found || v == nil {
		return restrictive
	}
	if l, ok := asList(v); ok {
		if len(l) == 0 {
			return restrictive
		}
		for _, e := range l {
			r, known := c.element(e)
			ok := r && known
			if restrictive && (ok || !known) {
				return true
			}
			if !restrictive && !ok {
				return false
			}
		}
		return !restrictive
	}
	r, known := c.element(v)
	if !known {
		return restrictive
	}
	return r
}

func asList(v any) ([]any, bool) {
	switch x := v.(type) {
	case []any:
		return x, true
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

// element evaluates every operator on one value. known is false when an operator can't apply to the value's type.
func (c *compiledComparison) element(v any) (result, known bool) {
	if !isScalar(v) {
		return false, false
	}
	s := c.src
	if s.Eq != nil && !scalarEqual(v, s.Eq) {
		return false, true
	}
	if s.Ne != nil && scalarEqual(v, s.Ne) {
		return false, true
	}
	for _, op := range []struct {
		bound any
		cmp   func(c int) bool
	}{
		{s.Lt, func(c int) bool { return c < 0 }},
		{s.Lte, func(c int) bool { return c <= 0 }},
		{s.Gt, func(c int) bool { return c > 0 }},
		{s.Gte, func(c int) bool { return c >= 0 }},
	} {
		if op.bound == nil {
			continue
		}
		a, ok := toRat(v)
		b, okB := toRat(op.bound)
		if !ok || !okB {
			return false, false
		}
		if !op.cmp(a.Cmp(b)) {
			return false, true
		}
	}
	if s.In != nil && !slices.ContainsFunc(s.In, func(x any) bool { return scalarEqual(v, x) }) {
		return false, true
	}
	if s.NotIn != nil && slices.ContainsFunc(s.NotIn, func(x any) bool { return scalarEqual(v, x) }) {
		return false, true
	}
	if c.glob != nil {
		str, ok := v.(string)
		if !ok {
			return false, false
		}
		if !c.glob.match(str) {
			return false, true
		}
	}
	return true, true
}

// scalarEqual compares numbers numerically and other scalars by type and value.
func scalarEqual(a, b any) bool {
	ra, okA := toRat(a)
	rb, okB := toRat(b)
	if okA || okB {
		return okA && okB && ra.Cmp(rb) == 0
	}
	return a == b
}

// effectiveTaint maps an empty taint (no work session) to none and an unknown value to high (fail closed).
func effectiveTaint(t core.Taint) core.Taint {
	switch t {
	case "", core.TaintNone:
		return core.TaintNone
	case core.TaintBase:
		return core.TaintBase
	default:
		return core.TaintHigh
	}
}
