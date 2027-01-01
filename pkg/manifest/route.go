package manifest

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/netguard"
)

// Route matching (06 Verification order step 8, 09 Tier 3). Route paths are templates relative to the fence base of
// the route's slot (Route.Path in types.go): literal segments and whole-segment "{name}" placeholders. A fence base
// is a prefix entry of the slot (one ending in "/"); the route "/auth.test" under the base "https://slack.com/api/"
// is the URL "https://slack.com/api/auth.test". Bases come from the manifest's fence templates filled with the
// connection's config, never from the connection record's fence: narrowing a record's fence restricts which URLs
// pass step 10, it must not move where routes are anchored. Every prefix entry of a slot is a base for matching,
// and the first one is the base for building URLs (Bound.URL). Lint refuses nested bases in one slot. A placeholder takes exactly one non-empty segment; the request path
// must first pass netguard.CheckPath, so a placeholder never takes a dot segment, a path parameter, an encoded slash
// or an encoded unreserved character.
//
// Router works on paths relative to the base (what connector code builds). Bound adds a connection's resolved
// fence and works on full URLs (what the broker sends).

// Pseudo-op names of the raw tiers in a grant's http-action (06 Grant format).
const (
	OpHTTPRaw    = "http.raw"
	OpGraphQLRaw = "graphql.raw"
)

// Methods a route or raw request may use.
var Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// Route matching errors. The broker answers all of them with route_mismatch.
var (
	ErrUnknownOp     = errors.New("manifest: unknown op")
	ErrNoRoute       = errors.New("manifest: no route of the op matches")
	ErrBadMethod     = errors.New("manifest: method not allowed")
	ErrBadPath       = errors.New("manifest: path refused")
	ErrRawDisabled   = errors.New("manifest: connector has no raw tier")
	ErrOutsideRaw    = errors.New("manifest: path outside the raw prefixes")
	ErrGraphQLPath   = errors.New("manifest: the GraphQL path is classified by its document, not as raw HTTP")
	ErrTypedOnly     = errors.New("manifest: a matched op is typed_only")
	ErrWeakerClass   = errors.New("manifest: classification weaker than the route's")
	ErrInvalidOpRef  = errors.New("manifest: invalid op reference")
	ErrInvalidRoutes = errors.New("manifest: invalid route")
)

// PathTemplate is a compiled route path template.
type PathTemplate struct {
	raw    string
	segs   []string // literal segment, or "" for a placeholder (names[i] is set)
	names  []string // placeholder name per segment, "" for literals
	params int
	multi  bool // the last segment is a "{name+}" placeholder (route_host.go)
}

// ParsePathTemplate compiles a route path template such as "/repos/{owner}/{repo}/issues/{number}". Placeholders
// are whole segments named by lower-case identifiers, each name used once; literal segments follow
// netguard.CheckPath (a trailing "/" is allowed).
func ParsePathTemplate(tpl string) (PathTemplate, error) {
	if !strings.HasPrefix(tpl, "/") {
		return PathTemplate{}, fmt.Errorf("%w: %q is not absolute", ErrInvalidRoutes, tpl)
	}
	parts := strings.Split(tpl[1:], "/")
	pt := PathTemplate{raw: tpl, segs: make([]string, len(parts)), names: make([]string, len(parts))}
	sample := make([]string, len(parts))
	for i, p := range parts {
		if name, ok := multiName(p); ok { // "{name+}", the last segment only (route_host.go)
			if i != len(parts)-1 || !validIdent(name) || slices.Contains(pt.names, name) {
				return PathTemplate{}, fmt.Errorf("%w: %q: {name+} is the last segment, with a unique name", ErrInvalidRoutes, tpl)
			}
			pt.names[i], pt.multi, sample[i] = name, true, "x"
			pt.params++
			continue
		}
		if name, ok := strings.CutPrefix(p, "{"); ok {
			name, ok = strings.CutSuffix(name, "}")
			if !ok || !validIdent(name) || slices.Contains(pt.names, name) {
				return PathTemplate{}, fmt.Errorf("%w: %q: placeholders are whole segments with unique names", ErrInvalidRoutes, tpl)
			}
			pt.names[i] = name
			pt.params++
			sample[i] = "x"
			continue
		}
		if strings.ContainsAny(p, "{}") {
			return PathTemplate{}, fmt.Errorf("%w: %q: placeholders are whole segments", ErrInvalidRoutes, tpl)
		}
		pt.segs[i] = p
		sample[i] = p
	}
	if err := netguard.CheckPath("/" + strings.Join(sample, "/")); err != nil {
		return PathTemplate{}, fmt.Errorf("%w: %q: %w", ErrInvalidRoutes, tpl, err)
	}
	return pt, nil
}

// String returns the template text.
func (p PathTemplate) String() string { return p.raw }

// Match reports whether a path that passed netguard.CheckPath matches the template, and returns the placeholder
// values (still escaped). With fold, literal segments compare case-insensitively (classification only).
func (p PathTemplate) Match(path string, fold bool) (map[string]string, bool) {
	if p.multi {
		return p.matchMulti(path, fold)
	}
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	parts := strings.Split(path[1:], "/")
	if len(parts) != len(p.segs) {
		return nil, false
	}
	var params map[string]string
	for i, seg := range parts {
		if p.names[i] != "" {
			if seg == "" {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string, p.params)
			}
			params[p.names[i]] = seg
			continue
		}
		if seg != p.segs[i] && (!fold || !strings.EqualFold(seg, p.segs[i])) {
			return nil, false
		}
	}
	return params, true
}

func validIdent(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// ParseOpRef splits an op reference "github.issue.get@1" into id and version.
func ParseOpRef(ref string) (string, int, error) {
	id, v, ok := strings.Cut(ref, "@")
	if !ok || !brokerlocal.ValidOpID(id) || v == "" || len(v) > 6 || v[0] == '0' {
		return "", 0, fmt.Errorf("%w: want <op id>@<version>", ErrInvalidOpRef)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return "", 0, fmt.Errorf("%w: want <op id>@<version>", ErrInvalidOpRef)
	}
	return id, n, nil
}

// OpRef returns "id@version".
func OpRef(op Op) string { return op.ID + "@" + strconv.Itoa(op.Version) }

// RouteMatch is one route a request matched.
type RouteMatch struct {
	Op     Op                // the op the route belongs to
	Route  Route             // the matched route
	Slot   string            // the route's credential and fence slot ("default" when the route names none)
	Params map[string]string // placeholder values, escaped
	// Raw is what a raw request on the route counts as ("id@version"): the op, or the reads the route names (RawReads).
	// Only the classification of raw requests fills it.
	Raw []string
}

// Class is the classification of a request by the manifest, compared with the grant's cls (06 Verification order
// step 8) and used by the gateway for raw requests (09 Tier 3).
type Class struct {
	Kind      string       // KindRead or KindWrite
	Effects   []string     // union of the matched ops' effects, sorted
	Critical  bool         // some effect is critical (the floor applies)
	Risk      int          // highest risk of the matched ops; 0 when no op matched
	Known     bool         // some op route or a pattern matched
	By        string       // ByOp, ByPattern or ByDefault (raw requests only)
	TypedOnly bool         // some matched op is typed_only
	Ops       []string     // matched op references "id@version", sorted
	Matches   []RouteMatch // every matched route, in manifest order
	// Template is the path template that classified a raw request: the first matched route's path, or the path glob
	// of an HTTP pattern; empty for the protocol default. It names the request without its values (a summary).
	Template string
	// Near is the class of a raw request's path without the "/" at its end, when no op route takes the path as it is and read
	// ops alone take it without. Services may answer both alike, or not: the request counts as both, and each has to be allowed.
	Near *Class
}

// OnRoute is the part of a raw request's class that op routes gave: Near where the path has a "/" too many.
func (c Class) OnRoute() Class {
	if c.Near != nil {
		return *c.Near
	}
	return c
}

// RawAllowed reports whether a list of allowed ops lets a raw request run. Where a matched route names the reads it returns
// (RawReads), the list must allow all of them: another route may fit the same path and stand for less. Otherwise one of
// the matched ops is enough.
func (c Class) RawAllowed(allowed func(op string) bool) bool {
	named := false
	for _, m := range c.Matches {
		if len(m.Route.RawReads) == 0 {
			continue
		}
		named = true
		if len(m.Raw) == 0 || slices.ContainsFunc(m.Raw, func(op string) bool { return !allowed(op) }) {
			return false
		}
	}
	return named || slices.ContainsFunc(c.Ops, allowed)
}

// OpClass returns the classification an op declares.
func OpClass(op Op) Class {
	c := Class{Kind: op.Kind, Risk: op.Risk, Known: true, TypedOnly: op.TypedOnly, Ops: []string{OpRef(op)}}
	c.addEffects(op.Effects)
	return c
}

func (c *Class) addEffects(effs []string) {
	for _, e := range effs {
		if !slices.Contains(c.Effects, e) {
			c.Effects = append(c.Effects, e)
		}
		if slices.Contains(CriticalEffects, e) {
			c.Critical = true
		}
	}
	slices.Sort(c.Effects)
}

// NotWeaker checks that a grant's classification (kind, effects, crit) is not weaker than the manifest's class:
// a write is never presented as a read, every effect of the class is present, and a critical class is marked
// critical (06 Verification order step 8).
func NotWeaker(c Class, kind string, effects []string, crit bool) error {
	if c.Kind == KindWrite && kind != KindWrite {
		return fmt.Errorf("%w: write presented as %q", ErrWeakerClass, kind)
	}
	if kind != KindRead && kind != KindWrite {
		return fmt.Errorf("%w: unknown kind", ErrWeakerClass)
	}
	for _, e := range c.Effects {
		if !slices.Contains(effects, e) {
			return fmt.Errorf("%w: effect %q missing", ErrWeakerClass, e)
		}
	}
	if c.Critical && !crit {
		return fmt.Errorf("%w: floor not marked", ErrWeakerClass)
	}
	return nil
}

type compiledRoute struct {
	op    int // index into Router.ops
	route Route
	tpl   PathTemplate
	raw   []*PathTemplate // per raw base: the route's template relative to it, nil outside it (raw.go)
}

// Router matches requests against a manifest's routes. It is immutable and safe for concurrent use.
type Router struct {
	m        Manifest // fence templates and config fields, for Bind
	id       string
	ops      []Op
	byRef    map[string]int
	routes   []compiledRoute
	raw      []string  // every raw base's prefixes
	raws     []RawBase // the raw bases (Raw.AllBases)
	rawOn    bool
	graphql  []string        // per raw base: the GraphQL path relative to it, "" when it lies outside
	based    map[string]bool // slots with routes that name a base (base.go)
	patterns []Pattern       // patterns.go: HTTP patterns, in manifest order
	getReads bool            // GET and HEAD default to reads
}

// NewRouter compiles a manifest's routes. It refuses invalid route templates, methods, duplicate op references
// and read ops with non-read routes; run Lint for the full set of checks.
func NewRouter(m Manifest) (*Router, error) {
	r := &Router{m: m, id: m.ID, byRef: make(map[string]int, len(m.Ops)), based: slotsWithBases(m), getReads: m.GetReads()}
	for _, p := range m.Patterns {
		if p.Match.HTTP == nil {
			continue
		}
		if _, err := ParsePathGlob(p.Match.HTTP.Path); err != nil || p.As.Check() != nil {
			return nil, fmt.Errorf("%w: pattern %q", ErrInvalidRoutes, p.ID)
		}
		r.patterns = append(r.patterns, p)
	}
	for _, op := range m.Ops {
		ref := OpRef(op)
		if _, _, err := ParseOpRef(ref); err != nil {
			return nil, fmt.Errorf("%w: op %q", ErrInvalidRoutes, ref)
		}
		if _, dup := r.byRef[ref]; dup {
			return nil, fmt.Errorf("%w: duplicate op %q", ErrInvalidRoutes, ref)
		}
		if op.Kind != KindRead && op.Kind != KindWrite {
			return nil, fmt.Errorf("%w: op %q has unknown kind", ErrInvalidRoutes, ref)
		}
		r.byRef[ref] = len(r.ops)
		r.ops = append(r.ops, op)
		for _, rt := range op.Routes {
			if rt.Verb != "" { // ADR-0060: a mail verb, checked by the broker's mail step 8, not matched as HTTP
				if err := checkVerbRoute(op, rt); err != nil {
					return nil, err
				}
				continue
			}
			if rt.Tool != nil { // checked by the broker's mcp step 8, not matched as HTTP
				if err := checkToolRoute(m, op, rt); err != nil {
					return nil, err
				}
				continue
			}
			if !slices.Contains(Methods, rt.Method) {
				return nil, fmt.Errorf("%w: op %q: method %q", ErrInvalidRoutes, ref, rt.Method)
			}
			if op.Kind == KindRead && !readRoute(rt) {
				return nil, fmt.Errorf("%w: read op %q has a non-read route", ErrInvalidRoutes, ref)
			}
			tpl, err := ParsePathTemplate(rt.Path)
			if err != nil {
				return nil, err
			}
			if err := checkRouteFile(rt, tpl); err != nil {
				return nil, err
			}
			if err := checkBesideRoute(m, rt); err != nil {
				return nil, err
			}
			// A file route belongs to a download op, as its only route (lint's files_download), so a manifest
			// that skipped lint can't make another op a streamed, redirect-following file step.
			if rt.File && (!IsDownload(op) || len(op.Routes) != 1) {
				return nil, fmt.Errorf("%w: op %q: a file route is a download op's only route", ErrInvalidRoutes, ref)
			}
			// An upload route belongs to an upload op, as its one upload route (lint's upload_route).
			if rt.Upload && (!IsUpload(op) || len(slices.DeleteFunc(slices.Clone(op.Routes), func(r Route) bool { return !r.Upload })) != 1) {
				return nil, fmt.Errorf("%w: op %q: an upload route is an upload op's one upload route", ErrInvalidRoutes, ref)
			}
			r.routes = append(r.routes, compiledRoute{op: len(r.ops) - 1, route: rt, tpl: tpl})
		}
	}
	if err := checkFilesPath(m); err != nil {
		return nil, err
	}
	if m.Raw != nil {
		r.rawOn = true
		r.raws = m.Raw.AllBases()
		r.raw = m.Raw.AllPrefixes()
		for i := range r.routes {
			cr := &r.routes[i]
			cr.raw = make([]*PathTemplate, len(r.raws))
			for j, b := range r.raws {
				if tpl, ok := rawRouteTemplate(m, cr.route, b.Base); ok {
					cr.raw[j] = &tpl
				}
			}
		}
		r.graphql = make([]string, len(r.raws))
		if m.GraphQL != nil {
			gb, err := baseTemplate(m, brokerlocal.SlotDefault, "")
			if m.GraphQL.Base != "" {
				gb, err = m.GraphQL.Base, nil
			}
			if err == nil {
				full := strings.TrimSuffix(gb, "/") + m.GraphQL.Path
				for j, b := range r.raws {
					r.graphql[j], _ = rawRelative(full, b.Base)
				}
			}
		}
	}
	return r, nil
}

// BodyAllowed reports whether a request on the route may carry a body: for GET only on a route with find, whose body is for the
// broker, never for HEAD, for DELETE only when the route declares delete_body, always for the other methods.
func BodyAllowed(rt Route) bool {
	switch strings.ToUpper(rt.Method) {
	case "GET":
		return rt.Find != nil
	case "HEAD":
		return false
	case "DELETE":
		return rt.DeleteBody
	}
	return true
}

func readRoute(rt Route) bool {
	if rt.Verb != "" {
		return mailwire.IsRead(rt.Verb) // ADR-0060: a mail verb's own class
	}
	return rt.Method == "GET" || rt.Method == "HEAD" || (rt.Method == "POST" && rt.ReadPost)
}

func slotOf(rt Route) string {
	if rt.Slot == "" {
		return brokerlocal.SlotDefault
	}
	return rt.Slot
}

// Op returns the op for a reference "id@version".
func (r *Router) Op(ref string) (Op, bool) {
	i, ok := r.byRef[ref]
	if !ok {
		return Op{}, false
	}
	return r.ops[i], true
}

// MatchOp matches a typed op call: the request (method, escaped path relative to the slot's fence base, without
// query) must match a route of the op exactly (06 Verification order step 8). A read op never matches a non-read
// method.
func (r *Router) MatchOp(ref, method, path string) (RouteMatch, error) {
	if _, _, err := ParseOpRef(ref); err != nil {
		return RouteMatch{}, err
	}
	i, ok := r.byRef[ref]
	if !ok {
		return RouteMatch{}, fmt.Errorf("%w: %s", ErrUnknownOp, ref)
	}
	if !slices.Contains(Methods, method) {
		return RouteMatch{}, ErrBadMethod
	}
	if err := netguard.CheckPath(path); err != nil {
		return RouteMatch{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	for _, cr := range r.routes {
		if cr.op != i || cr.route.Method != method {
			continue
		}
		if params, ok := cr.tpl.Match(path, false); ok {
			return RouteMatch{Op: r.ops[i], Route: cr.route, Slot: slotOf(cr.route), Params: params}, nil
		}
	}
	return RouteMatch{}, fmt.Errorf("%w: %s", ErrNoRoute, ref)
}

// Classify classifies a raw HTTP request (op "http.raw"; 06 Verification order step 8, 09 Tier 3, 31 Classify) by
// its path relative to its raw base: the base whose prefixes hold it (Raw.Bases; one base for most manifests). The
// path must pass CheckRawPath against the raw prefixes and must not be the GraphQL path. The first of these
// classifies it:
//
//  1. Op routes, each by its template relative to the request's raw base (a route under another base takes no
//     part). Every op route the request matches counts, with literal segments compared case-insensitively,
//     because services differ in case handling and a match only makes the class stricter: the kind is write if any
//     matched op writes, effects are their union, and the risk is their maximum. A HEAD request also matches GET
//     routes. File routes on a file host and "{name+}" routes take no part.
//  2. The manifest's patterns, in order; the first that matches gives the class (paths compare exactly; a HEAD
//     request also matches patterns naming GET).
//  3. The protocol default: GET and HEAD are reads unless the manifest sets classify.get_reads false, anything else
//     is a write; the request is unknown. A request by default that a write op route or a write pattern names with
//     another spelling (a trailing "/", or letter case for a pattern) takes that write's class (looseWrite): a read
//     so that the write never runs as a read, a write so that it carries the op's class and effects as the same
//     request spelt the route's way does.
//
// A request that a pattern or the default classified, and that read ops' routes take without the "/" at its end, counts as
// those ops too (Class.Near).
//
// Classify refuses a request that matches a typed_only op, or a pattern naming one (Pattern.TypedOnly).
func (r *Router) Classify(method, path string) (Class, error) {
	if !slices.Contains(Methods, method) {
		return Class{}, ErrBadMethod
	}
	if !r.rawOn {
		return Class{}, ErrRawDisabled
	}
	if slices.ContainsFunc(r.graphql, func(g string) bool { return g != "" && underGraphQL(g, path) }) {
		return Class{}, ErrGraphQLPath
	}
	if err := CheckRawPath(path, r.raw); err != nil {
		return Class{}, err
	}
	base := rawBaseOf(r.raws, path)
	c := r.matchRoutes(method, path, base)
	var near *Class
	if trimmed := strings.TrimSuffix(path, "/"); !c.Known && trimmed != path {
		if n := r.matchRoutes(method, trimmed, base); n.Known && n.Kind == KindRead {
			if n.TypedOnly {
				return n, ErrTypedOnly
			}
			near = &n
		}
	}
	if c.Known {
		if c.TypedOnly {
			return c, ErrTypedOnly
		}
		return c, nil
	}
	for _, p := range r.patterns {
		if !p.MatchHTTP(method, path) {
			continue
		}
		if p.TypedOnly != "" {
			// The pattern names the typed_only op doing this request's work: refused as the op's own route is.
			for _, op := range r.ops {
				if op.ID == p.TypedOnly && op.TypedOnly {
					c := OpClass(op)
					c.By, c.Template = ByPattern, p.Match.HTTP.Path
					return c, ErrTypedOnly
				}
			}
		}
		c = PatternClassOf(p)
		c.Near = near
		return c, nil
	}
	c = Class{Kind: KindWrite, By: ByDefault, Near: near}
	if (method == "GET" || method == "HEAD") && r.getReads {
		c.Kind = KindRead
	}
	if w, ok := r.looseWrite(method, path, base); ok {
		w.Near = near
		if w.TypedOnly {
			return w, ErrTypedOnly
		}
		return w, nil
	}
	return c, nil
}

// looseWrite looks again at a request the protocol default classifies, for a write op route or write pattern it
// misses only by spelling: a trailing "/" and, for patterns, letter case (op routes compare case-insensitively
// already). Many services route such spellings to the same handler, so a write named that way must not run as an
// unknown read, and an unknown write spelt that way is that write, with its effects: matching only ever finds a
// write, so the kind is never weaker than the default's and the effects are the op's.
func (r *Router) looseWrite(method, path string, base int) (Class, bool) {
	if trimmed := strings.TrimSuffix(path, "/"); trimmed != path && trimmed != "" {
		if c := r.matchRoutes(method, trimmed, base); c.Known && c.Kind == KindWrite {
			c.Template += "/"
			return c, true
		}
	}
	for _, p := range r.patterns {
		if p.As.Kind == KindWrite && p.MatchHTTPLoose(method, path) {
			return PatternClassOf(p), true
		}
	}
	return Class{}, false
}

// matchRoutes classifies a request by the op routes it matches (Classify's first step), each route by its template
// relative to the request's raw base (rawRouteTemplate); Known is false when none matches.
func (r *Router) matchRoutes(method, path string, base int) Class {
	c := Class{Kind: KindRead, By: ByOp}
	for _, cr := range r.routes {
		m := cr.route.Method
		if m != method && (method != "HEAD" || m != "GET") {
			continue
		}
		// A route on a file host is relative to that host, not the raw base, and a "{name+}" file route
		// (Telegram's "/{file_path+}") would match every raw request; neither classifies raw traffic.
		if cr.route.Host != "" || cr.tpl.Multi() || base < 0 || base >= len(cr.raw) || cr.raw[base] == nil {
			continue
		}
		params, ok := cr.raw[base].Match(path, true)
		if !ok {
			continue
		}
		op := r.ops[cr.op]
		if op.Kind == KindWrite && m == "GET" && len(cr.route.RawReads) > 0 {
			continue // the write only looks there first: a raw request is one of the reads named, whose own routes match (lintRawReads)
		}
		if !c.Known {
			c.Template = cr.route.Path
		}
		c.Known = true
		match := RouteMatch{Op: op, Route: cr.route, Slot: slotOf(cr.route), Params: params, Raw: r.rawRefs(op, cr.route)}
		c.Matches = append(c.Matches, match)
		for _, ref := range match.Raw {
			if !slices.Contains(c.Ops, ref) {
				c.Ops = append(c.Ops, ref)
			}
		}
		c.addEffects(op.Effects)
		c.Risk = max(c.Risk, op.Risk)
		c.TypedOnly = c.TypedOnly || op.TypedOnly
		if op.Kind == KindWrite {
			c.Kind = KindWrite // a request is a read only when it matched read ops alone (a POST: read_post routes)
		}
	}
	slices.Sort(c.Ops)
	return c
}

// rawRefs lists the ops a raw request on route rt of op counts as: op, or in its place the reads that rt names, in every
// version.
func (r *Router) rawRefs(op Op, rt Route) []string {
	if len(rt.RawReads) == 0 {
		return []string{OpRef(op)}
	}
	var out []string
	for _, o := range r.ops {
		if slices.Contains(rt.RawReads, o.ID) {
			out = append(out, OpRef(o))
		}
	}
	return out
}

// underGraphQL reports whether path is the GraphQL path or below it, in any letter case or with a trailing "/".
func underGraphQL(gql, path string) bool {
	g := strings.TrimSuffix(strings.ToLower(gql), "/")
	p := strings.ToLower(path)
	return p == g || strings.HasPrefix(p, g+"/")
}
