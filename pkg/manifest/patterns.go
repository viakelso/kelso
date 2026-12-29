package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// Classification of requests that are not typed op calls (31 Classify): a request is classified by the first of
// an op whose route matches, a pattern, and the protocol default. What an op or a pattern classifies is known (an
// action the categories reach); what the protocol default classifies is unknown (the unknown-requests setting
// decides it). The broker classifies with the same table (step 8), so a pattern that makes a request a read only
// takes effect where the broker knows it: in a signed manifest here, in an API definition at the broker later.

// Who classified a request (Class.By, the descriptor's op.classified_by).
const (
	ByOp      = "op"
	ByPattern = "pattern"
	ByDefault = "default"
)

// GraphQL operation types a pattern may name. Subscriptions are refused before classification.
const (
	GraphQLQuery    = "query"
	GraphQLMutation = "mutation"
)

// Classify holds a manifest's classification settings.
type Classify struct {
	// GetReads false: GET and HEAD are not reads by default (RPC-style APIs such as Telegram's Bot API write with
	// GET), so only ops and patterns name reads. Absent means true.
	GetReads *bool `json:"get_reads,omitempty"`
}

// GetReads reports whether GET and HEAD default to reads.
func (m *Manifest) GetReads() bool {
	return m.Classify == nil || m.Classify.GetReads == nil || *m.Classify.GetReads
}

// Pattern is a coarse action matching many requests (31 Ops, patterns, defaults): an id, a match and a class.
type Pattern struct {
	ID    string       `json:"id"`
	Match PatternMatch `json:"match"`
	As    PatternClass `json:"as"`
	// TypedOnly names a typed_only op of the manifest whose work a raw request this pattern matches does (an HTTP
	// match only): Classify refuses it as it refuses a request the op's routes match (Slack takes a Web API
	// method's arguments over GET too, so GET of the method a typed_only op POSTs).
	TypedOnly string `json:"typed_only,omitempty"`
}

// PatternMatch is what a pattern matches: one of HTTP (raw requests), GraphQL (raw GraphQL) and MCP (tool calls
// on the connector's remote MCP server, mcp.go).
type PatternMatch struct {
	HTTP    *HTTPMatch    `json:"http,omitempty"`
	GraphQL *GraphQLMatch `json:"graphql,omitempty"`
	MCP     *MCPMatch     `json:"mcp,omitempty"`
}

// count is the number of matches set; a pattern has exactly one.
func (m PatternMatch) count() int {
	n := 0
	for _, set := range []bool{m.HTTP != nil, m.GraphQL != nil, m.MCP != nil} {
		if set {
			n++
		}
	}
	return n
}

// HTTPMatch matches raw HTTP requests by method and path glob (ParsePathGlob), relative to the raw base.
type HTTPMatch struct {
	Methods []string `json:"methods"`
	Path    string   `json:"path"`
}

// GraphQLMatch matches raw GraphQL requests by operation type and, when set, root fields: every root field must
// match one of Roots (NameGlobMatch), so a document with one unmatched root is not this pattern.
type GraphQLMatch struct {
	Type  string   `json:"type"`
	Roots []string `json:"roots,omitempty"`
}

// PatternClass is a pattern's class: the op fields it stands for. In JSON it is a short class (read, write,
// outward, high_risk) or an object {kind, risk, effects}.
type PatternClass struct {
	Kind    string   `json:"kind"`
	Risk    int      `json:"risk"`
	Effects []string `json:"effects,omitempty"`
}

// Short classes (31: `as` is read, write, outward or high_risk, or the op fields they stand for).
var shortClasses = map[string]PatternClass{
	CategoryRead:     {Kind: KindRead, Risk: 1},
	CategoryWrite:    {Kind: KindWrite, Risk: 2},
	CategoryOutward:  {Kind: KindWrite, Risk: 3, Effects: []string{EffectOutward}},
	CategoryHighRisk: {Kind: KindWrite, Risk: 4, Effects: []string{EffectIrreversible}},
}

// ParsePatternClass returns the class a short name stands for; the zero class for an unknown name.
func ParsePatternClass(name string) PatternClass {
	c := shortClasses[name]
	c.Effects = slices.Clone(c.Effects)
	return c
}

// Categories returns the class's categories (OpCategories).
func (c PatternClass) Categories() []string { return OpCategories(c.Kind, c.Risk, c.Effects) }

// UnmarshalJSON reads a short class or the object form, strictly.
func (c *PatternClass) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err == nil {
		if _, ok := shortClasses[name]; !ok {
			return fmt.Errorf("manifest: unknown class %q", name)
		}
		*c = ParsePatternClass(name)
		return nil
	}
	type plain PatternClass
	var p plain
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("manifest: class: %w", err)
	}
	if p.Kind != KindRead && p.Kind != KindWrite {
		return fmt.Errorf("manifest: class kind %q", p.Kind)
	}
	*c = PatternClass(p)
	return nil
}

// Check reports what is wrong with a class: a kind, a risk in 1..4, known effects; a read has risk 1 and no effects.
func (c PatternClass) Check() error {
	switch {
	case c.Kind != KindRead && c.Kind != KindWrite:
		return errors.New("kind is read or write")
	case c.Risk < 1 || c.Risk > 4:
		return errors.New("risk is 1 to 4")
	case c.Kind == KindRead && (c.Risk != 1 || len(c.Effects) > 0):
		return errors.New("a read has risk 1 and no effects")
	}
	for _, e := range c.Effects {
		if !slices.Contains(knownEffects, e) {
			return fmt.Errorf("unknown effect %q", e)
		}
	}
	return nil
}

// PathGlob is a compiled pattern path: literal segments, "*" (one non-empty segment) and "**" (any number of
// segments, at most once).
type PathGlob struct {
	segs []string
}

// ParsePathGlob compiles a path glob such as "/v1/search/**" or "/repos/*/*/labels". Literal segments follow
// netguard.CheckPath; "*" and "**" are whole segments.
func ParsePathGlob(s string) (PathGlob, error) {
	if !strings.HasPrefix(s, "/") {
		return PathGlob{}, fmt.Errorf("manifest: path glob %q is not absolute", s)
	}
	segs := strings.Split(s[1:], "/")
	sample := make([]string, len(segs))
	double := false
	for i, seg := range segs {
		switch {
		case seg == "**":
			if double {
				return PathGlob{}, fmt.Errorf("manifest: path glob %q: ** at most once", s)
			}
			double = true
			sample[i] = "x"
		case seg == "*":
			sample[i] = "x"
		case strings.Contains(seg, "*"):
			return PathGlob{}, fmt.Errorf("manifest: path glob %q: * and ** are whole segments", s)
		default:
			sample[i] = seg
		}
	}
	if err := netguard.CheckPath("/" + strings.Join(sample, "/")); err != nil {
		return PathGlob{}, fmt.Errorf("manifest: path glob %q: %w", s, err)
	}
	return PathGlob{segs: segs}, nil
}

// Match reports whether a path (which passed netguard.CheckPath) matches, exactly.
func (g PathGlob) Match(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	return matchSegs(g.segs, strings.Split(path[1:], "/"))
}

func matchSegs(glob, path []string) bool {
	for i, g := range glob {
		if g == "**" {
			rest := glob[i+1:]
			for j := i; j <= len(path); j++ {
				if matchSegs(rest, path[j:]) {
					return true
				}
			}
			return false
		}
		if i >= len(path) {
			return false
		}
		if g == "*" {
			if path[i] == "" {
				return false
			}
			continue
		}
		if g != path[i] {
			return false
		}
	}
	return len(glob) == len(path)
}

// literalPrefix is the glob's path up to its first wildcard ("/repos/" for "/repos/*/x").
func (g PathGlob) literalPrefix() string {
	var b strings.Builder
	for _, s := range g.segs {
		if s == "*" || s == "**" {
			b.WriteString("/")
			return b.String()
		}
		b.WriteString("/" + s)
	}
	return b.String()
}

// NameGlobMatch matches a GraphQL field name against a glob in which "*" stands for any run of characters.
func NameGlobMatch(glob, name string) bool {
	parts := strings.Split(glob, "*")
	if len(parts) == 1 {
		return glob == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}

// MatchHTTP reports whether the pattern matches a raw HTTP request (method, path relative to the raw base). A HEAD
// request matches a pattern naming GET, as it matches GET op routes: services answer HEAD with the GET handler.
func (p Pattern) MatchHTTP(method, path string) bool {
	g, ok := p.httpGlob(method)
	return ok && g.Match(path)
}

// MatchHTTPLoose is MatchHTTP with the spellings many services treat alike: letter case and a trailing "/". It may
// only make a class stricter (Router.looseWrite), never a read.
func (p Pattern) MatchHTTPLoose(method, path string) bool {
	g, ok := p.httpGlob(method)
	if !ok {
		return false
	}
	if trimmed := strings.TrimSuffix(path, "/"); trimmed != "" {
		path = trimmed
	}
	low := PathGlob{segs: make([]string, len(g.segs))}
	for i, s := range g.segs {
		low.segs[i] = strings.ToLower(s)
	}
	return low.Match(strings.ToLower(path)) || low.Match(strings.ToLower(path)+"/")
}

func (p Pattern) httpGlob(method string) (PathGlob, bool) {
	h := p.Match.HTTP
	if h == nil || !slices.Contains(h.Methods, method) && (method != "HEAD" || !slices.Contains(h.Methods, "GET")) {
		return PathGlob{}, false
	}
	g, err := ParsePathGlob(h.Path)
	return g, err == nil
}

// MatchGraphQL reports whether the pattern matches a GraphQL operation of type typ with the given root fields.
func (p Pattern) MatchGraphQL(typ string, roots []string) bool {
	g := p.Match.GraphQL
	if g == nil || g.Type != typ {
		return false
	}
	for _, r := range roots {
		if len(g.Roots) > 0 && !slices.ContainsFunc(g.Roots, func(glob string) bool { return NameGlobMatch(glob, r) }) {
			return false
		}
	}
	return true
}

// PatternClassOf returns the classification a matched pattern gives.
func PatternClassOf(p Pattern) Class {
	c := Class{Kind: p.As.Kind, Risk: p.As.Risk, Known: true, By: ByPattern, Ops: []string{p.ID}}
	if p.Match.HTTP != nil {
		c.Template = p.Match.HTTP.Path
	}
	c.addEffects(p.As.Effects)
	return c
}

// CheckPattern checks one pattern against the manifest it belongs to (or, for an owner's pattern, the manifest
// of the connection it is written for). It returns the problems as path-relative messages.
func CheckPattern(m *Manifest, p Pattern) []string {
	var out []string
	if p.Match.count() != 1 {
		out = append(out, "match: exactly one of http, graphql and mcp")
	}
	if p.Match.MCP != nil {
		out = append(out, checkMCPMatch(m, p.Match.MCP)...)
	}
	if h := p.Match.HTTP; h != nil {
		switch {
		case m.Raw == nil:
			out = append(out, "match.http: the connector has no raw tier")
		case len(h.Methods) == 0:
			out = append(out, "match.http.methods: name at least one method")
		}
		for _, meth := range h.Methods {
			if !slices.Contains(Methods, meth) {
				out = append(out, fmt.Sprintf("match.http.methods: %q is not a method raw requests may use", meth))
			}
		}
		g, err := ParsePathGlob(h.Path)
		if err != nil {
			out = append(out, "match.http.path: "+err.Error())
		} else if m.Raw != nil && !slices.ContainsFunc(m.Raw.AllPrefixes(), func(pre string) bool {
			lp := g.literalPrefix()
			return RawPrefixHolds(pre, lp) || RawPrefixHolds(pre, strings.TrimSuffix(lp, "/"))
		}) {
			out = append(out, "match.http.path: outside the raw prefixes")
		}
	}
	if g := p.Match.GraphQL; g != nil {
		if m.GraphQL == nil {
			out = append(out, "match.graphql: the connector has no GraphQL tier")
		}
		if g.Type != GraphQLQuery && g.Type != GraphQLMutation {
			out = append(out, "match.graphql.type: query or mutation")
		}
		for _, r := range g.Roots {
			if r == "" || strings.Trim(r, "*") == "" && r != "*" || !validGraphQLGlob(r) {
				out = append(out, fmt.Sprintf("match.graphql.roots: %q is not a field name glob", r))
			}
		}
	}
	if err := p.As.Check(); err != nil {
		out = append(out, "as: "+err.Error())
	}
	return out
}

func validGraphQLGlob(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '*' && c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// PinnedQuery is a GraphQL query document the manifest pins (31 The broker classifies too): the broker runs a raw
// GraphQL request whose body is this document as that read (its id names the call), whatever the document names:
// the manifest's author vouches that the document is a query; the gateway checks it parses as one. Other queries
// are reads at the broker when QueryOnly says so.
type PinnedQuery struct {
	ID       string `json:"id"`
	Document string `json:"document"` // DocumentHash of the query text
}

// PinnedQuery returns the pinned query a raw GraphQL request carries (the shape CheckDocument requires and one of
// graphql.queries), if any.
func (m *Manifest) PinnedQuery(contentType, contentEncoding, rawQuery string, body []byte) (PinnedQuery, bool) {
	if m.GraphQL == nil || len(m.GraphQL.Queries) == 0 {
		return PinnedQuery{}, false
	}
	docs := make([]string, len(m.GraphQL.Queries))
	for i, q := range m.GraphQL.Queries {
		docs[i] = q.Document
	}
	h, err := checkDocument(docs, contentType, contentEncoding, rawQuery, body)
	if err != nil {
		return PinnedQuery{}, false
	}
	i := slices.IndexFunc(m.GraphQL.Queries, func(q PinnedQuery) bool { return q.Document == h })
	return m.GraphQL.Queries[i], true
}

// lintPatterns checks patterns, classify and graphql.queries (31).
func (l *linter) patterns() {
	m := l.m
	ops := map[string]bool{}
	for _, op := range m.Ops {
		ops[op.ID] = true
	}
	seen := map[string]bool{}
	for i, p := range m.Patterns {
		path := fmt.Sprintf("patterns[%d]", i)
		switch {
		case !brokerlocal.ValidOpID(p.ID) || !strings.HasPrefix(p.ID, m.ID+"."):
			l.add(path+".id", "pattern_id", "a pattern id is an op id prefixed with the connector id")
		case seen[p.ID] || ops[p.ID]:
			l.add(path+".id", "pattern_id", "%q is already an op or pattern id", p.ID)
		}
		seen[p.ID] = true
		if p.TypedOnly != "" {
			i := slices.IndexFunc(m.Ops, func(o Op) bool { return o.ID == p.TypedOnly })
			if i < 0 || !m.Ops[i].TypedOnly || p.Match.HTTP == nil {
				l.add(path+".typed_only", "pattern_typed_only", "typed_only %q names no typed_only op of this connector, or the pattern matches no raw HTTP request", p.TypedOnly)
			}
		}
		for _, msg := range CheckPattern(&m, p) {
			code := "pattern_match"
			if strings.HasPrefix(msg, "as:") {
				code = "pattern_class"
			}
			l.add(path, code, "%s", msg)
		}
	}
	if m.GraphQL == nil {
		return
	}
	docs := map[string]bool{}
	for i, q := range m.GraphQL.Queries {
		path := fmt.Sprintf("graphql.queries[%d]", i)
		switch {
		case !brokerlocal.ValidOpID(q.ID) || !strings.HasPrefix(q.ID, m.ID+"."):
			l.add(path+".id", "graphql_queries", "a pinned query's id is an op id prefixed with the connector id")
		case seen[q.ID] || ops[q.ID]:
			l.add(path+".id", "graphql_queries", "%q is already an op, pattern or query id", q.ID)
		}
		seen[q.ID] = true
		if !validDocumentHash(q.Document) {
			l.add(path+".document", "graphql_queries", "a document is sha256: and 64 lower-case hex digits")
		}
		if docs[q.Document] {
			l.add(path+".document", "graphql_queries", "the document is pinned twice")
		}
		docs[q.Document] = true
	}
}
