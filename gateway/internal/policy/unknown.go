package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// Requests kelso doesn't recognise (31 Unknown requests): a raw request or tool call that no op, pattern or pinned
// document classified. Only this setting reaches it, never a category's allow; an unknown write is in every write
// category and, unless the setting is allow, never runs without a person (the floor).
const (
	UnknownDeny     = "deny"      // refused (the default)
	UnknownReads    = "reads"     // unknown reads follow the read category; unknown writes are refused
	UnknownReadsAsk = "reads_ask" // as reads, and unknown writes ask (never less than ask)
	UnknownAllow    = "allow"     // unknown reads and writes follow the categories, like known ones
)

// unknownLooseness orders the settings from the strictest.
func unknownLooseness(v string) int {
	switch v {
	case UnknownReads:
		return 1
	case UnknownReadsAsk:
		return 2
	case UnknownAllow:
		return 3
	}
	return 0
}

func checkUnknown(path, v string) error {
	switch v {
	case UnknownDeny, UnknownReads, UnknownReadsAsk, UnknownAllow:
		return nil
	}
	return perr(path, "must be deny, reads, reads_ask or allow")
}

// unknown returns the unknown-requests setting on connection label: the service's, else the workspace's, else deny.
func (p *Permissions) unknown(label string) string {
	v := p.Unknown
	if s, ok := p.Services[label]; ok && s.Unknown != "" {
		v = s.Unknown
	}
	if v == "" {
		return UnknownDeny
	}
	return v
}

// maxPatterns bounds the patterns of one service.
const maxPatterns = 200

// Pattern is an owner's pattern for one service (31 Ops, patterns, defaults): requests it matches are an action
// with its class, which the categories and per-action overrides reach. Until API definitions exist at the broker the
// broker doesn't know it, so it may not make a request looser than the broker's own class: a read class only for GET
// and HEAD, or GraphQL queries.
type Pattern struct {
	ID    string                `yaml:"id" json:"id"`
	Label string                `yaml:"label" json:"label,omitempty"`
	Match manifest.PatternMatch `yaml:"match" json:"match"`
	As    PatternClass          `yaml:"as" json:"as"`
}

// PatternClass is a pattern's class: a short class (read, write, outward, high_risk) or {kind, risk, effects}.
type PatternClass manifest.PatternClass

// UnmarshalYAML accepts the short and the mapping form.
func (c *PatternClass) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		pc := manifest.ParsePatternClass(n.Value)
		if pc.Kind == "" {
			return fmt.Errorf("unknown class %q (read, write, outward or high_risk)", n.Value)
		}
		*c = PatternClass(pc)
		return nil
	}
	var p struct {
		Kind    string   `yaml:"kind"`
		Risk    int      `yaml:"risk"`
		Effects []string `yaml:"effects"`
	}
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*c = PatternClass{Kind: p.Kind, Risk: p.Risk, Effects: p.Effects}
	return nil
}

// UnmarshalJSON reads a stored class (the object form, or a short class).
func (c *PatternClass) UnmarshalJSON(b []byte) error {
	var pc manifest.PatternClass
	if err := json.Unmarshal(b, &pc); err != nil {
		return err
	}
	*c = PatternClass(pc)
	return nil
}

// Manifest returns the pattern as a manifest pattern.
func (p Pattern) Manifest() manifest.Pattern {
	return manifest.Pattern{ID: p.ID, Match: p.Match, As: manifest.PatternClass(p.As)}
}

// checkPatterns checks a service's patterns: ids unique, one match, a valid class, and no class looser than the
// broker's own (see Pattern).
func checkPatterns(path string, ps []Pattern) error {
	if len(ps) > maxPatterns {
		return perr(path, "more than %d patterns", maxPatterns)
	}
	seen := map[string]bool{}
	for i, p := range ps {
		pp := fmt.Sprintf("%s[%d]", path, i)
		if !opIDRe.MatchString(p.ID) || seen[p.ID] {
			return perr(pp+".id", "an op-like id, unique in the service")
		}
		seen[p.ID] = true
		if len(p.Label) > 200 {
			return perr(pp+".label", "at most 200 characters")
		}
		m := p.Match
		n := 0
		for _, set := range []bool{m.HTTP != nil, m.GraphQL != nil, m.MCP != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return perr(pp+".match", "exactly one of http, graphql and mcp")
		}
		if t := m.MCP; t != nil {
			if len(t.Tools) == 0 {
				return perr(pp+".match.mcp.tool", "name at least one tool")
			}
			for _, g := range t.Tools {
				if !manifest.ValidToolGlob(g) {
					return perr(pp+".match.mcp.tool", "%q is not a tool name glob", g)
				}
			}
		}
		if h := m.HTTP; h != nil {
			if len(h.Methods) == 0 {
				return perr(pp+".match.http.methods", "name at least one method")
			}
			for _, meth := range h.Methods {
				if !slices.Contains(manifest.Methods, meth) {
					return perr(pp+".match.http.methods", "one of %v", manifest.Methods)
				}
			}
			if _, err := manifest.ParsePathGlob(h.Path); err != nil {
				return perr(pp+".match.http.path", "%v", err)
			}
		}
		if g := m.GraphQL; g != nil && g.Type != manifest.GraphQLQuery && g.Type != manifest.GraphQLMutation {
			return perr(pp+".match.graphql.type", "query or mutation")
		}
		if err := manifest.PatternClass(p.As).Check(); err != nil {
			return perr(pp+".as", "%v", err)
		}
		if p.As.Kind == manifest.KindRead && !readByDefault(m) {
			return perr(pp+".as", "a read class here is looser than the broker's own classification; it needs an "+
				"API definition the broker accepts, which isn't supported yet")
		}
	}
	return nil
}

// maxPins bounds the pinned tools of one service: a policy document stays small enough to review and hash.
const maxPins = 1000

// checkPins checks a service's pinned tools: tool names and definition hashes.
func checkPins(path string, pins map[string]string) error {
	if len(pins) > maxPins {
		return perr(path, "more than %d tools", maxPins)
	}
	for name, h := range pins {
		if !manifest.ValidToolAddress(name) {
			return perr(path, "%q is not a tool name", name)
		}
		if _, ok := manifest.ParseToolHash(h); !ok {
			return perr(path+"."+name, "a tool definition hash (sha256:<64 hex digits>)")
		}
	}
	return nil
}

// AnyToolDefinition reports whether a tool of a connection runs on the definition its server has now, pinned or not
// (tool_definitions: any).
func (p *Policy) AnyToolDefinition(con core.ConnectionRef) bool {
	return p.perms != nil && p.perms.toolDefinitions(entryKey(con)) == ToolDefinitionsAny
}

// Pins returns the vendor MCP tools pinned for a connection: tool name to the reviewed definition hash.
func (p *Policy) Pins(con core.ConnectionRef) map[string][]byte {
	if p.perms == nil {
		return nil
	}
	s, ok := p.perms.Services[entryKey(con)]
	if !ok || len(s.Tools) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(s.Tools))
	for name, h := range s.Tools {
		if b, ok := manifest.ParseToolHash(h); ok {
			out[name] = b
		}
	}
	return out
}

// readByDefault reports whether every request a match can take is a read by the protocol default: GET and HEAD
// (a connector with classify.get_reads false still treats them as writes, and then the pattern simply doesn't
// apply), or GraphQL queries.
func readByDefault(m manifest.PatternMatch) bool {
	if h := m.HTTP; h != nil {
		return !slices.ContainsFunc(h.Methods, func(x string) bool { return x != "GET" && x != "HEAD" })
	}
	return m.GraphQL != nil && m.GraphQL.Type == manifest.GraphQLQuery
}

// Patterns returns the owner's patterns of a connection, in order.
func (p *Policy) Patterns(con core.ConnectionRef) []manifest.Pattern {
	if p.perms == nil {
		return nil
	}
	s, ok := p.perms.Services[entryKey(con)]
	if !ok {
		return nil
	}
	out := make([]manifest.Pattern, len(s.Patterns))
	for i, pt := range s.Patterns {
		out[i] = pt.Manifest()
	}
	return out
}

// namesOps reports whether r asks or refuses for actions it names that may change something: what a request kelso doesn't
// recognise could be without r seeing it. A rule on op.known says itself what it is about, and a kept rule without an op
// matcher sees unknown requests (kept.go, whenCategory).
func (r *Rule) namesOps() bool {
	if r.Outcome == core.OutcomeAllow {
		return false
	}
	if t := r.Match.Tier; len(t) > 0 && !slices.ContainsFunc(t, func(t string) bool { return t != string(core.TierOp) }) {
		return false // an unknown request is no typed call
	}
	if o := r.Match.Op; o != nil {
		return o.Known == nil && (len(o.Kind) == 0 || slices.ContainsFunc(o.Kind, func(k string) bool { return k != manifest.KindRead }))
	}
	return whenOnOps.MatchString(r.When) && !strings.Contains(r.When, "op.known") && !strings.HasPrefix(r.ID, ownerPrefix+keptPrefix)
}

var whenOnOps = regexp.MustCompile(`\bop\s*[.\[]`)

// exceptionKept is the kept rule that sets aside r, an exception (allowsUnknown) the workspace made after its owner's
// connection asked. It has r's matchers and matches no call.
func exceptionKept(r Rule) Rule {
	when := "false"
	if r.When != "" && len(r.When)+len("false && ()") <= MaxWhenBytes {
		when = "false && (" + r.When + ")"
	}
	r.Match.Connection = nil
	return Rule{Match: r.Match, When: when, Outcome: core.OutcomeDeny}
}

// setsAside reports whether r, a rule of an owner's entry, is the one kept against the workspace's exception x.
func (r *Rule) setsAside(x *Rule) bool {
	if !strings.HasPrefix(strings.TrimPrefix(r.ID, ownerPrefix), keptPrefix+keptException) {
		return false
	}
	want := exceptionKept(*x)
	return r.When == want.When && sameJSONAny(r.Match, want.Match)
}

// allowsUnknown reports whether r is somebody's choice that requests kelso doesn't recognise run (op.known: false).
func (r *Rule) allowsUnknown() bool {
	return r.Outcome == core.OutcomeAllow && r.Match.Op != nil && r.Match.Op.Known != nil && !*r.Match.Op.Known
}

// mayBeStricter reports whether d, an unknown change that unknown: allow lets through, may be an action somebody set to ask
// or deny on this connection, by its own setting or a rule that names actions: sent as a raw request or in GraphQL it isn't
// recognised as that action. A matching rule that allows unknown requests outweighs this, on a personal connection only for
// what the same side set: the owner's for the owner's, the workspace's for the workspace's. One of the workspace's that came
// later than the question counts only once the owner takes it over (setsAside).
func (p *Policy) mayBeStricter(d *core.Descriptor, matched []*compiledRule) bool {
	owners := func(r *Rule) bool { return strings.HasPrefix(r.ID, ownerPrefix) }
	rules := p.workspace
	if cc := p.conns[entryKey(d.Connection)]; cc != nil {
		rules = slices.Concat(rules, cc.rules)
	}
	allowed := func(own bool) bool {
		return slices.ContainsFunc(matched, func(r *compiledRule) bool {
			return !r.generated && r.src.allowsUnknown() && owners(r.src) == own &&
				(own || !slices.ContainsFunc(rules, func(k *compiledRule) bool { return k.src.setsAside(r.src) }))
		})
	}
	if !allowed(false) && slices.ContainsFunc(slices.Collect(maps.Values(p.perms.Services[entryKey(d.Connection)].Ops)), OpPermission.strict) {
		return true
	}
	return slices.ContainsFunc(rules, func(r *compiledRule) bool {
		return r.src.namesOps() && r.mayReach(d) && !allowed(owners(r.src))
	})
}

func (o OpPermission) strict() bool { return o.Permission != core.OutcomeAllow }

// unknownRule is the decision of the unknown-requests setting on an unknown request: nil when the setting admits
// it (its categories then decide, and below allow the floor makes an unknown write ask), else a deny naming the setting.
func (p *Policy) unknownRule(d *core.Descriptor, norm normalised) *compiledRule {
	label := entryKey(d.Connection)
	v := UnknownDeny
	id := "permissions.unknown"
	if p.perms != nil {
		v = p.perms.unknown(label)
		if s, ok := p.perms.Services[label]; ok && s.Unknown != "" {
			id = "permissions.services." + label + ".unknown"
		}
	}
	var why string
	switch {
	case v == UnknownDeny:
		why = "permission settings: requests kelso doesn't recognise are forbidden"
	case norm.write && v == UnknownReads:
		why = "permission settings: changes kelso doesn't recognise are forbidden (unknown requests: allow reads)"
	default:
		return nil
	}
	return &compiledRule{id: id, src: &Rule{ID: id, Outcome: core.OutcomeDeny, Reason: why}, outcome: core.OutcomeDeny,
		restrictive: true, scope: label, generated: true, expires: DefaultExpires}
}

// unknownWideningReasons lists what next's unknown-requests settings and patterns let through that prev's did not:
// the setting moved toward allow, or the classification changed (classificationReasons).
func unknownWideningReasons(pp, np *Permissions, prev, next *Document, labels []string) []string {
	var out []string
	if unknownLooseness(np.unknown("")) > unknownLooseness(pp.unknown("")) {
		out = append(out, "permissions.unknown is looser")
	}
	for _, l := range labels {
		_, existed := prev.Connections[l]
		was := UnknownDeny
		if existed {
			was = pp.unknown(l)
		}
		if unknownLooseness(np.unknown(l)) > unknownLooseness(was) {
			own := pp.Services[l].Unknown != "" || np.Services[l].Unknown != ""
			out = append(out, fmt.Sprintf("permissions for %s: unknown requests are looser", l)+
				ownStep(own, was, np.unknown(l), pp.unknown(""), np.unknown(""), func(v string) int { return -unknownLooseness(v) }))
		}
		out = append(out, classificationReasons(pp, np, existed, l)...)
	}
	return out
}

// classificationReasons lists the patterns and pinned tools of connection l that next adds, changes or removes: each
// moves requests between the unknown-requests setting and the categories. existed: prev had an entry for l.
func classificationReasons(pp, np *Permissions, existed bool, l string) []string {
	var out []string
	old := map[string]string{}
	if existed {
		for i, pt := range pp.Services[l].Patterns {
			b, _ := json.Marshal(pt)
			old[pt.ID] = fmt.Sprint(i, string(b)) // the first match wins: a moved pattern may match more
		}
	}
	kept := map[string]bool{}
	for i, pt := range np.Services[l].Patterns {
		kept[pt.ID] = true
		if b, _ := json.Marshal(pt); old[pt.ID] != fmt.Sprint(i, string(b)) {
			out = append(out, fmt.Sprintf("permissions for %s: pattern %s classifies requests", l, pt.ID))
		}
	}
	// A tool pinned or pinned again makes calls of it known: its pattern's categories decide them now.
	// Sorted: the reasons are what the owner's step-up shows, in a stable order.
	for _, name := range slices.Sorted(maps.Keys(np.Services[l].Tools)) {
		if h := np.Services[l].Tools[name]; !existed || pp.Services[l].Tools[name] != h {
			out = append(out, fmt.Sprintf("permissions for %s: tool %s is pinned", l, name))
		}
	}
	// A removed write pattern hands its requests back to the protocol default: a GET it made a write becomes an
	// unknown read, and a write its category denied becomes an unknown write the setting may ask for. A removed
	// read pattern only makes its requests unknown.
	if existed {
		for _, pt := range pp.Services[l].Patterns {
			if !kept[pt.ID] && pt.As.Kind == manifest.KindWrite {
				out = append(out, fmt.Sprintf("permissions for %s: pattern %s no longer classifies requests", l, pt.ID))
			}
		}
	}
	return out
}
