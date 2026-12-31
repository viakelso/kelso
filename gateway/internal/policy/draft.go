package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Rule draft kinds: the common rules the admin's structured form writes (22 Screens: Policy).
const (
	// DraftAllowOp allows one exact op on the connection (an explicit op that no preset allows, most often).
	DraftAllowOp = "allow_op"
	// DraftReadOnly refuses the connection's writes.
	DraftReadOnly = "read_only"
	// DraftAskWrites asks before the connection's writes.
	DraftAskWrites = "ask_writes"
	// DraftTrustShared moves what the draft trusts for whole services beyond the active version to their shared
	// connections (ShareTrust); it names no connection and adds no rule.
	DraftTrustShared = "trust_shared"
)

// DraftKinds lists the draft kinds in a stable order.
var DraftKinds = []string{DraftAllowOp, DraftReadOnly, DraftAskWrites, DraftTrustShared}

// RuleDraft is a structured rule for one connection: what the form asks for. App, when set, narrows the rule to the
// calls made through that registered app (principal.app; an app id, never a name).
type RuleDraft struct {
	Connection string
	Kind       string
	Op         string // DraftAllowOp: the exact op id
	App        core.AppID
}

// DraftedRule is the source with the drafted rule added, and where it went.
type DraftedRule struct {
	Source string
	RuleID string
	Path   string // e.g. connections.github.rules[3]
	Line   int    // the rule's first line in Source
}

// AddRule adds a drafted rule to the end of the connection's rules in src and returns the new source, which parses
// (with opts) like any other. Comments and the order of keys are kept; the document is written back with two-space
// indentation, so other lines may change their layout but not their meaning. The rule is narrow: an allow names the
// op tier and the exact op id, and every rule names the app when one is given.
func AddRule(src []byte, d RuleDraft, opts ...Option) (out DraftedRule, err error) {
	defer func() {
		// The YAML library must not take the process down on hostile input (decodeDocument).
		if r := recover(); r != nil {
			out, err = DraftedRule{}, perr("", "invalid YAML")
		}
	}()
	doc, err := ParseDocument(src, opts...)
	if err != nil {
		return DraftedRule{}, err
	}
	cp, ok := doc.Connections[d.Connection]
	if !ok {
		return DraftedRule{}, perr("connections", "no entry for this connection; every connection gets one when it is created")
	}
	rule, err := draftRule(d, cp.Rules)
	if err != nil {
		return DraftedRule{}, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(src, &root); err != nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return DraftedRule{}, perr("", "invalid YAML")
	}
	if root.Content[0].Style&yaml.FlowStyle != 0 {
		// A generated version's source is its canonical JSON (EnsureConnection): write the draft as block YAML, which
		// an editor can read, rather than one long line.
		blockStyle(root.Content[0])
	}
	conns := mapValue(root.Content[0], "connections")
	entry := mapValue(conns, d.Connection)
	if entry == nil {
		return DraftedRule{}, perr("connections", "no entry for this connection")
	}
	// A shared node (an anchor another place aliases, an alias, or a merge key) would carry the rule to other
	// connections, or a new rules list would hide the merged one: such a draft is edited by hand.
	shared := perr("connections."+safeKey(d.Connection), "uses YAML anchors, aliases or merge keys (<<); add the rule in the editor")
	if sharedNode(conns) || sharedNode(entry) || hasMergeKey(entry) {
		return DraftedRule{}, shared
	}
	if r := mapValue(entry, "rules"); r != nil && sharedNode(r) {
		return DraftedRule{}, shared
	}
	if entry.Kind == yaml.ScalarNode && (entry.Tag == "!!null" || entry.Value == "") {
		*entry = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	if entry.Kind != yaml.MappingNode {
		return DraftedRule{}, perr("connections."+safeKey(d.Connection), "must be a mapping")
	}
	rules := mapValue(entry, "rules")
	if rules == nil {
		rules = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		entry.Content = append(entry.Content, scalar("rules"), rules)
	}
	if rules.Kind == yaml.ScalarNode && rules.Tag == "!!null" {
		*rules = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	}
	if rules.Kind != yaml.SequenceNode {
		return DraftedRule{}, perr("connections."+safeKey(d.Connection)+".rules", "must be a list")
	}
	rules.Style &^= yaml.FlowStyle
	rules.Content = append(rules.Content, ruleNode(rule))
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		return DraftedRule{}, perr("", "the document can't be written back")
	}
	if err := enc.Close(); err != nil {
		return DraftedRule{}, perr("", "the document can't be written back")
	}
	after, err := ParseDocument(b.Bytes(), opts...)
	if err != nil {
		return DraftedRule{}, err
	}
	if !onlyAdded(doc, after, d.Connection, rule.ID) {
		return DraftedRule{}, shared
	}
	path := fmt.Sprintf("connections.%s.rules[%d]", d.Connection, len(rules.Content)-1)
	return DraftedRule{Source: b.String(), RuleID: rule.ID, Path: path, Line: SourceLine(b.Bytes(), path)}, nil
}

// draftRule builds the rule of a draft, with an id unique among the connection's rules.
func draftRule(d RuleDraft, existing []Rule) (Rule, error) {
	if d.App != "" && ids.Check(ids.PrefixApp, string(d.App)) != nil {
		return Rule{}, perr("app", "must be an app id (app_…)")
	}
	r := Rule{Match: Match{}}
	var base string
	switch d.Kind {
	case DraftAllowOp:
		if d.Op == "" || len(d.Op) > maxStringBytes || strings.ContainsAny(d.Op, "*? \t\n") {
			return Rule{}, perr("op", "must be an exact op id")
		}
		r.Match.Tier = List{string(core.TierOp)}
		r.Match.Op = &OpMatch{ID: List{d.Op}}
		r.Outcome = core.OutcomeAllow
		base = "allow-" + d.Op
	case DraftReadOnly:
		r.Match.Op = &OpMatch{Kind: List{"write"}}
		r.Outcome = core.OutcomeDeny
		r.Reason = "read-only"
		base = "read-only"
	case DraftAskWrites:
		r.Match.Op = &OpMatch{Kind: List{"write"}}
		r.Outcome = core.OutcomeAsk
		base = "ask-writes"
	default:
		return Rule{}, perr("kind", "one of %s", strings.Join(DraftKinds, ", "))
	}
	if d.App != "" {
		r.Match.Principal = &PrincipalMatch{App: List{string(d.App)}}
		base += "-" + string(d.App)
	}
	r.ID = uniqueRuleID(base, existing)
	return r, nil
}

// uniqueRuleID shortens base to a valid rule id and adds -2, -3, … until no existing rule has it.
func uniqueRuleID(base string, existing []Rule) string {
	var b strings.Builder
	for _, c := range base {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b.WriteRune(c)
		default:
			b.WriteByte('-')
		}
	}
	base = strings.TrimLeft(b.String(), "._-")
	if base == "" {
		base = "rule"
	}
	taken := func(id string) bool {
		for _, r := range existing {
			if r.ID == id {
				return true
			}
		}
		return false
	}
	for n := 1; ; n++ {
		suffix := ""
		if n > 1 {
			suffix = "-" + strconv.Itoa(n)
		}
		id := base
		if len(id)+len(suffix) > 64 {
			id = id[:64-len(suffix)]
		}
		id += suffix
		if !taken(id) {
			return id
		}
	}
}

func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

func flowList(vs ...string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, v := range vs {
		n.Content = append(n.Content, scalar(v))
	}
	return n
}

func mapping(flow bool, kv ...*yaml.Node) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: kv}
	if flow {
		n.Style = yaml.FlowStyle
	}
	return n
}

// ruleNode writes a drafted rule: block mappings for the rule and its match, flow ones below.
func ruleNode(r Rule) *yaml.Node {
	match := mapping(false)
	if len(r.Match.Tier) > 0 {
		match.Content = append(match.Content, scalar("tier"), flowList(r.Match.Tier...))
	}
	if op := r.Match.Op; op != nil {
		m := mapping(true)
		if len(op.ID) > 0 {
			m.Content = append(m.Content, scalar("id"), flowList(op.ID...))
		}
		if len(op.Kind) > 0 {
			m.Content = append(m.Content, scalar("kind"), flowList(op.Kind...))
		}
		match.Content = append(match.Content, scalar("op"), m)
	}
	if p := r.Match.Principal; p != nil {
		match.Content = append(match.Content, scalar("principal"), mapping(true, scalar("app"), flowList(p.App...)))
	}
	n := mapping(false, scalar("id"), scalar(r.ID), scalar("match"), match, scalar("outcome"), scalar(string(r.Outcome)))
	if r.Reason != "" {
		n.Content = append(n.Content, scalar("reason"), scalar(r.Reason))
	}
	return n
}

// blockStyle clears the styles of a node tree, so the encoder writes it as block YAML with plain scalars where they
// are safe (it quotes the others itself).
func blockStyle(n *yaml.Node) {
	n.Style = 0
	for _, c := range n.Content {
		blockStyle(c)
	}
}

// mapValue returns the value node of key in a mapping node, or nil.
// sharedNode reports whether n is an alias or carries an anchor (so an alias elsewhere may name it).
func sharedNode(n *yaml.Node) bool {
	return n != nil && (n.Kind == yaml.AliasNode || n.Anchor != "")
}

// hasMergeKey reports whether the mapping n merges another one in (<<).
func hasMergeKey(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i]; k.Value == "<<" || k.Tag == "!!merge" {
			return true
		}
	}
	return false
}

// onlyAdded reports whether after is before with one rule, id, appended to the connection's rules and nothing else
// changed: the draft's guarantee, checked on the parsed documents whatever the YAML did.
func onlyAdded(before, after *Document, label, id string) bool {
	rules := after.Connections[label].Rules
	if len(rules) == 0 || rules[len(rules)-1].ID != id {
		return false
	}
	got := *after
	got.Connections = maps.Clone(after.Connections)
	cp := got.Connections[label]
	cp.Rules = rules[:len(rules)-1]
	got.Connections[label] = cp
	a, err1 := json.Marshal(before)
	b, err2 := json.Marshal(&got)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
