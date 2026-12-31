package policy

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// OnShared is who s trusts on the connector's shared connections: everybody it lists, under shared too.
func (s TrustSpec) OnShared() TrustSpec {
	if s.Shared == nil {
		return s
	}
	more := *s.Shared
	s.Shared = nil
	return s.plus(more)
}

func (s TrustSpec) plus(o TrustSpec) TrustSpec {
	join := func(a, b List) List {
		out := append(slices.Clone(a), b...)
		slices.Sort(out)
		return slices.Compact(out)
	}
	return TrustSpec{Domains: join(s.Domains, o.Domains), Authors: join(s.Authors, o.Authors), Orgs: join(s.Orgs, o.Orgs),
		Collaborators: s.Collaborators || o.Collaborators, OwnChats: s.OwnChats || o.OwnChats}
}

// minus is what s trusts and o doesn't.
func (s TrustSpec) minus(o TrustSpec) TrustSpec {
	left := func(a, b List) List {
		return slices.DeleteFunc(slices.Clone(a), func(x string) bool { return slices.Contains(b, x) })
	}
	return TrustSpec{Domains: left(s.Domains, o.Domains), Authors: left(s.Authors, o.Authors), Orgs: left(s.Orgs, o.Orgs),
		Collaborators: s.Collaborators && !o.Collaborators, OwnChats: s.OwnChats && !o.OwnChats}
}

func (s TrustSpec) isEmpty() bool {
	return len(s.Domains)+len(s.Authors)+len(s.Orgs) == 0 && !s.Collaborators && !s.OwnChats && s.Shared == nil
}

// newTrust is what next trusts for each connector beyond prev, on every connection: what the ready form for the shared
// ones moves under shared.
func newTrust(prev, next *Document) map[string]TrustSpec {
	out := map[string]TrustSpec{}
	if next == nil || next.Trust == nil {
		return out
	}
	for k, n := range next.Trust.Connectors {
		var o TrustSpec
		if prev != nil && prev.Trust != nil {
			o = prev.Trust.Connectors[k]
		}
		if d := n.minus(o); !d.isEmpty() {
			out[k] = d
		}
	}
	return out
}

// onlyConnectorTrust reports whether the ready form cures all of a refusal's lines (personalLine).
func onlyConnectorTrust(lines []string) bool {
	return len(lines) > 0 && !slices.ContainsFunc(lines, func(l string) bool { return !strings.Contains(l, ": trust.connectors.") })
}

// refusedDetail says why a version can't be activated because of other people's personal connections (effectOnOthers),
// and what to do instead: the ready form when more is trusted for a whole service.
func refusedDetail(lines []string, more map[string]TrustSpec) string {
	d := "only the owner of a personal connection may loosen this for it: " + strings.Join(lines, "; ") + "."
	if !onlyConnectorTrust(lines) {
		return d + " Leave these connections out of the change, or let their owner make it"
	}
	form := map[string]any{}
	for k, s := range more {
		form[k] = map[string]any{"shared": s}
	}
	b, err := json.Marshal(map[string]any{"trust": map[string]any{"connectors": form}})
	if err != nil {
		return d
	}
	return d + " To trust them on the shared connections only, write it as " + string(b) + ", or let kelso do it: " +
		"kelso policy apply --trust-shared"
}

// ShareTrust moves what src trusts for whole services beyond prev under shared, so it holds for their shared
// connections and no personal one. It returns src unchanged when there is nothing to move. As in AddRule, comments and
// the order of keys are kept.
func ShareTrust(src []byte, prev *Document, opts ...Option) (out DraftedRule, err error) {
	defer func() {
		if r := recover(); r != nil { // hostile YAML (decodeDocument)
			out, err = DraftedRule{}, perr("", "invalid YAML")
		}
	}()
	doc, err := ParseDocument(src, opts...)
	if err != nil {
		return DraftedRule{}, err
	}
	more := newTrust(prev, doc)
	if len(more) == 0 {
		return DraftedRule{Source: string(src)}, nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(src, &root); err != nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return DraftedRule{}, perr("", "invalid YAML")
	}
	if root.Content[0].Style&yaml.FlowStyle != 0 {
		blockStyle(root.Content[0])
	}
	byHand := perr("trust.connectors", "uses YAML anchors, aliases or merge keys (<<); write shared in the editor")
	conns := mapValue(mapValue(root.Content[0], "trust"), "connectors")
	if conns == nil || sharedNode(conns) || hasMergeKey(conns) {
		return DraftedRule{}, byHand
	}
	names := slices.Sorted(maps.Keys(more))
	for _, k := range names {
		n := mapValue(conns, k)
		if n == nil || n.Kind != yaml.MappingNode || sharedNode(n) || hasMergeKey(n) {
			return DraftedRule{}, byHand
		}
		moveTrust(n, more[k])
	}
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
	// Nothing else changed, whatever the YAML did: the shared connections trust the same as before the move.
	if len(newTrust(prev, after)) > 0 || !sameButTrust(doc, after) {
		return DraftedRule{}, byHand
	}
	path := "trust.connectors." + names[0] + ".shared"
	return DraftedRule{Source: b.String(), RuleID: path, Path: path, Line: SourceLine(b.Bytes(), path)}, nil
}

// moveTrust moves more from the connector's mapping n to its shared one.
func moveTrust(n *yaml.Node, more TrustSpec) {
	shared := mapValue(n, "shared")
	if shared == nil || shared.Kind != yaml.MappingNode {
		shared = mapping(false)
		n.Content = append(n.Content, scalar("shared"), shared)
	}
	for _, f := range []struct {
		key string
		l   List
	}{{"domains", more.Domains}, {"authors", more.Authors}, {"orgs", more.Orgs}} {
		if len(f.l) == 0 {
			continue
		}
		dropped := func(v *yaml.Node) bool {
			return slices.ContainsFunc(f.l, func(x string) bool { return strings.EqualFold(x, v.Value) })
		}
		if from := mapValue(n, f.key); from != nil && from.Kind == yaml.SequenceNode {
			if from.Content = slices.DeleteFunc(from.Content, dropped); len(from.Content) == 0 {
				dropKey(n, f.key)
			}
		} else {
			dropKey(n, f.key) // a single value
		}
		to := mapValue(shared, f.key)
		if to == nil {
			to = flowList()
			shared.Content = append(shared.Content, scalar(f.key), to)
		} else if to.Kind == yaml.ScalarNode {
			*to = *flowList(to.Value)
		}
		for _, v := range f.l {
			to.Content = append(to.Content, scalar(v))
		}
	}
	for key, on := range map[string]bool{"collaborators": more.Collaborators, "own_chats": more.OwnChats} {
		if on {
			dropKey(n, key)
			dropKey(shared, key)
			shared.Content = append(shared.Content, scalar(key), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		}
	}
}

func dropKey(n *yaml.Node, key string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			n.Content = slices.Delete(n.Content, i, i+2)
			return
		}
	}
}

// sameButTrust reports whether a and b differ in nothing but what trust.connectors puts under shared.
func sameButTrust(a, b *Document) bool {
	flat := func(d *Document) *Document {
		c := *d
		if d.Trust != nil {
			t := Trust{Connections: d.Trust.Connections, Connectors: map[string]TrustSpec{}}
			for k, s := range d.Trust.Connectors {
				t.Connectors[k] = s.OnShared().plus(TrustSpec{})
			}
			c.Trust = &t
		}
		return &c
	}
	return sameJSONAny(flat(a), flat(b))
}
