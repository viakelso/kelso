package policy

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A person writes a policy document with the names of connections; a stored one holds their ids, so that a name can move to
// another connection without moving a right. ResolveNames and WithNames replace the names at their own tokens and leave
// every other byte of the source as written: comments, order and quotes.

// ConnectionName is a connection as a document may name it: by its id, its label, or <connector>@<label>.
type ConnectionName struct {
	ID        core.ConnectionID
	Label     string
	Connector string
	Removed   bool
}

// errNameShared refuses what a replacement could change elsewhere: one anchored value can be a connection's name in one
// place and something else in another.
const errNameShared = "names connections, so it can't use YAML anchors, aliases or merge keys (<<); write it out"

// ResolveNames returns src with every connection named by its id. With errors, one for each name that isn't exactly one
// connection, the source isn't usable.
func ResolveNames(src []byte, cons []ConnectionName) ([]byte, []*ParseError) {
	out, _, errs := resolveNames(src, cons)
	return out, errs
}

// resolveNames is ResolveNames, and what it replaced.
func resolveNames(src []byte, cons []ConnectionName) ([]byte, []nameCut, []*ParseError) {
	return rewriteNames(src, "label", "id", func(name string) (string, string) { return resolveName(name, cons) })
}

// resolveName is the id of the one connection that name, an id or a name, refers to; or the problem with it.
func resolveName(name string, cons []ConnectionName) (id, problem string) {
	connector, label, qualified := strings.Cut(name, "@")
	if !qualified {
		connector, label = "", name
	}
	var live, removed []string
	for _, c := range cons {
		switch {
		case string(c.ID) == name:
			return name, ""
		case c.Label != label || qualified && c.Connector != connector:
		case c.Removed:
			removed = append(removed, string(c.ID))
		default:
			live = append(live, string(c.ID))
		}
	}
	// A removed connection's own settings may stay in a document kept as a file; a connection in use comes first.
	if len(live) == 0 {
		live = removed
	}
	switch len(live) {
	case 0:
		return "", "no connection has this name or id. Connections come first: create it, or propose a change set that " +
			"creates the connection and sets its rules"
	case 1:
		return live[0], ""
	}
	slices.Sort(live)
	return "", "more than one connection has this name; use the id: " + strings.Join(live, ", ")
}

// ShownName is how a connection is written where a person reads it.
func (c ConnectionName) ShownName() string { return c.Connector + "@" + c.Label }

var connectionIDRe = regexp.MustCompile(`con_[a-z2-7]{26}`)

// showNames writes the connections of text by their names. An id that is no connection's stays.
func showNames(text string, cons []ConnectionName) string {
	return replaceIDs(text, cons, ConnectionName.ShownName)
}

func replaceIDs(text string, cons []ConnectionName, name func(ConnectionName) string) string {
	return connectionIDRe.ReplaceAllStringFunc(text, func(id string) string {
		for _, c := range cons {
			if string(c.ID) == id {
				return name(c)
			}
		}
		return id
	})
}

var brokerGroupIDRe = regexp.MustCompile(`bgr_[a-z2-7]{26}`)

// showGroups writes the broker groups of lines by their names, for a caller who may read those.
func (s *Store) showGroups(ctx context.Context, wsp core.WorkspaceID, lines []string) []string {
	if !slices.ContainsFunc(lines, brokerGroupIDRe.MatchString) {
		return lines
	}
	if p, ok := core.PrincipalFrom(ctx); ok && !p.HasScope(core.ScopeAdminBrokers) && !p.HasScope(core.ScopeAdminPropose) &&
		!p.HasScope(core.ScopeAdminConnections) && !p.HasScope(core.ScopeAdminPersonalConnections) {
		return lines
	}
	names := map[string]string{}
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		gs, err := q.BrokerGroupList(ctx, string(wsp))
		for _, g := range gs {
			names[g.ID] = g.Name
		}
		return err
	}); err != nil {
		return lines
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = brokerGroupIDRe.ReplaceAllStringFunc(l, func(id string) string { return cmp.Or(names[id], id) })
	}
	return out
}

// ShowNames is lines with the connections' and the broker groups' present names instead of their ids, for a person to read. What is stored or
// compared keeps the ids: a name may lead to another connection by then. The id of a connection whose name the caller may
// not learn stays; without the names (the database doesn't answer) all do.
func (s *Store) ShowNames(ctx context.Context, wsp core.WorkspaceID, lines []string) []string {
	lines = s.showGroups(ctx, wsp, lines)
	var in []string
	for _, l := range lines {
		in = append(in, connectionIDRe.FindAllString(l, -1)...)
	}
	if len(in) == 0 {
		return lines
	}
	cons, err := s.connectionNames(ctx, wsp, in...)
	if err != nil {
		return lines
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = showNames(l, cons)
	}
	return out
}

// SourceWithNames is source with the connections' present names (WithNames).
func (s *Store) SourceWithNames(ctx context.Context, wsp core.WorkspaceID, source string) (string, error) {
	cons, err := s.connectionNames(ctx, wsp)
	if err != nil {
		return "", err
	}
	out, errs := WithNames([]byte(source), cons)
	if len(errs) > 0 {
		return "", invalid(NamesError(errs))
	}
	return string(out), nil
}

// notConnectionID refuses a name in a document that must hold ids: one that ResolveNames didn't reach, as behind a merge
// key, would otherwise be a rule that matches nothing.
const notConnectionID = "must be a connection's id; a name works only where it is written out, without YAML merge keys (<<)"

// NamesError is what ResolveNames found, as one error: its place is the first one's, its message names them all.
func NamesError(errs []*ParseError) error {
	if len(errs) == 0 {
		return nil
	}
	const most = 20
	first := *errs[0]
	for i, e := range errs[1:] {
		if i == most {
			first.Msg += fmt.Sprintf("; and %d more", len(errs)-1-most)
			break
		}
		first.Msg += "; " + e.Error()
	}
	return &first
}

// connectionNames are the workspace's connections, or those of them in only, as a document may name them, with those that
// the change set of ctx is to create. One whose name the caller of ctx may not learn is left out: neither its id nor its
// name leads to the other.
func (s *Store) connectionNames(ctx context.Context, wsp core.WorkspaceID, only ...string) (out []ConnectionName, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionListWithRemoved(ctx, string(wsp))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, c := range rows {
			out = append(out, ConnectionName{ID: core.ConnectionID(c.ID), Label: c.Label, Connector: c.Connector, Removed: c.Status == "removed"})
		}
		return nil
	})
	if err != nil {
		var ke *kelso.Error
		if !errors.As(err, &ke) {
			err = kelso.Wrap(problem.Internal, err, "")
		}
		return nil, err
	}
	out = slices.DeleteFunc(out, func(c ConnectionName) bool { // not in the transaction: it may ask the database too
		return len(only) > 0 && !slices.Contains(only, string(c.ID)) || !core.KnowsConnection(ctx, c.ID)
	})
	for _, n := range core.NewConnectionsFrom(ctx) {
		if !slices.ContainsFunc(out, func(c ConnectionName) bool { return c.ID == n.ID }) {
			out = append(out, ConnectionName{ID: n.ID, Label: n.Label, Connector: n.Connector})
		}
	}
	return out, nil
}

// SourceWithIDs is source with the ids of the connections that its names lead to now (ResolveNames).
func (s *Store) SourceWithIDs(ctx context.Context, wsp core.WorkspaceID, source string) (string, error) {
	cons, err := s.connectionNames(ctx, wsp)
	if err != nil {
		return "", err
	}
	out, errs := ResolveNames([]byte(source), cons)
	if len(errs) > 0 {
		return "", invalid(NamesError(errs))
	}
	return string(out), nil
}

// parseSource reads a source as a person wrote it: names become the ids of the workspace's connections now, in resolved
// too, which is what is stored.
func (s *Store) parseSource(ctx context.Context, wsp core.WorkspaceID, source string) (resolved string, doc *Document, p *Policy, err error) {
	cons, err := s.connectionNames(ctx, wsp)
	if err != nil {
		return "", nil, nil, err
	}
	src, errs := ResolveNames([]byte(source), cons)
	if len(errs) > 0 {
		return "", nil, nil, NamesError(errs)
	}
	doc, p, err = parse(src, s.opts...)
	var pe *ParseError
	if errors.As(err, &pe) {
		// Its author wrote names, so the error names the place with them.
		label := func(text string) string {
			return replaceIDs(text, cons, func(c ConnectionName) string { return c.Label })
		}
		err = &ParseError{Path: label(pe.Path), Msg: label(pe.Msg)}
	}
	return string(src), doc, p, err
}

// WithNames returns src, a source that holds ids, with the connections' present names instead. An id whose name alone
// would not lead back to it is qualified by its connector, or stays.
func WithNames(src []byte, cons []ConnectionName) ([]byte, []*ParseError) {
	name := func(id string) string {
		i := slices.IndexFunc(cons, func(c ConnectionName) bool { return string(c.ID) == id })
		if i < 0 {
			return id
		}
		self := cons[i]
		leads := func(same func(c ConnectionName) bool) bool {
			return !slices.ContainsFunc(cons, func(c ConnectionName) bool {
				return c.ID != self.ID && c.Label == self.Label && same(c) && (self.Removed || !c.Removed)
			})
		}
		switch {
		case leads(func(ConnectionName) bool { return true }):
			return self.Label
		case leads(func(c ConnectionName) bool { return c.Connector == self.Connector }):
			return self.Connector + "@" + self.Label
		}
		return id
	}
	out, _, errs := rewriteNames(src, "id", "label", func(id string) (string, string) { return name(id), "" })
	return out, errs
}

// nameEdit replaces the token of node by text.
type nameEdit struct {
	node *yaml.Node
	path string
	text string
}

type nameWalk struct {
	from, to string // the key of a connection matcher's list of names, and what it becomes
	replace  func(name string) (text, problem string)
	seen     map[*yaml.Node]bool
	edits    []nameEdit
	errs     []*ParseError
}

// rewriteNames replaces every name of a connection in src. A source that isn't a YAML mapping comes back as it is: the
// parser says what is wrong with it.
func rewriteNames(src []byte, from, to string, replace func(string) (string, string)) ([]byte, []nameCut, []*ParseError) {
	x := NewSourceIndex(src)
	if x.root == nil || x.root.Kind != yaml.MappingNode {
		return src, nil, nil
	}
	w := &nameWalk{from: from, to: to, replace: replace, seen: map[*yaml.Node]bool{}}
	w.document(x.root)
	if len(w.errs) > 0 {
		return nil, nil, w.errs
	}
	return w.apply(src)
}

func (w *nameWalk) fail(n *yaml.Node, path, msg string) {
	w.errs = append(w.errs, &ParseError{Path: path, Msg: fmt.Sprintf("%s (line %d, column %d)", msg, n.Line, n.Column)})
}

func (w *nameWalk) document(root *yaml.Node) {
	w.rules(mapValue(root, "rules"), "rules")
	w.keyed(mapValue(root, "connections"), "connections", func(entry *yaml.Node, path string) {
		w.rules(mapValue(target(entry), "rules"), path+".rules")
	})
	w.keyed(mapValue(target(mapValue(root, "permissions")), "services"), "permissions.services", nil)
	masking := target(mapValue(root, "masking"))
	w.each(mapValue(masking, "rules"), "masking.rules", func(r *yaml.Node, path string) {
		if c := mapValue(target(mapValue(r, "match")), "connection"); c != nil {
			w.name(c, path+".match.connection")
		}
	})
	w.each(mapValue(masking, "locks"), "masking.locks", func(l *yaml.Node, path string) {
		if c := mapValue(l, "connection"); c != nil && c.Value != "*" {
			w.name(c, path+".connection")
		}
	})
	w.keyed(mapValue(target(mapValue(root, "trust")), "connections"), "trust.connections", nil)
	w.keyed(mapValue(target(mapValue(root, "modes")), "connections"), "modes.connections", nil)
}

// target is what an alias stands for.
func target(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// each visits the items of a list once, however many aliases lead to them.
func (w *nameWalk) each(list *yaml.Node, path string, visit func(n *yaml.Node, path string)) {
	list = target(list)
	if list == nil || list.Kind != yaml.SequenceNode {
		return
	}
	for i, n := range list.Content {
		if n = target(n); n == nil || w.seen[n] {
			continue
		}
		w.seen[n] = true
		visit(n, fmt.Sprintf("%s[%d]", path, i))
	}
}

func (w *nameWalk) rules(list *yaml.Node, path string) {
	w.each(list, path, func(r *yaml.Node, path string) {
		match := target(mapValue(r, "match"))
		if match == nil || w.seen[match] {
			return
		}
		w.seen[match] = true
		c := mapValue(match, "connection")
		path += ".match.connection"
		if c == nil {
			return
		}
		if sharedNode(c) || hasMergeKey(c) {
			w.fail(c, path, errNameShared)
			return
		}
		if c.Kind != yaml.MappingNode {
			w.names(c, path)
			return
		}
		for i := 0; i+1 < len(c.Content); i += 2 {
			if k := c.Content[i]; k.Value == w.from {
				w.edits = append(w.edits, nameEdit{k, path, w.to})
				w.names(c.Content[i+1], path+"."+w.from)
			}
		}
	})
}

// names replaces a name or a list of names.
func (w *nameWalk) names(n *yaml.Node, path string) {
	if n.Kind != yaml.SequenceNode {
		w.name(n, path)
		return
	}
	if sharedNode(n) {
		w.fail(n, path, errNameShared)
		return
	}
	for i, v := range n.Content {
		w.name(v, fmt.Sprintf("%s[%d]", path, i))
	}
}

func (w *nameWalk) name(n *yaml.Node, path string) (string, bool) {
	if sharedNode(n) {
		w.fail(n, path, errNameShared)
		return "", false
	}
	if n.Kind != yaml.ScalarNode || n.Value == "" {
		return "", false // the parser refuses it
	}
	text, problem := w.replace(n.Value)
	if problem != "" {
		w.fail(n, path, problem)
		return "", false
	}
	w.edits = append(w.edits, nameEdit{n, path, text})
	return text, true
}

// keyed replaces the keys of a mapping by connection, and visits its values.
func (w *nameWalk) keyed(m *yaml.Node, path string, visit func(n *yaml.Node, path string)) {
	if m == nil || m.Kind == yaml.ScalarNode {
		return
	}
	if sharedNode(m) || hasMergeKey(m) {
		w.fail(m, path, errNameShared)
		return
	}
	if m.Kind != yaml.MappingNode {
		return
	}
	had := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		at := path + "." + safeKey(k.Value)
		if text, ok := w.name(k, at); ok {
			if had[text] {
				w.fail(k, at, "the same connection has two entries here, under its name and its id or under two names")
			}
			had[text] = true
		}
		if visit != nil {
			visit(m.Content[i+1], at)
		}
	}
}

// apply writes the edits into src. A token that isn't found as it was read, for example a quoted name with an escape, is
// an error: nothing is replaced by guess.
func (w *nameWalk) apply(src []byte) ([]byte, []nameCut, []*ParseError) {
	starts := lineStarts(src)
	var cuts []nameCut
	for _, e := range w.edits {
		if e.text == e.node.Value {
			continue
		}
		at := tokenOffset(src, starts, e.node.Line, e.node.Column)
		old, text := e.node.Value, e.text
		switch {
		case e.node.Style&yaml.DoubleQuotedStyle != 0:
			old, text = `"`+old+`"`, `"`+text+`"`
		case e.node.Style&yaml.SingleQuotedStyle != 0:
			old, text = "'"+old+"'", "'"+text+"'"
		}
		if at < 0 || !bytes.HasPrefix(src[at:], []byte(old)) {
			w.fail(e.node, e.path, "write the connection's name plainly, on one line and without escapes or tags")
			continue
		}
		cuts = append(cuts, nameCut{at, at + len(old), text})
	}
	if len(w.errs) > 0 {
		return nil, nil, w.errs
	}
	slices.SortFunc(cuts, func(a, b nameCut) int { return cmp.Compare(a.from, b.from) })
	var out bytes.Buffer
	done := 0
	for _, c := range cuts {
		out.Write(src[done:c.from])
		out.WriteString(c.text)
		done = c.to
	}
	out.Write(src[done:])
	return out.Bytes(), cuts, nil
}

// nameCut is src[from:to] replaced by text.
type nameCut struct {
	from, to int
	text     string
}

// writtenColumn is the column in src, the source as written, of a place in out, the same source after cuts. A name and
// its id differ in length, never in their line.
func writtenColumn(src, out []byte, cuts []nameCut, line, col int) int {
	at := tokenOffset(out, lineStarts(out), line, col)
	starts := lineStarts(src)
	if at < 0 || line > len(starts) {
		return col
	}
	shift := 0 // how far out is ahead of src
	for _, c := range cuts {
		if at < c.from+shift+len(c.text) {
			at = min(at, c.from+shift)
			break
		}
		shift += len(c.text) - (c.to - c.from)
	}
	return utf8.RuneCount(src[starts[line-1]:at-shift]) + 1
}

// lineStarts are the offsets at which the lines of src start, as YAML counts them.
func lineStarts(src []byte) []int {
	starts := []int{0}
	for i := 0; i < len(src); {
		r, n := utf8.DecodeRune(src[i:])
		if r == '\r' && i+1 < len(src) && src[i+1] == '\n' {
			n = 2
		}
		i += n
		if r == '\n' || r == '\r' || r == 0x85 || r == 0x2028 || r == 0x2029 {
			starts = append(starts, i)
		}
	}
	return starts
}

// tokenOffset is the offset of a 1-based line and column, which counts characters; -1 when src has no such place.
func tokenOffset(src []byte, starts []int, line, col int) int {
	if line < 1 || line > len(starts) || col < 1 {
		return -1
	}
	at := starts[line-1]
	for ; col > 1; col-- {
		if at >= len(src) {
			return -1
		}
		_, n := utf8.DecodeRune(src[at:])
		at += n
	}
	return at
}
