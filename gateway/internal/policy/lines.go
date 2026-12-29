package policy

import (
	"bytes"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// SourceLine returns the 1-based line of the YAML source that a document path (a ParseError or LintFinding path,
// such as connections.github.rules[2].match.principal.app) names, or of its nearest ancestor present in the source;
// 0 when the source doesn't parse or the path names nothing in it. It decodes the source each time: for many paths
// of one source, use a SourceIndex.
func SourceLine(src []byte, path string) int {
	line, _ := NewSourceIndex(src).Position(path, "")
	return line
}

// SourceIndex finds document paths in one decoded YAML source, so an editor can put a message next to the line, and
// a fix on the token, it is about. The zero value (and the index of a source that doesn't decode) finds nothing.
type SourceIndex struct {
	root *yaml.Node
}

// NewSourceIndex decodes src once.
func NewSourceIndex(src []byte) (x *SourceIndex) {
	x = &SourceIndex{}
	defer func() {
		// The YAML library must not take the process down on hostile input (decodeDocument).
		if recover() != nil {
			x = &SourceIndex{}
		}
	}()
	if len(src) > MaxSourceBytes {
		return x
	}
	var root yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(src)).Decode(&root); err != nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return x
	}
	x.root = root.Content[0]
	return x
}

// Position returns the 1-based line and column of path in the source, or of its nearest ancestor present there; with
// value set and path naming a list (or a single scalar), of the item holding exactly that value, so a fix can replace
// that token and no other. 0, 0 when nothing is found.
//
// Map keys may contain dots (connection labels do), so a path segment is matched against the keys present: the
// longest key that the rest of the path starts with, followed by '.', '[' or the end.
func (x *SourceIndex) Position(path, value string) (line, col int) {
	if x == nil || x.root == nil {
		return 0, 0
	}
	n := x.root
	line, col = n.Line, n.Column
	rest := path
	for rest != "" && n != nil {
		for n.Kind == yaml.AliasNode && n.Alias != nil {
			n = n.Alias
		}
		switch {
		case strings.HasPrefix(rest, "["):
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return line, col
			}
			i, err := strconv.Atoi(rest[1:end])
			if err != nil || n.Kind != yaml.SequenceNode || i < 0 || i >= len(n.Content) {
				return line, col
			}
			n = n.Content[i]
			rest = rest[end+1:]
		case n.Kind == yaml.MappingNode:
			rest = strings.TrimPrefix(rest, ".")
			var key, val *yaml.Node
			for j := 0; j+1 < len(n.Content); j += 2 {
				k := n.Content[j].Value
				if !strings.HasPrefix(rest, k) || (key != nil && len(k) <= len(key.Value)) {
					continue
				}
				if after := rest[len(k):]; after == "" || after[0] == '.' || after[0] == '[' {
					key, val = n.Content[j], n.Content[j+1]
				}
			}
			if key == nil {
				return line, col
			}
			line, col, n, rest = key.Line, key.Column, val, rest[len(key.Value):]
			continue
		default:
			return line, col
		}
		line, col = n.Line, n.Column
	}
	if value == "" || n == nil {
		return line, col
	}
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value == value {
			return n.Line, n.Column
		}
	case yaml.SequenceNode:
		for _, it := range n.Content {
			if it.Kind == yaml.ScalarNode && it.Value == value {
				return it.Line, it.Column
			}
		}
	}
	return line, col
}
