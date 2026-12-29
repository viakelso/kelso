package conformance

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// Snapshot is one op's published contract as the committed catalog snapshot records it (09 Typed operations: "a
// committed catalog snapshot of all first-party op schemas is checked in CI"). The snapshot file itself and its CI
// check belong to the catalog; this package provides the comparison.
type Snapshot struct {
	ID         string          `json:"id"`
	Version    int             `json:"version"`
	Kind       string          `json:"kind"`
	Risk       int             `json:"risk"`
	Effects    []string        `json:"effects,omitempty"`
	Summary    string          `json:"summary"`
	Input      json.RawMessage `json:"input"`
	Output     json.RawMessage `json:"output"`
	Deprecated string          `json:"deprecated,omitempty"`
}

// Snapshots returns the snapshot of every op of a connector that its manifest lists, sorted by id and version.
func Snapshots(c kit.Connector, m manifest.Manifest) []Snapshot {
	var out []Snapshot
	for _, op := range c.Ops {
		d := op.Definition()
		for _, mo := range m.Ops {
			if mo.ID == d.ID && mo.Version == d.Version {
				out = append(out, Snapshot{ID: d.ID, Version: d.Version, Kind: mo.Kind, Risk: mo.Risk,
					Effects: mo.Effects, Summary: d.Summary, Input: d.InputSchema, Output: d.OutputSchema,
					Deprecated: mo.Deprecated})
			}
		}
	}
	slices.SortFunc(out, func(a, b Snapshot) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Version, b.Version))
	})
	return out
}

// CompareSnapshots lists why next breaks prev: an id@version that is gone without having been deprecated first, or
// a breaking change to one that remains (Breaking). A breaking change needs a new version next to the old one.
func CompareSnapshots(prev, next []Snapshot) []string {
	var out []string
	for _, p := range prev {
		at := p.ID + "@" + strconv.Itoa(p.Version)
		i := slices.IndexFunc(next, func(n Snapshot) bool { return n.ID == p.ID && n.Version == p.Version })
		if i < 0 {
			if p.Deprecated == "" {
				out = append(out, at+" removed without being deprecated first")
			}
			continue
		}
		for _, w := range Breaking(p, next[i]) {
			out = append(out, at+": "+w)
		}
	}
	return out
}

// Breaking lists why next is not a compatible change of prev (the same id@version), or nothing. Compatible: an
// input gains optional fields or loses requirements or accepts more enum values; an output gains fields. Breaking:
// another kind, a higher risk, a new effect, a removed field, a changed type, an input field that became required,
// an enum value lost, an output enum value gained, an output field no longer always present.
func Breaking(prev, next Snapshot) []string {
	var why []string
	if prev.Kind != next.Kind {
		why = append(why, fmt.Sprintf("kind %s → %s", prev.Kind, next.Kind))
	}
	if next.Risk > prev.Risk {
		why = append(why, fmt.Sprintf("risk %d → %d (raises what policies decide)", prev.Risk, next.Risk))
	}
	for _, e := range next.Effects {
		if !slices.Contains(prev.Effects, e) {
			why = append(why, "new effect "+e)
		}
	}
	walkSchemas(decodeSchema(prev.Input), decodeSchema(next.Input), "input", true, &why)
	walkSchemas(decodeSchema(prev.Output), decodeSchema(next.Output), "output", false, &why)
	return why
}

type schemaNode struct {
	Type       any                    `json:"type"`
	Properties map[string]*schemaNode `json:"properties"`
	Required   []string               `json:"required"`
	Enum       []any                  `json:"enum"`
	Items      *schemaNode            `json:"items"`
}

func decodeSchema(b json.RawMessage) *schemaNode {
	var n schemaNode
	if json.Unmarshal(b, &n) != nil {
		return nil
	}
	return &n
}

func walkSchemas(a, b *schemaNode, at string, input bool, why *[]string) {
	if a == nil || b == nil {
		return
	}
	add := func(s string) { *why = append(*why, s) }
	if ta, tb := canonical(a.Type), canonical(b.Type); ta != tb {
		add(fmt.Sprintf("%s: type %s → %s", at, ta, tb))
	}
	if a.Enum != nil && b.Enum != nil {
		if lost := missing(a.Enum, b.Enum); len(lost) > 0 {
			add(fmt.Sprintf("%s: enum loses %s", at, lost))
		}
		// A new accepted input value is additive; a new value in an output may surprise a caller.
		if gained := missing(b.Enum, a.Enum); len(gained) > 0 && !input {
			add(fmt.Sprintf("%s: enum gains %s in an output", at, gained))
		}
	}
	keys := make([]string, 0, len(a.Properties))
	for k := range a.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if bp, ok := b.Properties[k]; !ok {
			add(at + "." + k + " removed")
		} else {
			walkSchemas(a.Properties[k], bp, at+"."+k, input, why)
		}
	}
	if input {
		for _, k := range b.Required {
			if !slices.Contains(a.Required, k) {
				add(at + "." + k + " became required")
			}
		}
	} else {
		for _, k := range a.Required {
			if !slices.Contains(b.Required, k) {
				add(at + "." + k + " no longer always present")
			}
		}
	}
	walkSchemas(a.Items, b.Items, at+"[]", input, why)
}

func canonical(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// missing returns the values of a that b lacks, as canonical JSON.
func missing(a, b []any) []string {
	var out []string
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y any) bool { return canonical(x) == canonical(y) }) {
			out = append(out, canonical(x))
		}
	}
	return out
}
