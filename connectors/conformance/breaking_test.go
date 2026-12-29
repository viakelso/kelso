package conformance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

type snapIn struct {
	ID   string `json:"id" kelso:"summary" doc:"Id"`
	Mode string `json:"mode,omitempty" jsonschema:"enum=a|b" doc:"Mode"`
}

type snapOut struct {
	Key   string `json:"key"`
	State string `json:"state" jsonschema:"enum=open|closed"`
}

func snapOf(t *testing.T) Snapshot {
	t.Helper()
	op := kit.Op[snapIn, snapOut]{ID: "demo.thing.get", Version: 1, Title: "T", Summary: "Get {id}",
		Run: func(kit.Ctx, snapIn) (snapOut, error) { return snapOut{}, nil }}
	m := base()
	s := Snapshots(kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{op}}, m)
	if len(s) != 1 {
		t.Fatalf("snapshots: %v", s)
	}
	return s[0]
}

// edit decodes a schema, lets change modify it and encodes it again.
func edit(t *testing.T, raw json.RawMessage, change func(m map[string]any)) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func props(m map[string]any) map[string]any { return m["properties"].(map[string]any) }

// The breaking-change check catches what it should and lets additive changes through.
func TestBreaking(t *testing.T) {
	prev := snapOf(t)
	if w := Breaking(prev, prev); len(w) > 0 {
		t.Fatalf("identical snapshot breaks: %v", w)
	}
	tests := []struct {
		name   string
		change func(s *Snapshot)
		want   string // "" means compatible
	}{
		{"additive", func(s *Snapshot) {
			s.Input = edit(t, s.Input, func(m map[string]any) { props(m)["extra"] = map[string]any{"type": "string"} })
			s.Output = edit(t, s.Output, func(m map[string]any) { props(m)["extra"] = map[string]any{"type": "string"} })
		}, ""},
		{"input enum grows", func(s *Snapshot) {
			s.Input = edit(t, s.Input, func(m map[string]any) { props(m)["mode"].(map[string]any)["enum"] = []any{"a", "b", "c"} })
		}, ""},
		{"input loses a requirement", func(s *Snapshot) {
			s.Input = edit(t, s.Input, func(m map[string]any) { m["required"] = []any{} })
		}, ""},
		{"lower risk", func(s *Snapshot) { s.Risk = 0 }, ""},
		{"became required", func(s *Snapshot) {
			s.Input = edit(t, s.Input, func(m map[string]any) {
				props(m)["extra"] = map[string]any{"type": "string"}
				m["required"] = append(m["required"].([]any), "extra")
			})
		}, "input.extra became required"},
		{"output field removed", func(s *Snapshot) {
			s.Output = edit(t, s.Output, func(m map[string]any) { delete(props(m), "key") })
		}, "output.key removed"},
		{"output no longer always present", func(s *Snapshot) {
			s.Output = edit(t, s.Output, func(m map[string]any) { m["required"] = []any{"state"} })
		}, "output.key no longer always present"},
		{"type change", func(s *Snapshot) {
			s.Output = edit(t, s.Output, func(m map[string]any) { props(m)["key"].(map[string]any)["type"] = "integer" })
		}, `output.key: type "string" → "integer"`},
		{"input enum shrinks", func(s *Snapshot) {
			s.Input = edit(t, s.Input, func(m map[string]any) { props(m)["mode"].(map[string]any)["enum"] = []any{"a"} })
		}, `input.mode: enum loses ["b"]`},
		{"output enum grows", func(s *Snapshot) {
			s.Output = edit(t, s.Output, func(m map[string]any) { props(m)["state"].(map[string]any)["enum"] = []any{"open", "closed", "merged"} })
		}, `enum gains ["merged"] in an output`},
		{"risk", func(s *Snapshot) { s.Risk = 3 }, "risk 1 → 3"},
		{"kind", func(s *Snapshot) { s.Kind = "write" }, "kind read → write"},
		{"effect", func(s *Snapshot) { s.Effects = []string{"outward"} }, "new effect outward"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := prev
			next.Effects = slices.Clone(prev.Effects)
			tt.change(&next)
			got := strings.Join(Breaking(prev, next), "; ")
			if tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, tt.want) {
				t.Fatalf("Breaking = %q, want %q", got, tt.want)
			}
		})
	}
}

// No breaking change to a published id@version, and removal only after deprecation.
func TestCompareSnapshots(t *testing.T) {
	s := snapOf(t)
	if p := CompareSnapshots([]Snapshot{s}, nil); len(p) != 1 || !strings.Contains(p[0], "removed without being deprecated") {
		t.Fatalf("removal: %v", p)
	}
	d := s
	d.Deprecated = "2026-01-01"
	if p := CompareSnapshots([]Snapshot{d}, nil); len(p) > 0 {
		t.Fatalf("deprecated removal refused: %v", p)
	}
	risky := s
	risky.Risk = 2
	if p := CompareSnapshots([]Snapshot{s}, []Snapshot{risky}); len(p) != 1 || !strings.HasPrefix(p[0], "demo.thing.get@1: risk") {
		t.Fatalf("breaking change: %v", p)
	}
	v2 := risky
	v2.Version = 2
	if p := CompareSnapshots([]Snapshot{s}, []Snapshot{s, v2}); len(p) > 0 {
		t.Fatalf("a new version next to the old one: %v", p)
	}
}
