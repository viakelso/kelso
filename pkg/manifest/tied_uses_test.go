package manifest

import (
	"slices"
	"testing"
)

// Only a declared long read is tied; an unknown or duplicate use is refused.
func TestTiedUses(t *testing.T) {
	m := Manifest{TiedUses: []string{UseHistory}}
	if !m.TiedHistory(Op{LongRead: true}) || m.TiedHistory(Op{}) || (&Manifest{}).TiedHistory(Op{LongRead: true}) {
		t.Fatal("a tied history is not just a declared long read")
	}
	for path, uses := range map[string][]string{
		"tied_uses[0]": {"drafts"},
		"tied_uses[1]": {UseHistory, UseHistory},
	} {
		if fs := Lint(Manifest{TiedUses: uses}); !slices.ContainsFunc(fs, func(f Finding) bool { return f.Path == path && f.Code == "tied_use" }) {
			t.Errorf("%s isn't refused: %v", path, fs)
		}
	}
	if fs := Lint(m); slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == "tied_use" }) {
		t.Errorf("a good one is refused: %v", fs)
	}
}
