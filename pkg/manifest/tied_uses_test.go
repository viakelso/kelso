package manifest

import (
	"slices"
	"testing"
)

// Only a long read is tied, and a manifest can't tie a use that nobody knows or leave open what an own app needs: broker and gateway
// would then ask for less than the service does.
func TestTiedUses(t *testing.T) {
	m := Manifest{TiedUses: []TiedUse{{Use: UseHistory, OwnApp: OwnAppStated, ProductApp: AppPermission}}}
	if got := m.TiedHistory(Op{LongRead: true}); got != OwnAppStated {
		t.Errorf("a long read: %q", got)
	}
	if got := m.TiedHistory(Op{}); got != "" {
		t.Errorf("another op: %q", got)
	}
	if got := (&Manifest{}).TiedHistory(Op{LongRead: true}); got != "" {
		t.Errorf("a service that ties nothing: %q", got)
	}
	for path, uses := range map[string][]TiedUse{
		"tied_uses[0].use":         {{Use: "drafts", OwnApp: OwnAppFree, ProductApp: AppPermission}},
		"tied_uses[0].own_app":     {{Use: UseHistory, ProductApp: AppPermission}},
		"tied_uses[0].product_app": {{Use: UseHistory, OwnApp: OwnAppFree, ProductApp: "free"}},
		"tied_uses[1].use":         {{Use: UseHistory, OwnApp: OwnAppFree, ProductApp: AppPermission}, {Use: UseHistory, OwnApp: OwnAppStated, ProductApp: AppPermission}},
	} {
		if fs := Lint(Manifest{TiedUses: uses}); !slices.ContainsFunc(fs, func(f Finding) bool { return f.Path == path && f.Code == "tied_use" }) {
			t.Errorf("%s isn't refused: %v", path, fs)
		}
	}
	if fs := Lint(m); slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == "tied_use" }) {
		t.Errorf("a good one is refused: %v", fs)
	}
}
