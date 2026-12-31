package main

import (
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// The database refuses to hold a workspace's change whose op it doesn't list: an op registered in the code only, or an entry lost
// when a migration replaces the list, would fail for everybody who has the two-person rule on.
func TestTheDatabaseListsTheOpsOfTheTwoPersonRule(t *testing.T) {
	listed, want := storetest.HeldOps(t, testkit.NewDB(t, migrations.FS)), ruleOps()
	slices.Sort(listed)
	slices.Sort(want)
	if want = slices.Compact(want); !slices.Equal(listed, want) {
		t.Errorf("the database lists\n%v\nthe gateway holds\n%v", listed, want)
	}
}
