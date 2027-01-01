package admin

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/poolwire"
)

// An order that names a slot which no order can name is refused as a whole, and with it the end of the access. So for every connector
// the order names each slot that can hold something of an account, and no other.
func TestEveryConnectorsSlotsCanBeOrdered(t *testing.T) {
	apps := 0
	for _, raw := range manifests.All() {
		m, err := manifest.Decode(raw.JSON)
		if err != nil {
			t.Fatal(err)
		}
		all := manifest.Slots(m)
		l := poolwire.List{Highest: 1}
		got := accountSlots(all)
		for _, s := range got {
			l.Retired = append(l.Retired, poolwire.Retirement{Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Slot: s, UpTo: 1})
		}
		if err := l.Check(); err != nil || !slices.Contains(got, brokerlocal.SlotDefault) {
			t.Errorf("%s: %v can't be ordered: %v", m.ID, got, err)
		}
		for _, s := range all {
			if s == brokerlocal.SlotMCPApp {
				apps++
			}
			if !brokerlocal.IsAppSlot(s) && !slices.Contains(got, s) {
				t.Errorf("%s: %s stays", m.ID, s)
			}
		}
	}
	if apps == 0 {
		t.Error("no connector has an OAuth app of its own for MCP, so this shows nothing of it")
	}
}
