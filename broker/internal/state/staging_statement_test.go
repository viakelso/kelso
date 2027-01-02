package state

import (
	"maps"
	"slices"
	"testing"

	apimanifests "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// What the host states of the app behind a sign-in decides alone whether that sign-in serves the MCP servers, whatever the record said:
// it is as that of a new account through the same app, also where the record is of an older connector with fewer servers.
func TestTheHostsStatementDecidesWhereASignInGoes(t *testing.T) {
	mf, err := apimanifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	record := func(config map[string]string) brokerlocal.ConnectionRecord {
		t.Helper()
		fence, err := manifest.ResolveFence(m, config)
		if err != nil {
			t.Fatal(err)
		}
		return brokerlocal.ConnectionRecord{Connector: m.ID, Config: config, Fence: fence, Slots: manifest.Slots(m)}
	}
	field := manifest.OneClientField(m)
	plain := func() brokerlocal.ConnectionRecord { return record(map[string]string{}) }
	marked := func() brokerlocal.ConnectionRecord { return record(map[string]string{field: manifest.OneClientStated}) }
	older := plain()
	older.Fence[brokerlocal.SlotMCP] = older.Fence[brokerlocal.SlotMCP][1:]
	bare := plain()
	bare.Config = nil
	for name, before := range map[string]brokerlocal.ConnectionRecord{"without": plain(), "with": marked(), "fewer servers": older, "no config": bare} {
		for _, forAgents := range []bool{true, false} {
			config, fence := maps.Clone(before.Config), maps.Clone(before.Fence)
			got, want := withStatement(m, forAgents, before), plain()
			if forAgents {
				want = marked()
			}
			if !maps.Equal(got.Config, want.Config) || !slices.Equal(got.Fence[brokerlocal.SlotDefault], want.Fence[brokerlocal.SlotDefault]) {
				t.Errorf("a record %s the statement, for agents %t: %v, %v", name, forAgents, got.Config, got.Fence[brokerlocal.SlotDefault])
			}
			if !maps.Equal(before.Config, config) || !sameFence(before.Fence, fence) {
				t.Errorf("a record %s the statement was changed in place", name)
			}
		}
	}
}
