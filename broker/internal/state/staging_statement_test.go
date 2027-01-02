package state

import (
	"maps"
	"testing"

	apimanifests "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// A sign-in begun with the statement may send the connection's one sign-in to the MCP servers that the connection reaches, and
// never adds a server: a record of an older connector lacks one that nobody in the workspace has reviewed yet.
func TestTheStatementOfASignInAddsNoServer(t *testing.T) {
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
	marked := record(map[string]string{field: manifest.OneClientStated})
	same := func(a, b brokerlocal.ConnectionRecord) bool {
		return maps.Equal(a.Config, b.Config) && sameFence(a.Fence, b.Fence)
	}

	before := record(map[string]string{})
	if got := withStatement(m, marked, before); !same(got, marked) {
		t.Errorf("the record isn't the one of a new account: %v, %v", got.Config, got.Fence)
	}
	if !same(before, record(map[string]string{})) {
		t.Error("the record from before was changed in place")
	}
	if got := withStatement(m, record(map[string]string{}), before); !same(got, before) {
		t.Error("a sign-in without the statement made it")
	}
	older := record(map[string]string{})
	older.Fence[brokerlocal.SlotMCP] = older.Fence[brokerlocal.SlotMCP][1:]
	if got := withStatement(m, marked, older); !same(got, older) {
		t.Errorf("a sign-in added a server to the connection: %v", got.Fence)
	}
}
