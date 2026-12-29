package routing_test

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The stored ceiling keeps the files fields, and a connection read from it carries them, so the pipeline can refuse an
// upload the ceiling can't run before asking for a decision. A ceiling stored before them is unknown.
func TestStoredCeilingFiles(t *testing.T) {
	max := uint64(1 << 20)
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"slack.*"}, Raw: "deny", MCP: "deny",
		MaxFileBytes: &max}
	got := routing.ConnectionOf(store.Connection{ID: "con_1", Scope: "shared", StoredCeiling: routing.CeilingJSON(c)}, nil)
	ce := got.Ref.Ceiling
	if ce == nil || ce.Files != brokerlocal.TierRead || ce.MaxFileBytes == nil || *ce.MaxFileBytes != max ||
		!slices.Equal(ce.Ops, c.Ops) || got.Ref.Access != brokerlocal.AccessReadWrite {
		t.Fatalf("ceiling %+v", ce)
	}
	c.Files = brokerlocal.TierAllow
	if got := routing.ConnectionOf(store.Connection{StoredCeiling: routing.CeilingJSON(c)}, nil); got.Ref.Ceiling.Files != brokerlocal.TierAllow {
		t.Fatalf("files %q", got.Ref.Ceiling.Files)
	}
	old, _ := json.Marshal(map[string]any{"access": "read_write", "ops": []string{"*"}, "raw": "deny", "mcp": "deny"})
	if got := routing.ConnectionOf(store.Connection{StoredCeiling: old}, nil); got.Ref.Ceiling != nil {
		t.Fatalf("a ceiling stored before the files field is known: %+v", got.Ref.Ceiling)
	}
}
