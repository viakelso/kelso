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

// AccountKey is another one for another account or another server, and the same for everything a new sign-in changes.
func TestAccountKeyFollowsAccountAndServer(t *testing.T) {
	text := func(s string) *string { return &s }
	key := func(change func(*store.Connection)) string {
		c := store.Connection{ID: "con_1", Connector: "github", AccountID: text("1100"),
			Config: []byte(`{"base_url":"https://git.example.com","a":"b"}`)}
		change(&c)
		return routing.ConnectionOf(c, nil).Ref.AccountKey
	}
	first := key(func(*store.Connection) {})
	for name, c := range map[string]struct {
		change func(*store.Connection)
		same   bool
	}{
		"another account":     {change: func(c *store.Connection) { c.AccountID = text("2200") }},
		"another server":      {change: func(c *store.Connection) { c.Config = []byte(`{"base_url":"https://git.example.org","a":"b"}`) }},
		"the config reworded": {same: true, change: func(c *store.Connection) { c.Config = []byte(`{"a":"b", "base_url":"https://git.example.com"}`) }},
		"a new sign-in": {same: true, change: func(c *store.Connection) {
			c.CredentialScopes, c.AccountLabel, c.AccountActsAs = []string{"repo"}, text("Ann"), text("ann@example.com")
			c.RecordDigest, c.Health, c.Label = []byte{1}, "ok", "renamed"
		}},
	} {
		if got := key(c.change); (got == first) != c.same {
			t.Errorf("%s: same key: %v", name, got == first)
		}
	}
}

// Without a known account there is no key that two connections could share.
func TestNoAccountKeyWithoutAnAccount(t *testing.T) {
	empty := ""
	for _, id := range []*string{nil, &empty} {
		c := store.Connection{ID: "con_1", Connector: "github", AccountID: id, Config: []byte(`{"base_url":"https://git.example.com"}`)}
		if got := routing.ConnectionOf(c, nil).Ref.AccountKey; got != "" {
			t.Errorf("a key without an account: %q", got)
		}
	}
}
