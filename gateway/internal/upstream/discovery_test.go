package upstream

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// Hosts that aren't pinned are logged once per discoveryTTL, so the entry must not get lost with a caller that is gone.
func TestHostsChangedIsLoggedWhenTheCallerIsGone(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	log := &fakes.AuditLog{}
	s, err := New(Config{Workspace: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Store: st, Audit: log,
		Keys: keys.New(st, fakes.NewKeyWrapper()), Confirmer: &fakes.Confirmer{}, PublicOrigin: "https://kelso.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	leave()
	s.logHostsChanged(ctx, Provider{ID: "idp_x"}, []string{"other.example.org"})
	if es := log.Entries(); len(es) != 1 || es[0].Event != audit.EventUpstreamHostsChanged {
		t.Fatalf("entries %+v", es)
	}
}
