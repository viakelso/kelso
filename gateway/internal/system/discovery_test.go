package system_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/system"
)

// A client must distinguish the built management API from the still-unserved connect-session routes.
func TestDiscoveryNamesOnlyBuiltManagedFeatures(t *testing.T) {
	ctx := t.Context()
	kr := keyring(t)
	if _, _, err := system.InitIdentity(ctx, kr); err != nil {
		t.Fatal(err)
	}
	id, err := system.LoadIdentity(ctx, kr, system.FileChain{Path: filepath.Join(t.TempDir(), "chain.json")}, origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	db := &storetest.TextRow{Values: []string{discoveryHistory, ""}}
	src, err := system.NewDiscovery(system.DiscoveryConfig{Identity: id, Issuer: origin, Log: logKeys{},
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(*store.Queries) error) error {
			return fn(db.Queries())
		}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		d, err := src.Discovery(ctx, "wsp_test")
		if err != nil {
			t.Fatal(err)
		}
		if d.Features == nil || !slices.Equal(*d.Features, []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"}) || d.History == nil || *d.History != discoveryHistory {
			t.Fatal("discovery does not name exactly the built managed features and the database history")
		}
	}
	db.Err = errors.New("database unavailable")
	if _, err := src.Discovery(ctx, "wsp_test"); err == nil {
		t.Fatal("discovery succeeded without reading the database history")
	}
}

const discoveryHistory = "hst_aaaaaaaaaaaaaaaaaaaaaaaaaa"
