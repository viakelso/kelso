package keys_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/envelope/envtest"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// The workspace_key_material table passes the envelope store suite, under row-level security as kelso_app.
func TestMaterialConformance(t *testing.T) {
	envtest.Run(t, func(t *testing.T) envtest.Fixture {
		st := openStore(t)
		m := keys.NewMaterial(st)
		return envtest.Fixture{Store: m, A: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", B: "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb",
			Put: func(t *testing.T, x envelope.Material) {
				t.Helper()
				cur, err := m.Get(context.Background(), x.Workspace, x.Purpose, x.Version)
				if err != nil {
					t.Fatal(err)
				}
				if ok, err := m.Rewrap(context.Background(), x.Workspace, x.Purpose, x.Version, cur.Root, x.Wrapped, x.Root); err != nil || !ok {
					t.Fatalf("overwrite the row: %v, %v", ok, err)
				}
			}}
	})
}

func newKeyring(t *testing.T) *localfile.Keyring {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootkey.FromKeyring(kr).Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return kr
}

// TestEnvelopeWorkspace runs the key manager over the gateway's real wiring: a workspace bootstrapped with its keys
// in the database, wrapped by the keyring's root key; the keyring itself holds no workspace key. The root key
// rotates under it, and shredding the workspace makes its sealed data unreadable.
func TestEnvelopeWorkspace(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	kr := newKeyring(t)
	kw := keys.Envelope(kr, st)
	km := keys.New(st, kw)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice",
		Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			if err := km.Backend(ctx, wsp); err != nil {
				return err
			}
			return km.Provision(ctx, q, wsp)
		}})
	if err != nil {
		t.Fatal(err)
	}
	wsp := res.WorkspaceID
	for _, p := range keys.Purposes {
		if v := kr.Versions(keywrap.WorkspaceID(wsp), p); len(v) != 0 {
			t.Fatalf("the keyring holds a workspace key (%s): it should hold only the deployment's", p)
		}
		ref, err := kw.Current(ctx, keywrap.WorkspaceID(wsp), p)
		if err != nil || ref.Backend != envelope.Backend {
			t.Fatalf("%s: %+v, %v; want an envelope key", p, ref, err)
		}
	}
	aad := []byte("table/row/field")
	dek, w, err := km.NewDEK(ctx, wsp, aad)
	if err != nil {
		t.Fatal(err)
	}
	sig, _, err := km.Sign(ctx, wsp, keywrap.PurposeLogSign, []byte("checkpoint"))
	if err != nil || len(sig) == 0 {
		t.Fatalf("Sign: %v", err)
	}

	// Rotate the root key and rewrap: everything sealed before still opens.
	root := rootkey.FromKeyring(kr)
	if _, err := root.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	moved, err := kw.Workspaces.RewrapRoot(ctx, keywrap.WorkspaceID(wsp))
	if err != nil || moved.Moved != len(keys.Purposes) {
		t.Fatalf("RewrapRoot = %+v, %v; want %d moved", moved, err, len(keys.Purposes))
	}
	if got, err := km.OpenDEK(ctx, wsp, w, aad); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("OpenDEK after the root rotation: %v", err)
	}

	// Another workspace's wiring can't read this workspace's rows: row-level security scopes every call.
	other := keys.NewMaterial(st)
	if l, err := other.List(ctx, "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil || len(l) != 0 {
		t.Fatalf("another workspace sees %d rows, %v", len(l), err)
	}

	// Crypto-shred: disable at once, then destroy the wrapped keys.
	if err := km.Shred(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	if err := kw.ScheduleDestroy(ctx, keywrap.WorkspaceID(wsp), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := km.OpenDEK(ctx, wsp, w, aad); err == nil {
		t.Fatal("a DEK of the shredded workspace still opens")
	}
	rows, err := other.List(ctx, keywrap.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Wrapped != nil || r.State != envelope.StateDestroyed {
			t.Fatalf("a wrapped key is left after shredding: %s v%d", r.Purpose, r.Version)
		}
	}
	// Even with the root key at hand, the stored rows open nothing: the secrets are gone.
	if _, err := kw.Workspaces.RewrapRoot(ctx, keywrap.WorkspaceID(wsp)); err != nil {
		t.Fatalf("RewrapRoot after shredding: %v", err)
	}
	if _, err := kw.Rotate(ctx, keywrap.WorkspaceID(wsp), keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
		t.Fatalf("a new key for the shredded workspace: %v; want ErrDisabled", err)
	}
}
