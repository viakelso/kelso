package keys_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/signer"
	"viakelso.com/kelso/pkg/keywrap/signer/signertest"
)

// The seal refuses every update of the workspace's rows, those of its keys too. They must still end, with the gateway's
// real backend and with signing keys in a backend of their own, or no deletion could finish.
func TestKeysEndAfterTheSeal(t *testing.T) {
	for _, own := range []bool{false, true} {
		name := "one backend"
		if own {
			name = "signing keys apart"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			st := openStore(t)
			hsm := signertest.NewHSM()
			var opts []keys.Option
			if own {
				opts = append(opts, keys.WithSigner(signer.NewRemote(hsm)))
			}
			kw := keys.Envelope(newKeyring(t), st)
			m := keys.New(st, kw, opts...)
			res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice",
				Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
					if err := m.Backend(ctx, wsp); err != nil {
						return err
					}
					return m.Provision(ctx, q, wsp)
				}})
			if err != nil {
				t.Fatal(err)
			}
			wsp := res.WorkspaceID
			aad := []byte("row")
			_, sealedKey, err := m.NewDEK(ctx, wsp, aad)
			if err != nil {
				t.Fatal(err)
			}
			token, err := m.Current(ctx, wsp, keywrap.PurposeTokenSign)
			if err != nil {
				t.Fatal(err)
			}

			if err := m.Destroy(ctx, wsp, 0); !errors.Is(err, keys.ErrNotSealed) {
				t.Fatalf("destroyed before the seal: %v", err)
			}
			if _, _, err := m.Sign(ctx, wsp, keywrap.PurposeTokenSign, aad); err != nil {
				t.Fatalf("the refused call ended a key: %v", err)
			}
			for _, step := range []func() error{
				func() error { return st.CloseWorkspace(ctx, wsp, 1, 0, 0) },
				func() error { return st.OutsideRemoved(ctx, wsp, 1, "confirmed") },
				func() error { return st.SealWorkspace(ctx, wsp, 1) },
			} {
				if err := step(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := kw.Rotate(ctx, keywrap.WorkspaceID(wsp), keywrap.PurposeData); err == nil {
				t.Fatal("a sealed workspace got a new key")
			}
			for range 2 { // a step that is repeated after a crash
				if err := m.Shred(ctx, wsp); err != nil {
					t.Fatalf("shred after the seal: %v", err)
				}
			}
			for range 2 {
				if err := m.Destroy(ctx, wsp, 0); err != nil {
					t.Fatalf("destroy after the seal: %v", err)
				}
			}
			if _, err := m.OpenDEK(ctx, wsp, sealedKey, aad); err == nil {
				t.Error("a sealed value of the workspace still opens")
			}
			if own {
				if _, err := signer.NewRemote(hsm).Sign(ctx, token.Ref, aad); err == nil {
					t.Error("the signing backend still signs for the workspace")
				}
			}
			records, err := m.Keys(ctx, wsp, keywrap.PurposeData)
			if err != nil || len(records) != 1 || records[0].Status != keys.StatusDestroyed {
				t.Errorf("records: %+v, %v", records, err)
			}
			material, err := keys.NewMaterial(st).List(ctx, keywrap.WorkspaceID(wsp))
			if err != nil || len(material) == 0 {
				t.Fatalf("material: %d, %v", len(material), err)
			}
			for _, x := range material {
				if x.State != envelope.StateDestroyed || x.Wrapped != nil {
					t.Errorf("%s is %s and still wrapped: %v", x.Purpose, x.State, x.Wrapped != nil)
				}
			}
			for _, table := range []string{"workspace_key_material", "workspace_keys"} {
				if n, err := st.RemoveWorkspaceRows(ctx, wsp, 1, table, store.RemovalBatch); err != nil || n == 0 {
					t.Errorf("%s: %d rows removed, %v", table, n, err)
				}
			}
		})
	}
}
