package state_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Only a managed workspace promised the person that a sign-in to read changes nothing. In an ordinary one the operator signs in,
// also when a pool holds its store: the sign-in to the service's MCP server beside it may write, and the ceiling decides.
func TestASignInToReadNarrowsManagedWorkspacesOnly(t *testing.T) {
	m, err := fakes.Manifest("slack")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: b}})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manifest.ResolveFence(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	for app, want := range map[string]string{"app_manager": brokerlocal.AccessRead, "": brokerlocal.AccessReadWrite} {
		e, st := newPoolEnv(t, app, func(c *state.Config) { c.Manifests = ms })
		if st.TakesOrders() != (app != "") {
			t.Fatal("the test needs an ordinary workspace's store in a pool")
		}
		rec := brokerlocal.ConnectionRecord{V: 1, ID: conA, Connector: "slack", Major: 1, Config: map[string]string{}, Fence: fence,
			Slots: manifest.Slots(m), Scope: brokerlocal.ScopeShared, Ceiling: wide(), Status: brokerlocal.StatusActive}
		if err := st.Update(func(tx *store.Tx) error { return tx.PutRecord(rec) }); err != nil {
			t.Fatal(err)
		}
		for _, c := range []store.Credential{{Slot: brokerlocal.SlotDefault, Variant: "oauth_user_read"}, {Slot: brokerlocal.SlotMCP, Scopes: []string{"chat:write"}}} {
			n, err := st.NewGeneration()
			if err != nil {
				t.Fatal(err)
			}
			c.Connection, c.Kind, c.Secret, c.Generation = conA, store.KindOAuth2, store.NewSecret([]byte("x")), n
			if _, err := st.CommitRotated(context.Background(), c, 0); err != nil {
				t.Fatal(err)
			}
		}
		if got, ok, err := e.st.Record(conA); err != nil || !ok || got.Ceiling.Access != want {
			t.Errorf("managed by %q: %s, %v, want %s", app, got.Ceiling.Access, err, want)
		}
		if got, _, err := e.st.RecordForAnySignIn(conA); err != nil || got.Ceiling.Access != brokerlocal.AccessReadWrite {
			t.Errorf("managed by %q, for any sign-in: %s, %v", app, got.Ceiling.Access, err)
		}
	}
}
