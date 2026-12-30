package oauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

type noProbe struct{}

func (noProbe) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{}, context.Canceled
}

// Renewed tokens that couldn't be stored are kept in memory. They go when their credential does, but never before: the
// service may have spent the refresh token that is stored.
func TestForgetDropsOnlyWhatIsGone(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	if err := localfile.Create(filepath.Join(dir, "keyring")); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	const workspace, con = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := state.New(ctx, state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa",
		Prober: noProbe{}, Signer: cose.Ed25519Signer{Kid: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa", Priv: priv}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(Config{State: s, BrokerID: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa", HTTP: http.DefaultClient,
		RedirectURI: "https://gateway.example" + CallbackPath})
	if err != nil {
		t.Fatal(err)
	}
	cur, err := st.CommitRotated(ctx, store.Credential{Connection: con, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("stored"))}, 0)
	if err != nil {
		t.Fatal(err)
	}
	renewed := []byte("canary-renewed")
	f := m.flight(con, brokerlocal.SlotDefault)
	f.pending, f.pendingBase, f.pendingOf = &store.Credential{Secret: store.NewSecret(renewed)}, cur.Version, cur.Fingerprint
	f.refused, f.refusedCred, f.refusedErr = true, cur.Fingerprint, ErrRefused

	m.Forget(con)
	if f.pending == nil {
		t.Fatal("the only good refresh token of a stored credential is lost")
	}
	if !f.refused {
		t.Fatal("a refused refresh token of a stored credential would be sent again")
	}
	m.Forget("con_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	if f.pending == nil {
		t.Fatal("another connection's order dropped it")
	}

	// A renewal is under way: the change doesn't wait for the service's answer, and the tokens go when it has ended.
	f.mu.Lock()
	returned := make(chan error)
	go func() {
		returned <- st.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con, brokerlocal.SlotDefault); return err })
	}()
	select {
	case err := <-returned:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the change waits for a renewal")
	}
	f.mu.Unlock()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		f.mu.Lock()
		dropped := f.pending == nil && bytes.Equal(renewed, make([]byte, len(renewed))) && !f.refused && f.refusedErr == nil
		f.mu.Unlock()
		if dropped {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the renewed tokens of a destroyed sign-in are still in memory")
		}
	}
}
