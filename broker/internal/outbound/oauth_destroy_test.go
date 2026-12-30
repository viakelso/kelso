package outbound_test

import (
	"errors"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func poolWorld(t *testing.T) (*world, string) {
	t.Helper()
	w := newWorldStore(t, manifests(t), nil, true)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	return w, con
}

// destroy carries out "destroy up to upTo" for the connection's default slot.
func (w *world) destroy(con string, upTo uint64) {
	w.t.Helper()
	var order uint64
	if err := w.st.Update(func(tx *store.Tx) (err error) {
		order, err = tx.RetireUpTo(con, brokerlocal.SlotDefault, upTo)
		return err
	}); err != nil {
		w.t.Error(err)
		return
	}
	if err := w.st.ReplaceKey(w.ctx, order); err != nil {
		w.t.Error(err)
	}
}

func refusalOf(err error) string {
	var ge *grant.Error
	if errors.As(err, &ge) {
		return ge.Code
	}
	return ""
}

func (w *world) empty(con string) {
	w.t.Helper()
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); !errors.Is(err, store.ErrNotFound) {
		w.t.Fatalf("the slot isn't empty: %v", err)
	}
}

// A person agrees at the provider after their account was destroyed: the code must not be exchanged, or the provider
// gives out a token that nobody keeps and nobody revokes.
func TestDestroyedSignInExchangesNoCode(t *testing.T) {
	w, con := poolWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	if b.Generation == 0 {
		t.Fatal("a pool's sign-in has no generation")
	}
	code, st := w.consent(b.AuthorizeURL)
	w.destroy(con, b.Generation)
	issued := w.env.OAuth.Issued()
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusalOf(err) != grant.RefusalGenerationRetired {
		t.Fatalf("complete: %v, want %s", err, grant.RefusalGenerationRetired)
	}
	if n := w.env.OAuth.Issued() - issued; n != 0 {
		t.Fatalf("%d tokens issued for a destroyed sign-in", n)
	}
	w.empty(con)
	if c := w.connectOAuth(con); c.Generation <= b.Generation {
		t.Fatalf("the next sign-in has generation %d, not above %d", c.Generation, b.Generation)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// The destruction comes while the provider answers the exchange: the commit must refuse what the first check let through.
func TestDestructionDuringTheExchange(t *testing.T) {
	w, con := poolWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	w.env.OAuth.OnIssue = func() {
		w.env.OAuth.OnIssue = nil
		w.destroy(con, b.Generation)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusalOf(err) != grant.RefusalGenerationRetired {
		t.Fatalf("complete: %v, want %s", err, grant.RefusalGenerationRetired)
	}
	w.empty(con)
}

// A renewal keeps the number of its sign-in, or an order "up to" that sign-in would leave the renewed tokens.
func TestRenewalKeepsTheGeneration(t *testing.T) {
	w, con := poolWorld(t)
	w.env.OAuth.AccessTTL = 30 * time.Second
	c := w.connectOAuth(con)
	w.env.OAuth.AccessTTL = time.Hour
	before, _ := stored(t, w, con)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	after, _ := stored(t, w, con)
	if after.Version == before.Version {
		t.Fatal("nothing was renewed")
	}
	if c.Generation == 0 || after.Generation != c.Generation {
		t.Fatalf("generation %d after the renewal, want %d", after.Generation, c.Generation)
	}
	w.destroy(con, c.Generation)
	w.empty(con)
}

// A renewal under way when its sign-in is destroyed must not bring the credential back.
func TestDestructionDuringARenewal(t *testing.T) {
	w, con := poolWorld(t)
	w.env.OAuth.AccessTTL = 30 * time.Second
	c := w.connectOAuth(con)
	w.env.OAuth.OnIssue = func() {
		w.env.OAuth.OnIssue = nil
		w.destroy(con, c.Generation)
	}
	w.get(con)
	if w.env.OAuth.OnIssue != nil {
		t.Fatal("no renewal took place")
	}
	w.empty(con)
}
