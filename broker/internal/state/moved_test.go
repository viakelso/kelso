package state_test

import (
	"context"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A credential is for the host its connection had when it was given. If the operator moves the connection to another
// host before it is stored, it is not stored, whatever connector and kind it is: later calls would take it there.
func TestCredentialNotStoredAfterAMove(t *testing.T) {
	const from, to = "git.example.org", "other.example.org"
	secret := canary.New("moved")
	ctx := context.Background()
	setup := func(t *testing.T) (*env, string, func()) {
		e := newEnv(t)
		e.prober.set(secret, "1")
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
			Config: map[string]string{"host": from}})
		if err != nil {
			t.Fatal(err)
		}
		return e, rec.ID, func() {
			if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Config: map[string]string{"host": to}}); err != nil {
				t.Error(err)
			}
		}
	}
	check := func(t *testing.T, e *env, con string, err error, code string) {
		t.Helper()
		if code != grant.RefusalRequestMismatch {
			t.Errorf("answered %q (%v), want request_mismatch", code, err)
		}
		if c, err := e.store.Credential(ctx, con, brokerlocal.SlotDefault); err == nil {
			t.Errorf("version %d was stored for the new host", c.Version)
		}
		for _, h := range e.prober.hosts {
			if h != from {
				t.Errorf("probed at %s", h)
			}
		}
	}
	t.Run("during the probe", func(t *testing.T) {
		e, con, move := setup(t)
		e.prober.during = move
		_, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
			Kind: store.KindToken, Secret: []byte(secret)})
		check(t, e, con, err, state.Code(err))
	})
	t.Run("while the sealed token is held", func(t *testing.T) {
		e, con, move := setup(t)
		id := changeID()
		if o := e.st.Apply(ctx, &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential, ConnectionId: con,
			Slot: brokerlocal.SlotDefault, Sealed: e.seal(con, brokerlocal.SlotDefault, secret)}); o.GetStatus() == brokerlocal.OutcomeRefused {
			t.Fatalf("hold: %s", o.GetCode())
		}
		move()
		g := grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut, Slot: brokerlocal.SlotDefault, Change: id}}
		_, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpPut, Slot: brokerlocal.SlotDefault, ChangeId: id})
		check(t, e, con, err, grant.RefusalCode(err))
	})
}
