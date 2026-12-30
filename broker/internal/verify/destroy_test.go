package verify_test

import (
	"context"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// stuckKeys is a key backend that can't destroy a key at the moment.
type stuckKeys struct {
	*localfile.Keyring
	stuck bool
}

func (k *stuckKeys) DestroyOthers(ctx context.Context, keep keywrap.KeyRef) error {
	if k.stuck {
		return errors.New("away")
	}
	return k.Keyring.DestroyOthers(ctx, keep)
}

func newPoolHarness(t *testing.T) (*harness, *stuckKeys) {
	t.Helper()
	kw := &stuckKeys{}
	h := newHarnessWith(t, func(o *store.Options) {
		kw.Keyring = o.KeyWrapper.(*localfile.Keyring)
		o.KeyWrapper, o.Managed = kw, true
	})
	return h, kw
}

func (h *harness) generation(con string) uint64 {
	h.t.Helper()
	c, err := h.st.Credential(h.ctx, con, "default")
	if errors.Is(err, store.ErrNotFound) {
		return 0
	}
	if err != nil {
		h.t.Fatal(err)
	}
	if string(c.SecretUnsent()) != h.secret {
		h.t.Fatal("another credential")
	}
	return c.Generation
}

func destroyUpTo(n uint64) (grant.Action, *brokerv1.CredentialAction) {
	return grant.Action{K: grant.ActionCredential, Op: state.OpDestroy, Slot: "default", Gen: n},
		&brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "default", Generation: n}
}

func (h *harness) destroy(n uint64) *brokerv1.ExecResult {
	a, ca := destroyUpTo(n)
	return h.execCred(h.credGrant(a), ca).Frame
}

func TestDestroyOverTheTunnel(t *testing.T) {
	h, kw := newPoolHarness(t)
	n, other := h.generation(h.con), h.generation(h.conRO)
	if n == 0 || other == 0 {
		t.Fatal("a pool's credential has no generation")
	}
	// The product or the operator disables the connection first; an order must still get through.
	rec, _, err := h.state.Record(h.con)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.Update(func(tx *store.Tx) error { rec.Status = brokerlocal.StatusDisabled; return tx.PutRecord(rec) }); err != nil {
		t.Fatal(err)
	}
	kw.stuck = true
	if r := h.destroy(n); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalStoreUnavailable {
		t.Fatalf("confirmed while the key backend is away: %v %s", r.GetStatus(), r.GetRefusal())
	}
	if h.generation(h.con) != 0 {
		t.Fatal("still usable while its destruction is pending")
	}
	kw.stuck = false
	for range 2 {
		r := h.destroy(n)
		if r.GetStatus() != brokerv1.ExecResult_OK || r.GetCredential().GetGeneration() != n {
			t.Fatalf("%v %s, generation %d", r.GetStatus(), r.GetRefusal(), r.GetCredential().GetGeneration())
		}
		rc, err := grant.VerifyReceipt(r.GetReceipt(), h.idPub)
		if err != nil || rc.Op != state.OpDestroy || rc.Con != h.con || rc.Out != "ok" {
			t.Fatalf("receipt %+v %v", rc, err)
		}
	}
	if h.generation(h.conRO) != other {
		t.Fatal("another connection lost its credential")
	}
}

// Nothing is destroyed for an order that isn't exactly this broker's, workspace's, connection's and grant's.
func TestDestroyRefusesAnotherOnesOrder(t *testing.T) {
	h, _ := newPoolHarness(t)
	n, other := h.generation(h.con), h.generation(h.conRO)
	a, ca := destroyUpTo(max(n, other))
	for name, tc := range map[string]struct {
		edit func(*grant.Grant)
		sign bool // with a key the broker never pinned
		act  *brokerv1.CredentialAction
		want string
	}{
		"another workspace":          {edit: func(g *grant.Grant) { g.Wsp = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb" }, want: grant.RefusalWrongAudience},
		"another broker":             {edit: func(g *grant.Grant) { g.Aud = "brk_other" }, want: grant.RefusalWrongAudience},
		"an unknown connection":      {edit: func(g *grant.Grant) { g.Con = "con_cccccccccccccccccccccccccc" }, want: grant.RefusalConnectionUnknown},
		"another signer":             {sign: true, want: grant.RefusalUnknownKid},
		"a higher number":            {act: &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "default", Generation: n + 50}, want: grant.RefusalRequestMismatch},
		"another slot":               {act: &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "app", Generation: a.Gen}, want: grant.RefusalRequestMismatch},
		"a grant for something else": {edit: func(g *grant.Grant) { g.Act = grant.Action{K: grant.ActionCredential, Op: "check"} }, want: grant.RefusalRequestMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			g := h.credGrant(a)
			if tc.edit != nil {
				tc.edit(&g)
			}
			act, key := ca, h.gk
			if tc.act != nil {
				act = tc.act
			}
			if tc.sign {
				key = h.rogue
			}
			r := h.exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "c1", Grant: h.sign(key, g),
				Action: &brokerv1.ExecRequest_Credential{Credential: act}}, nil).Frame
			if r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != tc.want {
				t.Errorf("%v %s, want %s", r.GetStatus(), r.GetRefusal(), tc.want)
			}
			if h.generation(h.con) != n || h.generation(h.conRO) != other {
				t.Error("a credential is gone")
			}
		})
	}
}

// A broker people run themselves destroys nothing on a gateway's order, as before.
func TestOrdinaryBrokerRefusesToDestroy(t *testing.T) {
	h := newHarness(t)
	for _, n := range []uint64{1, 1 << 20} {
		if r := h.destroy(n); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
			t.Errorf("%v %s, want local_only", r.GetStatus(), r.GetRefusal())
		}
	}
	if _, err := h.st.Credential(h.ctx, h.con, "default"); err != nil {
		t.Fatal(err)
	}
}

// A pasted credential has no number its sender knows: one that arrives after a destruction would look new.
func TestPoolTakesNoPastedCredentialOverTheTunnel(t *testing.T) {
	h, _ := newPoolHarness(t)
	n := h.generation(h.con)
	for _, op := range []string{state.OpPut, state.OpRotate} {
		r := h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: op, Slot: "default", Change: "chg_1"}),
			&brokerv1.CredentialAction{Op: op, Slot: "default", ChangeId: "chg_1"}).Frame
		if r.GetRefusal() != grant.RefusalLocalOnly {
			t.Errorf("%s: %v %s, want local_only", op, r.GetStatus(), r.GetRefusal())
		}
	}
	if h.generation(h.con) != n {
		t.Fatal("the credential changed")
	}
}
