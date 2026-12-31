package verify_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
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
		"no connection id":           {edit: func(g *grant.Grant) { g.Con = "con c" }, want: grant.RefusalRequestMismatch},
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

// The connection's own rate limit doesn't hold a destruction up: a gateway may narrow it to 0 and can't widen it again.
func TestDestroyIgnoresTheConnectionsRate(t *testing.T) {
	h, _ := newPoolHarness(t)
	n := h.generation(h.con)
	rec, _, err := h.state.Record(h.con)
	if err != nil {
		t.Fatal(err)
	}
	rec.Ceiling.Rate = brokerlocal.Rate{}
	if err := h.st.Update(func(tx *store.Tx) error { return tx.PutRecord(rec) }); err != nil {
		t.Fatal(err)
	}
	if r := h.destroy(n); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("%v %s", r.GetStatus(), r.GetRefusal())
	}
	// Orders have a limit of their own.
	for range 200 {
		if r := h.destroy(n); r.GetRefusal() == grant.RefusalRateLimited {
			return
		}
	}
	t.Fatal("a flood of orders isn't limited")
}

func shareLimiter(t *testing.T, h, with *harness) {
	t.Helper()
	h.limiter = with.limiter
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Outbound: h.out, Mail: h.mail,
		Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts, Log: slog.New(slog.NewTextHandler(h.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
}

// Stores that share a limiter: a flood of orders in one workspace doesn't hold up a destruction in another.
func TestDestroyRateIsPerStore(t *testing.T) {
	h, _ := newPoolHarness(t)
	other, _ := newPoolHarness(t)
	shareLimiter(t, other, h)
	n := h.generation(h.con)
	limited := false
	for range 200 {
		if r := h.destroy(n); r.GetRefusal() == grant.RefusalRateLimited {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("a flood of orders isn't limited")
	}
	if r := other.destroy(other.generation(other.con)); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("another store: %v %s", r.GetStatus(), r.GetRefusal())
	}
}

// After a restore, or a deletion on the pool's host, the broker may not know the connection or its slot. The gateway needs
// its confirmation, and a sign-in under that number must not appear afterwards.
func TestDestroyWhatTheBrokerDoesntKnow(t *testing.T) {
	h, _ := newPoolHarness(t)
	const con = "con_cccccccccccccccccccccccccc"
	kept := h.generation(h.con)
	for _, tc := range []struct {
		con, slot string
		n         uint64
	}{{con, "default", 500}, {h.con, "gone", 700}} {
		g := h.credGrant(grant.Action{K: grant.ActionCredential, Op: state.OpDestroy, Slot: tc.slot, Gen: tc.n})
		g.Con = tc.con
		r := h.execCred(g, &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: tc.slot, Generation: tc.n}).Frame
		if r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("%s %s: %v %s", tc.con, tc.slot, r.GetStatus(), r.GetRefusal())
		}
		if n, err := h.st.NewGeneration(); err != nil || n <= tc.n {
			t.Fatalf("number %d is given after %d was destroyed: %v", n, tc.n, err)
		}
	}
	if h.generation(h.con) != kept {
		t.Fatal("another credential is gone")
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

// A customer's deletion doesn't wait for the account's limits, but no call runs without them.
func TestDestroyWithoutReadableLimits(t *testing.T) {
	h, _ := newPoolHarness(t)
	n := h.generation(h.con)
	if err := h.limits.Close(); err != nil {
		t.Fatal(err)
	}
	r := h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: state.OpCheck, Slot: "default"}),
		&brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}).Frame
	if r.GetRefusal() != grant.RefusalStoreUnavailable {
		t.Fatalf("a call without the limits: %v %s", r.GetStatus(), r.GetRefusal())
	}
	if r := h.destroy(n); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("%v %s", r.GetStatus(), r.GetRefusal())
	}
}

// A pool also holds ordinary workspaces' stores. The gateway destroys nothing there, as with a broker people run themselves.
func TestDestroyIsRefusedInAnOrdinaryWorkspace(t *testing.T) {
	h := newHarnessWith(t, func(o *store.Options) {
		o.Managed = true
		o.Enrolment = &store.Enrolment{ID: "enr_1", Pool: "brk_pool", Broker: "brk_store", Ordinary: true, KeySpace: store.NewKeySpace()}
		o.Create = true
	})
	n := h.generation(h.con)
	if r := h.destroy(n); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
		t.Errorf("%v %s, want %s", r.GetStatus(), r.GetRefusal(), grant.RefusalLocalOnly)
	}
	if n == 0 || h.generation(h.con) != n {
		t.Error("the credential went")
	}
}

// A rule of the service about AI agents is about requests to it. A stored credential can be destroyed all the same, also by an
// order that says nothing of its use.
func TestDestroyUnderAProvidersRule(t *testing.T) {
	h, _ := newPoolHarness(t)
	m, ok := h.state.Manifests().Get("github", 1)
	if !ok {
		t.Fatal("no manifest")
	}
	m.Manifest.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: "2020-01-01T00:00:00Z",
		Provider: "Demo", URL: "https://demo.example/terms"}}
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet()),
		brokerv1.ExecResult_REFUSED, grant.RefusalProviderRule)
	if r := h.destroy(h.generation(h.con)); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("%s %s", r.GetStatus(), r.GetRefusal())
	}
	if h.generation(h.con) != 0 {
		t.Error("the credential is still there")
	}
}
