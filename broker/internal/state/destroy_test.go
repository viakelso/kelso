package state_test

import (
	"context"
	"path/filepath"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/store/storetest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// In a pool, whatever takes a credential away on the broker host destroys its key before it answers. Else a backup from
// before opens it until some later change.
func TestPoolDestroysWhatALocalChangeTakesAway(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*state.State, string) error{
		"replaced": func(s *state.State, con string) error { _, err := setToken(ctx, s, con); return err },
		"deleted": func(s *state.State, con string) error {
			return s.LocalDeleteCredential(ctx, con, brokerlocal.SlotDefault)
		},
		"removed": func(s *state.State, con string) error { return s.LocalDeleteConnection(ctx, con) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			kp := filepath.Join(dir, "keyring")
			if err := localfile.Create(kp); err != nil {
				t.Fatal(err)
			}
			kr, err := localfile.New(kp)
			if err != nil {
				t.Fatal(err)
			}
			st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr,
				Workspace: workspace, BrokerGroup: group, Managed: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			e := newEnv(t, func(c *state.Config) { c.Store, c.Limits = st, storetest.Limits(t, st, kr) })
			e.prober.set(fakes.GitHubToken, "583231")
			c := wide()
			rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := setToken(ctx, e.st, rec.ID); err != nil {
				t.Fatal(err)
			}
			before, err := kr.Current(ctx, st.KeySpace(), keywrap.PurposeCredential)
			if err != nil {
				t.Fatal(err)
			}
			if err := change(e.st, rec.ID); err != nil {
				t.Fatal(err)
			}
			for _, r := range kr.Versions(st.KeySpace(), keywrap.PurposeCredential) {
				if r == before {
					t.Fatal("the key of the credential that went is still kept")
				}
			}
		})
	}
}

func setToken(ctx context.Context, s *state.State, con string) (state.Committed, error) {
	return s.LocalSetCredential(ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault, Kind: store.KindToken,
		Secret: []byte(fakes.GitHubToken)})
}

func orderDestroy(e *env, con string, upTo uint64) error {
	_, err := e.st.ExecCredential(context.Background(), grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential,
		Op: state.OpDestroy, Slot: brokerlocal.SlotDefault, Gen: upTo}},
		&brokerv1.CredentialAction{Op: state.OpDestroy, Slot: brokerlocal.SlotDefault, Generation: upTo})
	return err
}

// The gateway repeats its orders after each connection of a pool. The log says once what was destroyed, and which sign-in.
func TestRepeatedDestructionIsLoggedOnce(t *testing.T) {
	p := newPool(t)
	con := p.add(nil)
	n, err := p.signIn(con)
	if err != nil {
		t.Fatal(err)
	}
	before, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := orderDestroy(p.env, con, n); err != nil {
			t.Fatal(err)
		}
	}
	log, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != len(before)+1 {
		t.Fatalf("%d entries for one destruction", len(log)-len(before))
	}
	if e := log[len(log)-1]; e.Op != state.OpDestroy || e.Generation != n || e.ID != con {
		t.Fatalf("the entry is %+v, want destroy up to %d of %s", e, n, con)
	}
	// A higher number retires sign-ins that are still under way: that is a change of its own.
	next, err := p.st.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if err := orderDestroy(p.env, con, next); err != nil {
		t.Fatal(err)
	}
	if log, err = p.st.ChangeLog(0); err != nil || log[len(log)-1].Generation != next {
		t.Fatalf("%v, the last entry is %+v, want up to %d", err, log[len(log)-1], next)
	}
}

// The pool's host can set a credential that the gateway hears nothing of. An order below its number doesn't reach it, and the answer
// says so, or the gateway would take the slot for empty.
func TestAnOrderSaysWhatItDoesNotReach(t *testing.T) {
	p := newPool(t)
	con := p.add(nil)
	first := p.mustSignIn(con)
	second := p.mustSignIn(con)
	for _, tc := range []struct{ upTo, newer uint64 }{{first, second}, {first, second}, {second, 0}, {second, 0}} {
		r, err := p.st.ExecCredential(context.Background(), grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential,
			Op: state.OpDestroy, Slot: brokerlocal.SlotDefault, Gen: tc.upTo}},
			&brokerv1.CredentialAction{Op: state.OpDestroy, Slot: brokerlocal.SlotDefault, Generation: tc.upTo})
		if err != nil {
			t.Fatal(err)
		}
		if r.GetNewer() != tc.newer || r.GetGeneration() != tc.upTo {
			t.Errorf("the order up to %d is answered with %v, want newer %d", tc.upTo, r, tc.newer)
		}
	}
}

// What the store destroys before it is in use has the same effect on the rest as an order that comes later: the host's log says
// so, and the connection leaves no copy of its account's lock behind.
func TestCatchingUpLeavesNoCopyOfALock(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	first := p.mustSignIn(a)
	if _, _, err := p.st.SetLock(a, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, first)
	n := p.mustSignIn(b)
	locked := func() bool {
		m, err := p.st.Management()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := m.Locks[b]
		return ok
	}
	if !locked() {
		t.Fatal("the sign-in to a locked account left no copy, so this shows nothing")
	}
	before, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	word := store.Standing{Highest: n, Retired: []store.Order{{Connection: b, Slot: brokerlocal.SlotDefault, UpTo: n}, {Connection: b, Slot: "other", UpTo: n}}}
	for range 2 { // the process ended before the first was written down
		if err := p.store.CatchUp(context.Background(), word, false); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := p.st.CaughtUp(); err != nil {
			t.Fatal(err)
		}
	}
	if locked() {
		t.Fatal("the connection keeps its copy of the lock")
	}
	log, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != len(before)+1 {
		t.Fatalf("%d entries for one destruction", len(log)-len(before))
	}
	if e := log[len(log)-1]; e.Op != state.OpDestroy || e.ID != b || e.Generation != n || e.Source != state.SourceTunnel {
		t.Fatalf("the entry is %+v, want destroy up to %d of %s", e, n, b)
	}
}

// A pool takes no pasted credential over the tunnel. It refuses one before it opens it: nobody needs its content.
func TestPoolRefusesASealedCredentialUnopened(t *testing.T) {
	p := newPool(t)
	con := p.add(nil)
	for name, sealed := range map[string]numberedEntry{
		"a good one":        p.seal(con, brokerlocal.SlotDefault, theToken),
		"one it can't open": {slot: brokerlocal.SlotDefault, number: make([]byte, 16), sealed: make([]byte, 200)},
	} {
		id := changeID()
		o := p.st.Apply(context.Background(), sealed.change(id, con, brokerlocal.SlotDefault))
		if o == nil || o.GetCode() != grant.RefusalLocalOnly {
			t.Errorf("%s: %v, want %s", name, o, grant.RefusalLocalOnly)
		}
		if p.st.PendingChange(id, con, brokerlocal.SlotDefault) {
			t.Errorf("%s is kept", name)
		}
	}
}
