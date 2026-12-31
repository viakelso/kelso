package events

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// newKeyring returns a deployment keyring with a root key, which wraps the workspace keys kept in the database.
func newKeyring(t *testing.T) *localfile.Keyring {
	t.Helper()
	ring := filepath.Join(t.TempDir(), "keyring.json")
	if err := localfile.Create(ring); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(ring)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootkey.FromKeyring(kr).Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return kr
}

// Every path of the queue and the intake finishes on a pool of one connection, with the parts that read the database
// themselves as in production: workspace keys kept in it, the app registry, the delivery policy. A path that takes a
// second connection while it holds the first would wait for itself here, and under load for the others.
func TestEventPathsNeedOneConnection(t *testing.T) {
	kr := newKeyring(t)
	w := newWorldWith(t, store.Options{MaxConns: 1, AcquireTimeout: 5 * time.Second},
		func(st *store.Store) keywrap.KeyWrapper { return keys.Envelope(kr, st) })
	reg, err := apps.New(apps.Config{Tx: w.st.WithWorkspace, Clock: w.clock, Issuer: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	// The engine reads the active policy from the database; there is none, so it denies and the event is dropped.
	pol := policy.NewEngine(policy.NewStore(policy.StoreConfig{WithWorkspace: w.st.WithWorkspace, Clock: w.clock}))

	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	send := func(seq uint64, id int) {
		t.Helper()
		if _, err := w.intake.Batch(ctx, w.wsp, "brk_test", batch(wt.Source, 1, seq, false,
			page(issue(id, "2026-12-06T09:00:00Z", "updated", nil)))); err != nil {
			t.Fatalf("intake: %v", err)
		}
	}
	send(1, 1)
	pg, err := w.sink.Read(ctx, p, sub, "", 10, 0)
	if err != nil || len(pg.Events) != 1 {
		t.Fatalf("read: %d events, %v", len(pg.Events), err)
	}
	if err := w.sink.System(ctx, w.wsp, core.Audience{Root: core.PrincipalID(w.owner)}, "watch.paused", string(wt.ID), nil); err != nil {
		t.Fatalf("system event: %v", err)
	}
	st, err := w.sink.Stream(ctx, p, sub, pg.Cursor, true)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	d, err := st.Next(ctx)
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	if err := st.Ack(ctx, d.Cursor); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	send(2, 2)
	w.watches.cfg.Apps, w.watches.cfg.Policy = reg, pol
	if pg, err = w.sink.Read(ctx, p, sub, "", 10, 0); err == nil && len(pg.Events) != 0 {
		t.Fatalf("delivered %d events with no policy", len(pg.Events))
	} else if errors.Is(err, store.ErrBusy) {
		t.Fatalf("read with the stored policy: %v", err)
	}

	for _, pu := range []keywrap.Purpose{keywrap.PurposeEventCursor, keywrap.PurposeTokenSign} {
		if _, err := w.km.Rotate(ctx, w.wsp, pu); err != nil {
			t.Fatalf("rotate %s: %v", pu, err)
		}
	}
	if err := w.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		aad := []byte("aad")
		dek, wrapped, err := w.km.NewDEKIn(ctx, q, w.wsp, aad)
		if err != nil {
			return err
		}
		clear(dek)
		_, err = w.km.OpenDEKIn(ctx, q, w.wsp, wrapped, aad)
		return err
	}); err != nil {
		t.Fatalf("data key in a transaction: %v", err)
	}
}

// A new key version rolls back whole when the transaction that records it fails after the key was stored: neither the
// record nor the stored key stays, and the next rotation takes the same version.
func TestFailedRotationLeavesNoKeyBehind(t *testing.T) {
	kr := newKeyring(t)
	w := newWorldWith(t, store.Options{}, func(st *store.Store) keywrap.KeyWrapper { return keys.Envelope(kr, st) })
	before, err := keys.NewMaterial(w.st).List(w.ctx, keywrap.WorkspaceID(w.wsp))
	if err != nil {
		t.Fatal(err)
	}
	failing := keys.New(w.st, failingPublic{keys.Envelope(kr, w.st)})
	if _, err := failing.Stage(w.ctx, w.wsp, keywrap.PurposeTokenSign); err == nil {
		t.Fatal("staged")
	}
	after, err := keys.NewMaterial(w.st).List(w.ctx, keywrap.WorkspaceID(w.wsp))
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("%d stored keys after the failed rotation, %d before", len(after), len(before))
	}
	if _, err := w.km.Rotate(w.ctx, w.wsp, keywrap.PurposeTokenSign); err != nil {
		t.Fatalf("the next rotation: %v", err)
	}
}

// A data key opened in a transaction that made its key version is cached only if the transaction commits. After a
// rollback the next version gets the same reference with other key material, and a cached entry would open what no
// stored key can.
func TestRolledBackKeyIsNotCached(t *testing.T) {
	kr := newKeyring(t)
	w := newWorldWith(t, store.Options{}, func(st *store.Store) keywrap.KeyWrapper { return keys.Envelope(kr, st) })
	aad, boom := []byte("aad"), errors.New("boom")
	var wrapped keys.Wrapped
	seal := func(open func(context.Context, *store.Queries) error, then error) error {
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			if _, err := w.km.Rotate(store.Join(w.ctx, q), w.wsp, keywrap.PurposeData); err != nil {
				return err
			}
			dek, wr, err := w.km.NewDEKIn(w.ctx, q, w.wsp, aad)
			if err != nil {
				return err
			}
			clear(dek)
			wrapped = wr
			if err := open(w.ctx, q); err != nil {
				return err
			}
			return then
		})
	}
	for name, open := range map[string]func(context.Context, *store.Queries) error{
		"OpenDEKIn": func(ctx context.Context, q *store.Queries) error {
			_, err := w.km.OpenDEKIn(ctx, q, w.wsp, wrapped, aad)
			return err
		},
		"OpenDEK": func(ctx context.Context, q *store.Queries) error {
			_, err := w.km.OpenDEK(store.Join(ctx, q), w.wsp, wrapped, aad)
			return err
		},
	} {
		if err := seal(open, boom); !errors.Is(err, boom) {
			t.Fatalf("%s: %v", name, err)
		}
		k, err := w.km.Rotate(w.ctx, w.wsp, keywrap.PurposeData)
		if err != nil {
			t.Fatal(err)
		}
		if ref := keys.FormatRef(k.Ref); ref != wrapped.KeyRef {
			t.Fatalf("%s: the next version is %s, not %s again", name, ref, wrapped.KeyRef)
		}
		if _, err := w.km.OpenDEK(w.ctx, w.wsp, wrapped, aad); err == nil {
			t.Errorf("%s: a data key of the rolled-back version opened", name)
		}
		if err := seal(open, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.km.OpenDEK(w.ctx, w.wsp, wrapped, aad); err != nil {
			t.Errorf("%s: after the commit: %v", name, err)
		}
	}
}

// A read that can't load the policy because the database is busy fails as something to try again, and the event stays
// queued.
func TestBusyPolicyReadIsWorthRepeating(t *testing.T) {
	w := newWorldWith(t, store.Options{}, func(*store.Store) keywrap.KeyWrapper { return fakes.NewKeyWrapper() })
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	if _, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", batch(wt.Source, 1, 1, false,
		page(issue(1, "2026-12-06T09:00:00Z", "updated", nil)))); err != nil {
		t.Fatal(err)
	}
	was := w.watches.cfg.Policy
	w.watches.cfg.Policy = policy.NewEngine(busyPolicies{})
	_, err := w.sink.Read(w.ctx, p, sub, "", 10, 0)
	if a := core.AnswerOf(err); err == nil || a.Code != problem.Transient || a.RetryAfter != core.BusyRetryAfter {
		t.Fatalf("read: %v, answered %+v", err, a)
	}
	w.watches.cfg.Policy = was
	if pg, err := w.sink.Read(w.ctx, p, sub, "", 10, 0); err != nil || len(pg.Events) != 1 {
		t.Fatalf("the next read: %d events, %v", len(pg.Events), err)
	}
}

// busyPolicies is a policy source whose database has no free connection.
type busyPolicies struct{}

func (busyPolicies) ActivePolicy(context.Context, core.WorkspaceID) (*policy.Policy, error) {
	return nil, store.ErrBusy
}

func (busyPolicies) LatestPolicy(context.Context, core.WorkspaceID) (*policy.Policy, error) {
	return nil, store.ErrBusy
}

func (busyPolicies) PolicyByHash(context.Context, core.WorkspaceID, [32]byte) (*policy.Policy, error) {
	return nil, store.ErrBusy
}

// failingPublic is a key backend that creates keys and then can't read their public half.
type failingPublic struct{ keywrap.KeyWrapper }

func (failingPublic) Public(context.Context, keywrap.KeyRef) (crypto.PublicKey, error) {
	return nil, errors.New("no public key")
}

// A stream asks the policy in the database: with the message of a change lost, the version this gateway remembers would
// go on handing events out.
func TestStreamMeetsThePolicyInTheDatabase(t *testing.T) {
	w := newWorld(t)
	w.sink.cfg.Recheck = 50 * time.Millisecond
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	arrive := func(n int) {
		t.Helper()
		if _, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", batch(wt.Source, uint64(n), 1, false,
			page(issue(n, fmt.Sprintf("2026-12-06T09:00:%02dZ", n), "updated", nil)))); err != nil {
			t.Fatal(err)
		}
	}
	s, err := w.sink.Stream(w.ctx, p, sub, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	arrive(1)
	if _, err := s.Next(ctx); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Latest {
			return core.Decision{Outcome: core.OutcomeDeny}
		}
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	arrive(2)
	short, done := context.WithTimeout(w.ctx, 500*time.Millisecond)
	defer done()
	if d, err := s.Next(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("after the change: %s %v", d.Event, err)
	}
}

// txPolicy allows every source and writes through a transaction of its own, as a lookup's audit entry is.
type txPolicy struct {
	w     *world
	asked []core.SourceID
}

func (p *txPolicy) Deliverable(ctx context.Context, _ core.Principal, _ core.SubscriptionID, src core.SourceID) (Verdict, error) {
	p.asked = append(p.asked, src)
	return Allow, p.w.st.WithWorkspace(ctx, p.w.wsp, func(q *store.Queries) error {
		_, err := q.TeamInviteTTLSet(ctx, 7200, string(p.w.wsp))
		return err
	})
}

// The delivery policy is asked once per source and with no transaction open: what it wrote (the audit entry of a lookup
// it sent) stays when the read itself then fails.
func TestDeliveryPolicyIsAskedOutsideTheTransaction(t *testing.T) {
	w := newWorldWith(t, store.Options{MaxConns: 1, AcquireTimeout: 5 * time.Second},
		func(*store.Store) keywrap.KeyWrapper { return fakes.NewKeyWrapper() })
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	if _, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", batch(wt.Source, 1, 1, false,
		page(issue(1, "2026-12-06T09:00:00Z", "updated", nil), issue(2, "2026-12-06T09:01:00Z", "updated", nil)))); err != nil {
		t.Fatal(err)
	}
	pol := &txPolicy{w: w}
	p.WebSession = "web" // reads without a work session
	w.sink.cfg.Delivery, w.sink.cfg.Taints = pol, failingTaints{}
	if _, err := w.sink.Read(w.ctx, p, sub, "", 10, 0); err == nil {
		t.Fatal("the read did not fail")
	}
	if len(pol.asked) != 1 || pol.asked[0] != wt.Source {
		t.Fatalf("asked %v", pol.asked)
	}
	w.q(func(q *store.Queries) error {
		ws, err := q.GetWorkspace(w.ctx, string(w.wsp))
		if err == nil && (ws.InviteTtlS == nil || *ws.InviteTtlS != 7200) {
			t.Error("what the policy wrote was rolled back with the read")
		}
		return err
	})
}

// failingTaints can't record a read.
type failingTaints struct{ core.TaintTracker }

func (failingTaints) Record(context.Context, *store.Queries, core.WorkspaceID, core.OwnerKey, []core.Ref, core.Taint) error {
	return errors.New("no taints")
}

// systemEvents records the system events sent to it.
type systemEvents struct {
	core.EventSink
	types []string
}

func (s *systemEvents) System(_ context.Context, _ core.WorkspaceID, _ core.Audience, typ, _ string, _ map[string]any) error {
	s.types = append(s.types, typ)
	return nil
}

// A consent change that pauses an app's watches does it in its own transaction: when the change fails they stay
// active, and nobody is told they paused.
func TestPauseRollsBackWithTheConsentChange(t *testing.T) {
	w := newWorldWith(t, store.Options{MaxConns: 1, AcquireTimeout: 5 * time.Second},
		func(*store.Store) keywrap.KeyWrapper { return fakes.NewKeyWrapper() })
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	notices := &systemEvents{EventSink: w.watches.cfg.Events}
	w.watches.cfg.Events = notices
	pause := func(then error) {
		t.Helper()
		err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			n, err := w.watches.PauseForChain(store.Join(w.ctx, q), w.wsp, p.Root(), "", nil, core.PauseConsent)
			if err != nil || n != 1 {
				t.Fatalf("paused %d, %v", n, err)
			}
			if len(notices.types) != 0 {
				t.Fatalf("told before the commit: %+v", notices.types)
			}
			return then
		})
		if !errors.Is(err, then) {
			t.Fatal(err)
		}
	}
	pause(errors.New("the change failed"))
	if st, _ := w.status(p, wt.ID); st != core.WatchActive || len(notices.types) != 0 {
		t.Fatalf("after a failed change: %s, told %+v", st, notices.types)
	}
	pause(nil)
	if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PauseConsent || len(notices.types) != 1 {
		t.Fatalf("after the change: %s %s, told %+v", st, why, notices.types)
	}
}
