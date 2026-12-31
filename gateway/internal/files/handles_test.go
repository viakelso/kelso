package files_test

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type env struct {
	st    *store.Store
	db    *testkit.DB
	clock *testkit.Clock
	km    *keys.Manager
	kw    *fakes.KeyWrapper
	h     *files.Handles
	wsp   core.WorkspaceID
	owner core.PrincipalID
}

func setup(t *testing.T) *env {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &env{st: st, db: db, clock: testkit.NewClock(t0)}
	kw := fakes.NewKeyWrapper()
	e.km, e.kw = keys.New(st, kw, keys.WithClock(e.clock.Now)), kw
	res, err := st.Bootstrap(context.Background(), store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice", Provision: e.km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	e.wsp, e.owner = core.WorkspaceID(res.WorkspaceID), core.PrincipalID(res.OwnerID)
	e.h, err = files.NewHandles(files.HandlesConfig{Tx: st.WithWorkspace, Keys: e.km, Wrapper: kw, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var (
	chainA = core.Chain{IDs: []core.PrincipalID{"usr_alice", "agt_a"}}
	chainB = core.Chain{IDs: []core.PrincipalID{"usr_alice", "agt_b"}}
)

// by is a caller of chain c with no access of its own, as a web session is.
func (e *env) by(c core.Chain) core.Principal { return core.Principal{Workspace: e.wsp, Chain: c} }

func (e *env) create(t *testing.T, jkt string, ttl time.Duration) core.FileHandle {
	t.Helper()
	return e.createFor(t, "", jkt, ttl)
}

func (e *env) createFor(t *testing.T, access core.FamilyID, jkt string, ttl time.Duration) core.FileHandle {
	t.Helper()
	ctx := context.Background()
	sealed, err := e.h.Seal(ctx, e.wsp, "call_1", []byte(`{"con":"c","op":"o","v":1,"input":{"id":"CANARY-INPUT"}}`))
	if err != nil {
		t.Fatal(err)
	}
	fh, err := e.h.Create(ctx, nil, e.wsp, core.FileHandleSpec{Call: "call_1", Access: access, Chain: chainA, DPoPJKT: jkt,
		InputSealed: sealed, Targets: map[string][]string{"project": {"P1"}},
		Fingerprint: core.FileFingerprint{Size: 10, Type: "text/plain", Version: "v1"},
		ExpiresAt:   e.clock.Now().Add(ttl)})
	if err != nil {
		t.Fatal(err)
	}
	return fh
}

func code(err error) problem.Code { return kelso.CodeOf(err) }

func TestHandlesBinding(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	fh := e.create(t, "jkt-1", core.FileHandleTTL)

	// Another chain, another key and an unknown id are all not_found, and none counts an attempt.
	for name, try := range map[string]func() error{
		"other chain": func() error { _, err := e.h.Claim(ctx, e.by(chainB), fh.ID, "jkt-1"); return err },
		"other key":   func() error { _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, "jkt-2"); return err },
		"no key":      func() error { _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); return err },
		"unknown":     func() error { _, err := e.h.Claim(ctx, e.by(chainA), "fh_unknown", "jkt-1"); return err },
		"malformed":   func() error { _, err := e.h.Claim(ctx, e.by(chainA), "x", "jkt-1"); return err },
	} {
		if c := code(try()); c != problem.NotFound {
			t.Errorf("%s: %s", name, c)
		}
	}
	c, err := e.h.Claim(ctx, e.by(chainA), fh.ID, "jkt-1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Attempt != 1 || c.Call != "call_1" || c.Targets["project"][0] != "P1" || c.Fingerprint.Version != "v1" {
		t.Fatalf("claim %+v", c)
	}
	in, err := e.h.Open(ctx, e.wsp, c.Call, c.InputSealed)
	if err != nil || !bytes.Contains(in, []byte("CANARY-INPUT")) {
		t.Fatalf("open: %v", err)
	}
	// The sealed input is bound to its call.
	if _, err := e.h.Open(ctx, e.wsp, "call_2", c.InputSealed); err == nil {
		t.Fatal("opened under another call")
	}
}

// A handle needs its access, chain and key (25 Handles). The /v1 and /mcp tokens of one access are two families and fetch
// the same handle; the same agent under another access doesn't, nor does another agent that the same sign-in lent.
func TestHandlesAcrossTokenFamilies(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	family := func(parent *string, jkt, resource string) core.FamilyID {
		id := ids.New(ids.PrefixFamily)
		root := string(e.owner)
		err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(e.wsp), ID: id,
				PrincipalID: string(e.owner), ParentFamilyID: parent, RootPrincipalID: &root, Level: "standard",
				Scopes: []string{"ops:read"}, Constraints: json.RawMessage(`{}`), DpopJkt: &jkt, Resource: &resource,
				ExpiresAt: e.clock.Now().Add(time.Hour)})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return core.FamilyID(id)
	}
	pr := func(f, access core.FamilyID, chain core.Chain) core.Principal {
		return core.Principal{Workspace: e.wsp, ID: chain.IDs[len(chain.IDs)-1], DPoP: true, Family: f, Access: access, Chain: chain}
	}
	const v1, mcp = "https://gw.test/v1", "https://gw.test/mcp"
	access := family(nil, "jkt-k", v1)
	parent, other := string(access), family(nil, "jkt-k", v1)
	login := pr(access, access, chainA)

	jkt, err := e.h.JKT(ctx, login)
	if err != nil || jkt != "jkt-k" {
		t.Fatalf("JKT = %q %v", jkt, err)
	}
	fh := e.createFor(t, login.Access, jkt, core.FileHandleTTL)
	for name, p := range map[string]core.Principal{
		"other key":                          pr(family(&parent, "jkt-other", mcp), access, chainA),
		"other agent lent by the same login": pr(family(&parent, "jkt-k", v1), access, chainB),
		"other access of the same agent":     pr(other, other, chainA),
	} {
		k, err := e.h.JKT(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.h.Claim(ctx, p, fh.ID, k); code(err) != problem.NotFound {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A web session of the same person has no access.
	if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, jkt); code(err) != problem.NotFound {
		t.Errorf("no access: %v", err)
	}
	exchanged := pr(family(&parent, "jkt-k", mcp), access, chainA)
	k, err := e.h.JKT(ctx, exchanged)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := e.h.Claim(ctx, exchanged, fh.ID, k); err != nil || c.Attempt != 1 {
		t.Fatalf("the /mcp token of the same access: %+v %v", c, err)
	}
}

// A handle without an access, as an older gateway writes it, is still fetched by a token of its chain and key.
func TestHandleWithoutAnAccess(t *testing.T) {
	e := setup(t)
	fh := e.create(t, "jkt-1", core.FileHandleTTL)
	p := e.by(chainA)
	p.Access = "fam_any"
	if _, err := e.h.Claim(context.Background(), p, fh.ID, "jkt-1"); err != nil {
		t.Fatal(err)
	}
}

func TestHandlesAttemptsAndSuccess(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	fh := e.create(t, "", core.FileHandleTTL)
	for i := 1; i <= core.FileHandleMaxAttempts; i++ {
		c, err := e.h.Claim(ctx, e.by(chainA), fh.ID, "")
		if err != nil || c.Attempt != i {
			t.Fatalf("attempt %d: %+v %v", i, c, err)
		}
		// While the attempt is open, no other fetch starts, and only this attempt can end.
		want := problem.Conflict
		if i == core.FileHandleMaxAttempts {
			want = problem.FileHandleGone // the last attempt is open: none is left
		}
		if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); code(err) != want {
			t.Fatalf("claim during attempt %d: %v", i, err)
		}
		if err := e.h.Finish(ctx, e.wsp, fh.ID, i+1, core.FileFailed); code(err) != problem.Conflict {
			t.Fatalf("finish of another attempt: %v", err)
		}
		if err := e.h.Finish(ctx, e.wsp, fh.ID, i, core.FileFailed); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); code(err) != problem.FileHandleGone {
		t.Fatalf("fourth attempt: %v", err)
	}

	used := e.create(t, "", core.FileHandleTTL)
	if _, err := e.h.Claim(ctx, e.by(chainA), used.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.h.MarkTainted(ctx, e.wsp, used.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.h.Finish(ctx, e.wsp, used.ID, 1, core.FileDelivered); err != nil {
		t.Fatal(err)
	}
	if err := e.h.Finish(ctx, e.wsp, used.ID, 1, core.FileDelivered); code(err) != problem.Conflict {
		t.Fatalf("second finish: %v", err)
	}
	if _, err := e.h.Claim(ctx, e.by(chainA), used.ID, ""); code(err) != problem.FileHandleGone {
		t.Fatalf("used handle: %v", err)
	}
}

func TestHandlesExpiry(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	fh := e.create(t, "", time.Minute)
	e.clock.Advance(time.Minute)
	if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); code(err) != problem.FileHandleGone {
		t.Fatalf("expired: %v", err)
	}
	if n, err := e.h.Sweep(ctx, e.wsp); err != nil || n != 1 {
		t.Fatalf("sweep %d %v", n, err)
	}
	if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); code(err) != problem.NotFound {
		t.Fatalf("swept: %v", err)
	}
	// Never longer than the TTL, never in the past.
	_, err := e.h.Create(ctx, nil, e.wsp, core.FileHandleSpec{Call: "c", Chain: chainA, InputSealed: []byte{1},
		ExpiresAt: e.clock.Now().Add(core.FileHandleTTL + time.Second)})
	if err == nil {
		t.Fatal("handle past the TTL created")
	}
}

func TestHandlesConcurrentClaims(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	fh := e.create(t, "", core.FileHandleTTL)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.h.Claim(ctx, e.by(chainA), fh.ID, ""); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	// One attempt at a time: of concurrent fetches exactly one starts.
	if ok != 1 {
		t.Fatalf("%d claims succeeded", ok)
	}
}

func TestFleet(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	zero := uint32(0)
	fl := func(name string, proto *uint32) *files.Fleet {
		f, err := files.NewFleet(files.FleetConfig{Tx: e.st.WithWorkspace, Workspace: e.wsp, Instance: name,
			Release: "test", FileProtocol: proto, Clock: e.clock})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	a := fl("a", nil)
	// No row yet: not ready (fail closed).
	if a.Ready(ctx) {
		t.Fatal("ready before any heartbeat")
	}
	if err := a.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute) // past the cache
	if !a.Ready(ctx) {
		t.Fatal("not ready with only instances that speak the file protocol")
	}
	// Another instance with the file protocol is live but this one's own row went stale: not ready.
	b := fl("b", nil)
	e.clock.Advance(files.FleetLive + time.Second)
	if err := b.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if a.Ready(ctx) {
		t.Fatal("ready without a live row of its own")
	}
	if err := a.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if !a.Ready(ctx) {
		t.Fatal("not ready after its own heartbeat")
	}
	// An instance at file protocol 0 stands in for one that rolls back to a build without the file protocol while
	// writing rows; a build from before file downloads writes none (see Fleet).
	old := fl("old", &zero)
	if err := old.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	if err := a.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if a.Ready(ctx) {
		t.Fatal("ready with a live instance without the file protocol")
	}
	// The old instance goes quiet: after FleetLive it no longer counts.
	e.clock.Advance(files.FleetLive)
	if err := a.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if !a.Ready(ctx) {
		t.Fatal("a stale instance without the file protocol still counts")
	}

	brokers := brokerProto{"brk_new": 1, "brk_old": 0}
	g := files.Gate{Fleet: a, Brokers: brokers}
	if err := g.DownloadsReady(ctx, e.wsp, "brk_new"); err != nil {
		t.Fatal(err)
	}
	for _, b := range []core.BrokerID{"brk_old", "brk_gone"} {
		if c := code(g.DownloadsReady(ctx, e.wsp, b)); c != problem.BrokerUpgradeNeeded {
			t.Errorf("%s: %s", b, c)
		}
	}
}

type brokerProto map[core.BrokerID]uint32

func (b brokerProto) FileProtocol(_ core.WorkspaceID, brk core.BrokerID) (uint32, bool) {
	v, ok := b[brk]
	return v, ok
}
