package pool

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	poolcases "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/poolwire"
)

// These tests carry the frames themselves, so that they can stop the pool between any two steps. What a gateway may ask of a
// pool is in conformance/pool, which cmd/kelso-broker runs with the whole process.

const (
	app        = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	workspaceA = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	workspaceB = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	con        = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// rig is a pool's folder with what outlives a crash, and the gateway beside it.
type rig struct {
	t    *testing.T
	f    *poolcases.Fake
	dir  string
	id   *tunnel.Identity
	join *tunnel.Joined
	gate poolcases.PoolGateway

	open      func(context.Context, *Opened) (Runner, error) // nil: idle
	keys      func(Backend) Backend
	now       func() time.Time
	http      *http.Client
	endingFor *time.Duration
}

func newRig(t *testing.T) *rig {
	t.Helper()
	f := poolcases.Start(t)
	g := f.PoolGateway(t)
	id, err := tunnel.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	j := &tunnel.Join{Gateway: &tunnel.Gateway{URL: g.URL, GID: g.Identity, RootCAs: g.RootCAs}, ID: id, Token: g.Token,
		TrustBundleHash: g.TrustBundleHash, Version: "0.0.0-test", Pool: true}
	res, err := j.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, f: f, dir: filepath.Join(t.TempDir(), "pool"), id: id, join: res, gate: g}
	if err := os.Mkdir(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := localfile.Create(filepath.Join(r.dir, "keyring")); err != nil {
		t.Fatal(err)
	}
	reg, err := OpenRegister(filepath.Join(r.dir, "pool.db"), id.BrokerID(), true)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing here may depend on how full the disk of the machine is.
	if err := errors.Join(reg.AllowApp(app, true), reg.SetLimits(Limits{Stores: 500, Pending: 20}), reg.Close()); err != nil {
		t.Fatal(err)
	}
	return r
}

// at is the same pool with another folder.
func (r *rig) at(dir string) *rig {
	c := *r
	c.dir = dir
	return &c
}

// copied is the pool with a copy of its folder as it is now: what a crash at this moment leaves, or a backup.
func (r *rig) copied() *rig {
	r.t.Helper()
	dir := filepath.Join(r.t.TempDir(), "pool")
	if err := os.CopyFS(dir, os.DirFS(r.dir)); err != nil {
		r.t.Fatal(err)
	}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(path, 0o700) //nolint:gosec // G302, G122: a folder of this test alone
		}
		return os.Chmod(path, 0o600) //nolint:gosec // G122: a folder of this test alone
	}); err != nil {
		r.t.Fatal(err)
	}
	return r.at(dir)
}

func (r *rig) keyring() *localfile.Keyring {
	r.t.Helper()
	kr, err := localfile.New(filepath.Join(r.dir, "keyring"))
	if err != nil {
		r.t.Fatal(err)
	}
	return kr
}

type idle struct{ caughtUp func() error }

func (r idle) CaughtUp() error {
	if r.caughtUp != nil {
		return r.caughtUp()
	}
	return nil
}
func (idle) Run(ctx context.Context) error { <-ctx.Done(); return nil }
func (idle) Close()                        {}

// peer is a pool that runs, with a connection whose other end is the test.
type peer struct {
	t *testing.T
	r *rig
	p *Pool
	l *link
}

// start opens the pool on its folder and connects it.
func (r *rig) start() *peer {
	r.t.Helper()
	reg, err := OpenRegister(filepath.Join(r.dir, "pool.db"), r.id.BrokerID(), false)
	if err != nil {
		r.t.Fatal(err)
	}
	reg.free = func() (uint64, error) { return 1 << 50, nil }
	tb, err := tunnel.ReadTrustBundle(r.join.TrustBundle)
	if err != nil {
		r.t.Fatal(err)
	}
	certs, err := tunnel.NewCertificates(r.id, r.join.Certificate, tb.BrokerCA, nil, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	var keys Backend = r.keyring()
	if r.keys != nil {
		keys = r.keys(keys)
	}
	open := r.open
	if open == nil {
		open = func(context.Context, *Opened) (Runner, error) { return idle{}, nil }
	}
	p, err := New(Config{Dir: r.dir, Identity: r.id, Gateway: &tunnel.Gateway{URL: r.gate.URL, GID: r.gate.Identity, RootCAs: r.gate.RootCAs},
		Certificates: certs.ForPool(), Keys: keys, Register: reg, Open: open, Now: r.now, HTTP: r.http, EndingFor: r.endingFor})
	if err != nil {
		r.t.Fatal(err)
	}
	life, end := context.WithCancel(context.Background())
	p.life = life
	c := &peer{t: r.t, r: r, p: p}
	r.t.Cleanup(func() { c.stop(); end() })
	c.connect()
	return c
}

// connect replaces the connection.
func (c *peer) connect() {
	if c.l != nil {
		c.l.end(errors.New("the test ended it"))
		c.p.finish(c.l)
	}
	ctx, end := context.WithCancelCause(context.Background())
	l := &link{epoch: 1, nonce: make([]byte, poolwire.NonceSize), ctx: ctx, end: end}
	if c.l != nil {
		l.epoch = c.l.epoch + 1
	}
	_, _ = rand.Read(l.nonce)
	l.moved = sync.NewCond(&l.mu)
	context.AfterFunc(ctx, func() { l.mu.Lock(); defer l.mu.Unlock(); l.moved.Broadcast() })
	c.l = l
	c.p.begin(l)
}

// stop ends the pool. It can be repeated.
func (c *peer) stop() {
	if c.p == nil {
		return
	}
	c.l.end(nil)
	_ = c.p.shutdown(nil)
	_ = c.p.c.Register.Close()
	c.p = nil
}

// next waits for the pool's next frame.
func (c *peer) next() *brokerv1.PoolFrame {
	c.t.Helper()
	for limit := time.Now().Add(20 * time.Second); time.Now().Before(limit); time.Sleep(time.Millisecond) {
		c.l.mu.Lock()
		if len(c.l.queue) > 0 {
			fr := c.l.queue[0]
			c.l.queue, c.l.size = c.l.queue[1:], 0
			c.l.moved.Broadcast()
			c.l.mu.Unlock()
			return fr
		}
		c.l.mu.Unlock()
	}
	c.t.Fatal("the pool says nothing")
	return nil
}

func (c *peer) refused(want brokerv1.StoreRefusal_Code) {
	c.t.Helper()
	if fr := c.next(); fr.GetRefusal().GetCode() != want {
		c.t.Fatalf("%v, want %v", fr, want)
	}
}

func (c *peer) refuse(ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: code}}})
}

// both waits for what two stores say when the pool connects, in either order: one is offered and one stands.
func (c *peer) both() {
	c.t.Helper()
	a, b := c.next(), c.next()
	if a.GetOffer() == nil {
		a, b = b, a
	}
	if a.GetOffer() == nil || b.GetStanding() == nil {
		c.t.Fatalf("%v and %v, want an offer and a standing", a, b)
	}
}

// settled is how a store stands when its lane has done everything.
func (c *peer) settled(workspace string) Status {
	c.t.Helper()
	for limit := time.Now().Add(20 * time.Second); time.Now().Before(limit); time.Sleep(time.Millisecond) {
		c.p.mu.Lock()
		t := c.p.members[workspace]
		busy := t != nil && t.running
		c.p.mu.Unlock()
		if busy {
			continue
		}
		all, err := c.p.Stores()
		if err != nil {
			c.t.Fatal(err)
		}
		for _, s := range all {
			if s.Workspace == workspace {
				return s
			}
		}
		return Status{}
	}
	c.t.Fatal("the lane doesn't end")
	return Status{}
}

// wish has the gateway ask for the store of a workspace of any app, "" for an ordinary one.
func (c *peer) wish(workspace, of string) { c.wishAfter(workspace, of, "") }

func (c *peer) wishAfter(workspace, of, after string) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: &brokerv1.EnrolStore{Workspace: workspace, App: of, After: after}}})
}

func (c *peer) enrol(workspace string) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: &brokerv1.EnrolStore{Workspace: workspace, App: app}}})
}

func (c *peer) offered() *brokerv1.StoreOffer {
	c.t.Helper()
	fr := c.next()
	if fr.GetOffer() == nil {
		c.t.Fatalf("%v, want an offer", fr)
	}
	return fr.GetOffer()
}

func (c *peer) bind(o *brokerv1.StoreOffer) {
	c.t.Helper()
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: c.r.f.Binding(c.t, o)}})
}

func (c *peer) standing() *brokerv1.StoreStanding {
	c.t.Helper()
	fr := c.next()
	if fr.GetStanding() == nil {
		c.t.Fatalf("%v, want a standing", fr)
	}
	return fr.GetStanding()
}

func (c *peer) word(ref *brokerv1.StoreRef, l poolwire.List) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: ref, Highest: l.Highest,
		Orders: orders(l), Parts: 1, Digest: l.Digest()}}})
}

func orders(l poolwire.List) []*brokerv1.Retirement { return toWire(l.Retired) }

func (c *peer) caughtUp(ref *brokerv1.StoreRef, l poolwire.List) {
	c.t.Helper()
	c.word(ref, l)
	if fr := c.next(); fr.GetCaughtUp().GetStore().GetEnrolmentId() != ref.GetEnrolmentId() {
		c.t.Fatalf("%v, want %s to have caught up", fr, ref.GetWorkspace())
	}
}

// inUse enrols a store and lets it catch up.
func (c *peer) inUse(workspace string) *brokerv1.StoreRef {
	c.t.Helper()
	c.enrol(workspace)
	c.bind(c.offered())
	ref := c.standing().GetStore()
	c.caughtUp(ref, poolwire.List{})
	return ref
}

func (c *peer) store(workspace string) *store.Store {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	return c.p.members[workspace].st // the lane is idle once it has answered
}

// signIn stores a credential, and returns its number.
func (c *peer) signIn(workspace string) uint64 {
	c.t.Helper()
	st := c.store(workspace)
	if err := st.Update(func(tx *store.Tx) error {
		return tx.PutRecord(brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: con, Connector: "github", Major: 1, Slots: []string{"default"},
			Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "service.invalid", PathPrefix: "/"}}}, Scope: "shared", Status: "active",
			Ceiling: brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: "deny", MCP: "deny", Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}})
	}); err != nil {
		c.t.Fatal(err)
	}
	n, err := st.NewGeneration()
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := st.CommitRotated(context.Background(), store.Credential{Connection: con, Slot: "default", Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("not a real token")), Generation: n}, 0); err != nil {
		c.t.Fatal(err)
	}
	return n
}

func (c *peer) opens(workspace string) bool {
	c.t.Helper()
	_, err := c.store(workspace).Credential(context.Background(), con, "default")
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		c.t.Fatal(err)
	}
	return err == nil
}

func (r *rig) folder(workspace string) string { return filepath.Join(r.dir, storesDir, workspace) }

func (r *rig) entry(workspace string) Entry {
	r.t.Helper()
	reg, err := OpenRegister(filepath.Join(r.dir, "pool.db"), r.id.BrokerID(), false)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()
	e, _, err := reg.Get(workspace)
	if err != nil {
		r.t.Fatal(err)
	}
	return e
}

// registered is the enrolment in the register of a running pool.
func registered(t *testing.T, p *Pool, workspace string) Entry {
	t.Helper()
	e, _, err := p.c.Register.Get(workspace)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (r *rig) remove(names ...string) {
	r.t.Helper()
	for _, n := range names {
		if err := os.RemoveAll(filepath.Join(r.dir, n)); err != nil {
			r.t.Fatal(err)
		}
	}
}

// take copies files from another copy of the pool.
func (r *rig) take(from *rig, names ...string) {
	r.t.Helper()
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(from.dir, n))
		if err == nil {
			err = os.MkdirAll(filepath.Dir(filepath.Join(r.dir, n)), 0o700)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(r.dir, n), b, 0o600) //nolint:gosec // G703: a folder of this test alone
		}
		if err != nil {
			r.t.Fatal(err)
		}
	}
}

// A crash between any two steps of an enrolment leaves something that the next start goes on with, as the same store.
func TestEnrollingGoesOnAfterACrash(t *testing.T) {
	r := newRig(t)
	c := r.start()
	if _, err := c.p.c.Register.Reserve(workspaceA, app, ""); err != nil {
		t.Fatal(err)
	}
	c.stop()
	reserved := r.copied()
	c = r.start() // the enrolment is there, so it offers unasked
	first := c.offered()
	offered := r.copied()
	c.bind(first)
	c.standing()
	bound := r.copied()
	c.stop()

	in := func(names ...string) (out []string) {
		for _, n := range names {
			out = append(out, filepath.Join(storesDir, workspaceA, n))
		}
		return out
	}
	for name, tc := range map[string]struct {
		from  *rig     // whose register it is
		files []string // of the store's folder, that were written by then
		same  bool     // the store has its identity already
		gone  bool     // it was being dropped, so the enrolment is a new one
	}{
		"only its place":       {from: reserved},
		"an identity":          {from: reserved, files: in(identityFile), same: true},
		"a broker id":          {from: offered, files: in(identityFile), same: true},
		"an enrolment":         {from: offered, files: in(identityFile, enrolmentFile), same: true},
		"a certificate":        {from: offered, files: in(identityFile, enrolmentFile, certFile), same: true},
		"a binding":            {from: offered, files: in(identityFile, enrolmentFile, certFile, bindingFile), same: true},
		"a store":              {from: offered, files: in(identityFile, enrolmentFile, certFile, bindingFile, storeFile), same: true},
		"half-written files":   {from: offered, files: in(identityFile, enrolmentFile), same: true},
		"a half-made identity": {from: reserved},
		"a dropped one":        {from: offered, gone: true},
		"a half-dropped one":   {from: offered, files: in(enrolmentFile, certFile), gone: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := *tc.from.copied()
			r.t = t
			r.remove(storesDir)
			r.take(bound, tc.files...)
			if name == "half-written files" || name == "a half-made identity" {
				if err := errors.Join(os.MkdirAll(r.folder(workspaceA), 0o700), os.WriteFile(filepath.Join(r.folder(workspaceA), identityFile+".new"), []byte("{"), 0o600),
					os.WriteFile(filepath.Join(r.folder(workspaceA), bindingFile+".new"), []byte("{"), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			c := r.start()
			if tc.gone {
				c.enrol(workspaceA) // nothing is left that offers itself
			}
			o := c.offered()
			if (o.GetStore().GetEnrolmentId() == first.GetStore().GetEnrolmentId()) == tc.gone || (o.GetStore().GetBrokerId() == first.GetStore().GetBrokerId()) != tc.same {
				t.Fatalf("offered as %v, before the crash as %v", o.GetStore(), first.GetStore())
			}
			c.bind(o)
			ref := c.standing().GetStore()
			c.caughtUp(ref, poolwire.List{})
			c.signIn(workspaceA)
			c.stop()
			if e := r.entry(workspaceA); e.State != Bound {
				t.Fatalf("state %d, want bound", e.State)
			}
			c = r.start()
			if s := c.standing(); s.GetHighest() != 1 {
				t.Fatalf("the store stands at %d, want its sign-in", s.GetHighest())
			}
		})
	}
}

// An enrolment is dropped only while it holds nothing. If there is a store, its missing identity is a loss that the host must see:
// the register may be the older one.
func TestAStoreWithoutItsIdentityIsNotDropped(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.enrol(workspaceA)
	o := c.offered()
	offered := r.copied()
	c.bind(o)
	c.caughtUp(c.standing().GetStore(), poolwire.List{})
	c.stop()
	r.take(offered, "pool.db")
	r.remove(filepath.Join(storesDir, workspaceA, identityFile))
	c = r.start()
	c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
	c.enrol(workspaceA)
	c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
	if _, err := os.Stat(filepath.Join(r.folder(workspaceA), storeFile)); err != nil {
		t.Error(err)
	}
}

// Only the register comes back from an older backup, from when the store of workspaceA was offered but not bound. The store has
// been used since. The gateway may not know it any more, and that must not cost it anything. The host takes it up again.
func TestAnOlderRegisterDoesNotDropAStoreInUse(t *testing.T) {
	r := newRig(t)
	c := r.start()
	other := c.inUse(workspaceB)
	c.signIn(workspaceB)
	c.enrol(workspaceA)
	o := c.offered()
	before := r.copied()
	c.bind(o)
	ref := c.standing().GetStore()
	c.caughtUp(ref, poolwire.List{})
	c.signIn(workspaceA)
	c.stop()
	r.take(before, "pool.db")

	in := filepath.Join(storesDir, workspaceA)
	for name, damage := range map[string]func(*testing.T, *rig){
		"the store as it was": func(*testing.T, *rig) {},
		"no store, but its keys": func(_ *testing.T, r *rig) {
			r.remove(filepath.Join(in, storeFile))
		},
		"a store that can't be read": func(t *testing.T, r *rig) {
			if err := os.WriteFile(filepath.Join(r.dir, in, storeFile), bytes.Repeat([]byte("damaged "), 4096), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for _, code := range []brokerv1.StoreRefusal_Code{brokerv1.StoreRefusal_CODE_UNKNOWN, brokerv1.StoreRefusal_CODE_REMOVED} {
			t.Run(name+" "+code.String(), func(t *testing.T) {
				r := *r.copied()
				r.t = t
				damage(t, &r)
				files := r.list(in)
				c := r.start()
				c.both()
				c.refuse(ref, code)
				lost := name != "the store as it was"
				if s := c.settled(workspaceA); s.State != "reserved" || !strings.Contains(s.Trouble, "pool store adopt") ||
					strings.Contains(s.Trouble, "pool store reset") != lost {
					t.Errorf("%+v, want it closed, and the host told of the way out", s)
				}
				if got := r.list(in); !slices.Equal(got, files) {
					t.Fatalf("files %v, want %v", got, files)
				}
				c.caughtUp(other, poolwire.List{Highest: 1})
				if !c.opens(workspaceB) {
					t.Error("the other workspace's credential is gone")
				}
				// A binding doesn't open it either: that is for the host to decide.
				c.bind(o)
				c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)

				if lost {
					if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, errLost) {
						t.Fatalf("adopted without its store: %v", err)
					}
					if got := r.list(in); !slices.Equal(got, files) {
						t.Errorf("files %v, want %v", got, files)
					}
					c.beginsAnew(o)
					c.caughtUp(other, poolwire.List{Highest: 1})
					if !c.opens(workspaceB) {
						t.Error("the other workspace's credential is gone")
					}
					return
				}
				if err := c.p.Reset(context.Background(), workspaceA); !errors.Is(err, errUsed) {
					t.Fatalf("a store that is there begins anew: %v", err)
				}
				if err := c.p.Adopt(context.Background(), workspaceA); err != nil {
					t.Fatal(err)
				}
				if s := c.standing(); s.GetStore().GetEnrolmentId() != ref.GetEnrolmentId() || s.GetHighest() != 1 {
					t.Fatalf("%v, want the same store", s)
				}
				c.caughtUp(ref, poolwire.List{Highest: 1})
				if !c.opens(workspaceA) {
					t.Error("the credential is gone")
				}
				if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, ErrConflict) {
					t.Errorf("a second time: %v, want ErrConflict", err)
				}
			})
		}
	}
}

// A store's folder tells which workspace and which pool it is of. The host's commands take in no other one's, whatever is in it.
func TestAFolderOfAnotherWorkspaceOrPoolIsNotTakenIn(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.stop()
	for name, damage := range map[string]func(r *rig){
		"another workspace's": func(r *rig) {
			if err := os.CopyFS(r.folder(workspaceB), os.DirFS(r.folder(workspaceA))); err != nil {
				t.Fatal(err)
			}
		},
		"another pool's": func(r *rig) {
			if err := os.CopyFS(r.folder(workspaceB), os.DirFS(r.folder(workspaceA))); err != nil {
				t.Fatal(err)
			}
			var n enrolmentNote
			path := filepath.Join(r.folder(workspaceB), enrolmentFile)
			if err := readJSON(path, &n); err != nil {
				t.Fatal(err)
			}
			n.Workspace, n.Pool = workspaceB, "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"
			if err := writeJSON(path, n); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := r.copied()
			r.t = t
			damage(r)
			files := r.list(filepath.Join(storesDir, workspaceB))
			c := r.start()
			for what, do := range map[string]func(context.Context, string) error{"adopt": c.p.Adopt, "reset": c.p.Reset} {
				if err := do(context.Background(), workspaceB); !errors.Is(err, errFiles) || !strings.Contains(err.Error(), "another workspace's or another pool's") {
					t.Errorf("%s: %v, want it refused as another's", what, err)
				}
			}
			if got := r.list(filepath.Join(storesDir, workspaceB)); !slices.Equal(got, files) {
				t.Errorf("files %v, want %v", got, files)
			}
			if s := c.settled(workspaceB); s.Workspace != "" && s.State == "bound" {
				t.Errorf("%+v, want no such store", s)
			}
		})
	}
}

// beginsAnew resets the store of an offer, and uses it.
func (c *peer) beginsAnew(was *brokerv1.StoreOffer) {
	c.t.Helper()
	if err := c.p.Reset(context.Background(), was.GetStore().GetWorkspace()); err != nil {
		c.t.Fatal(err)
	}
	o := c.offered()
	if !proto.Equal(o.GetStore(), was.GetStore()) {
		c.t.Fatalf("offered as %v, want %v: the gateway takes no other", o.GetStore(), was.GetStore())
	}
	c.bind(o)
	if s := c.standing(); s.GetHighest() != 0 {
		c.t.Fatalf("%v, want an empty store", s)
	}
	c.caughtUp(o.GetStore(), poolwire.List{Highest: 1})
	if c.opens(o.GetStore().GetWorkspace()) {
		c.t.Error("a credential from before")
	}
	if n := c.signIn(o.GetStore().GetWorkspace()); n != 2 {
		c.t.Errorf("sign-in %d, want the one after what the gateway knows", n)
	}
	if e := registered(c.t, c.p, o.GetStore().GetWorkspace()); e.State != Bound {
		c.t.Errorf("state %d, want bound", e.State)
	} else if n := len(c.p.keys.Versions(keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential)); n != 1 {
		c.t.Errorf("%d keys, want the new store's alone", n)
	}
	if err := c.p.Reset(context.Background(), o.GetStore().GetWorkspace()); !errors.Is(err, ErrConflict) {
		c.t.Errorf("a store in use begins anew: %v", err)
	}
}

// The register and the stores come from a backup that was taken between the offer and the binding. The keys are the present ones.
func TestBeginningAStoreAnewAfterABackupWithoutIt(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.enrol(workspaceA)
	o := c.offered()
	before := r.copied()
	c.bind(o)
	c.caughtUp(c.standing().GetStore(), poolwire.List{})
	c.signIn(workspaceA)
	c.stop()
	before.take(r, "keyring")
	for name, prepare := range map[string]func(*rig){
		"with its enrolment": func(*rig) {},
		"without its enrolment": func(r *rig) {
			r.remove("pool.db")
			reg, err := OpenRegister(filepath.Join(r.dir, "pool.db"), r.id.BrokerID(), true)
			if err := errors.Join(err, reg.AllowApp(app, true), reg.Close()); err != nil {
				t.Fatal(err)
			}
		},
		"without its note": func(r *rig) { r.remove(filepath.Join(storesDir, workspaceA, enrolmentFile)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := *before.copied()
			r.t = t
			prepare(&r)
			c := r.start()
			if name != "without its enrolment" {
				c.bind(c.offered())
				c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
				if s := c.settled(workspaceA); !strings.Contains(s.Trouble, "pool store reset") {
					t.Errorf("%+v, want the host told of the way out", s)
				}
			}
			if name != "without its note" {
				if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, errLost) {
					t.Fatalf("adopted without its store: %v", err)
				}
			}
			c.beginsAnew(o)
		})
	}
	t.Run("without its folder", func(t *testing.T) { // nothing can go on as the same enrolment
		r := *before.copied()
		r.t = t
		r.remove(storesDir)
		c := r.start()
		c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
		space := keywrap.WorkspaceID(registered(t, c.p, workspaceA).KeySpace)
		if err := c.p.Reset(context.Background(), workspaceA); err != nil {
			t.Fatal(err)
		}
		c.enrol(workspaceA)
		if again := c.offered(); again.GetStore().GetEnrolmentId() == o.GetStore().GetEnrolmentId() {
			t.Error("the enrolment is still there")
		}
		if c.p.hasKeys(space) {
			t.Error("its keys are left behind")
		}
	})
	t.Run("the gateway doesn't want it", func(t *testing.T) {
		r := *before.copied()
		r.t = t
		c := r.start()
		c.bind(c.offered())
		c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
		space := keywrap.WorkspaceID(registered(t, c.p, workspaceA).KeySpace)
		if err := c.p.Reset(context.Background(), workspaceA); err != nil {
			t.Fatal(err)
		}
		c.refuse(c.offered().GetStore(), brokerv1.StoreRefusal_CODE_UNKNOWN)
		if s := c.settled(workspaceA); s != (Status{}) {
			t.Errorf("%+v, want its place free", s)
		}
		if c.p.hasKeys(space) {
			t.Error("its keys are left behind")
		}
	})
}

// An older register names an enrolment that was dropped since, and the folder is the next one's.
func TestAnOlderRegisterNamesADroppedEnrolment(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.enrol(workspaceA)
	first := c.offered()
	old := r.copied()
	c.refuse(first.GetStore(), brokerv1.StoreRefusal_CODE_UNKNOWN)
	c.enrol(workspaceA)
	o := c.offered()
	offered := r.copied()
	c.bind(o)
	c.caughtUp(c.standing().GetStore(), poolwire.List{})
	c.signIn(workspaceA)
	c.stop()
	in := filepath.Join(storesDir, workspaceA)

	refused := func(t *testing.T, r *rig) *peer {
		r.t = t
		r.take(old, "pool.db")
		files := r.list(in)
		c := r.start()
		c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
		c.refuse(first.GetStore(), brokerv1.StoreRefusal_CODE_UNKNOWN)
		if s := c.settled(workspaceA); s.State != "reserved" || !strings.Contains(s.Trouble, "pool store adopt") {
			t.Errorf("%+v, want it closed, and the host told of the way out", s)
		}
		if got := r.list(in); !slices.Equal(got, files) {
			t.Fatalf("files %v, want %v", got, files)
		}
		return c
	}
	t.Run("its store comes back", func(t *testing.T) {
		r := *r.copied()
		mustRename(&r, filepath.Join(in, storeFile), "away")
		c := refused(t, &r)
		mustRename(&r, "away", filepath.Join(in, storeFile))
		if err := c.p.Adopt(context.Background(), workspaceA); err != nil {
			t.Fatal(err)
		}
		if s := c.standing(); s.GetStore().GetEnrolmentId() != o.GetStore().GetEnrolmentId() || s.GetHighest() != 1 {
			t.Fatalf("%v, want the store of the folder", s)
		}
		c.caughtUp(o.GetStore(), poolwire.List{Highest: 1})
		if !c.opens(workspaceA) {
			t.Error("the credential is gone")
		}
	})
	t.Run("its store is lost", func(t *testing.T) {
		r := *r.copied()
		r.remove(filepath.Join(in, storeFile))
		refused(t, &r).beginsAnew(o)
	})
	t.Run("it was never bound", func(t *testing.T) {
		c := refused(t, offered.copied())
		if err := c.p.Adopt(context.Background(), workspaceA); err != nil {
			t.Fatal(err)
		}
		if again := c.offered(); !proto.Equal(again.GetStore(), o.GetStore()) {
			t.Errorf("offered as %v, want %v", again.GetStore(), o.GetStore())
		}
	})
}

// The power went while a store was being made: its file isn't empty and is no store. That is one workspace's trouble, and whether
// the file goes is for the host to say.
func TestAHalfMadeStoreFile(t *testing.T) {
	r := newRig(t)
	c := r.start()
	other := c.inUse(workspaceB)
	c.signIn(workspaceB)
	c.enrol(workspaceA)
	o := c.offered()
	c.stop()
	path := filepath.Join(storesDir, workspaceA, storeFile)
	db, err := bolt.Open(filepath.Join(r.dir, path), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := os.ReadFile(filepath.Join(r.dir, path))
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	half := len(fresh) / 2
	for name, b := range map[string][]byte{
		"cut short": fresh[:half],
		"zeros":     append(bytes.Clone(fresh[:half]), make([]byte, half)...),
	} {
		t.Run(name, func(t *testing.T) {
			r := *r.copied()
			r.t = t
			if err := os.WriteFile(filepath.Join(r.dir, path), b, 0o600); err != nil {
				t.Fatal(err)
			}
			c := r.start()
			c.both()
			c.bind(o)
			c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
			c.refuse(o.GetStore(), brokerv1.StoreRefusal_CODE_UNKNOWN)
			if s := c.settled(workspaceA); s.State != "reserved" || !strings.Contains(s.Trouble, "pool store reset") {
				t.Errorf("%+v, want it closed, and the host told of the way out", s)
			}
			if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, errLost) {
				t.Errorf("adopted without a store: %v", err)
			}
			if got, err := os.ReadFile(filepath.Join(r.dir, path)); err != nil || !bytes.Equal(got, b) {
				t.Errorf("the file was changed: %v", err)
			}
			c.caughtUp(other, poolwire.List{Highest: 1})
			c.beginsAnew(o)
			if !c.opens(workspaceB) {
				t.Error("the other workspace's credential is gone")
			}
		})
	}
	t.Run("a file that can't be looked at", func(t *testing.T) {
		r := *r.copied()
		r.t = t
		if err := errors.Join(os.WriteFile(filepath.Join(r.dir, path), fresh, 0o600), os.Chmod(filepath.Join(r.dir, path), 0o644)); err != nil { //nolint:gosec // G302, G703: a folder of this test alone
			t.Fatal(err)
		}
		c := r.start()
		c.both()
		if err := c.p.Reset(context.Background(), workspaceA); !errors.Is(err, store.ErrInsecureFile) {
			t.Errorf("%v, want ErrInsecureFile", err)
		}
		if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, store.ErrInsecureFile) {
			t.Errorf("%v, want ErrInsecureFile", err)
		}
		if _, err := os.Stat(filepath.Join(r.dir, path)); err != nil {
			t.Errorf("the file is gone, and it may be a good one: %v", err)
		}
	})
}

// The gateway doesn't ask again for what the host refused, so a workspace would wait until the pool connects anew.
func TestWhatTheHostAllowsLaterGetsItsStore(t *testing.T) {
	const ordinary = "wsp_cccccccccccccccccccccccccc"
	c := newRig(t).start()
	silent := func(why string) {
		t.Helper()
		for _, wsp := range []string{workspaceA, workspaceB, ordinary} {
			c.settled(wsp)
		}
		c.l.mu.Lock()
		defer c.l.mu.Unlock()
		if len(c.l.queue) > 0 {
			t.Fatalf("%s: the pool says %v", why, c.l.queue)
		}
	}
	allow := func(of string, allow bool) {
		t.Helper()
		if err := c.p.c.Register.AllowApp(of, allow); err != nil {
			t.Fatal(err)
		}
	}
	c.wish(workspaceA, app2)
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	c.wish(ordinary, "")
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)

	if c.p.Allowed(app) {
		t.Error("another app's permission counts")
	}
	silent("another app was allowed")
	allow(app2, true)
	if !c.p.Allowed(app2) {
		t.Error("nobody waited")
	}
	if o := c.offered(); o.GetStore().GetWorkspace() != workspaceA || o.GetApp() != app2 {
		t.Fatalf("an offer for %v of %q", o.GetStore(), o.GetApp())
	}
	if c.p.Allowed(app2) {
		t.Error("a wish that was met still waits")
	}
	silent("the wish was met")

	if err := c.p.c.Register.AllowOrdinary(true); err != nil {
		t.Fatal(err)
	}
	c.p.Allowed("")
	if o := c.offered(); o.GetStore().GetWorkspace() != ordinary || o.GetApp() != "" {
		t.Fatalf("an offer for %v of %q", o.GetStore(), o.GetApp())
	}

	allow(app2, false)
	c.wish(workspaceB, app2)
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	c.p.Allowed(app2) // refused again meanwhile
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	c.p.finish(c.l)
	if c.p.Allowed(app2) {
		t.Error("a wish counts while the pool isn't connected")
	}
	c.connect()
	c.next()
	c.next() // both stores are offered again
	allow(app2, true)
	if c.p.Allowed(app2) {
		t.Error("a wish of the connection before counts: the gateway may have given it up")
	}
	silent("the gateway asked for nothing in this connection")
}

// An earlier store was removed, and then the host refuses the app. Once it is allowed again, the workspace gets a new store: the wish
// was kept with the enrolment that the gateway knows as gone.
func TestARefusedWishKeepsWhatItComesAfter(t *testing.T) {
	c := newRig(t).start()
	ref := c.inUse(workspaceA)
	c.order(ref)
	if fr := c.next(); fr.GetRemoved() == nil {
		t.Fatalf("%v, want removed", fr)
	}
	allow := func(yes bool) {
		t.Helper()
		if err := c.p.c.Register.AllowApp(app, yes); err != nil {
			t.Fatal(err)
		}
	}
	allow(false)
	c.wishAfter(workspaceA, app, ref.GetEnrolmentId())
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	allow(true)
	c.p.Allowed(app)
	if o := c.offered(); o.GetStore().GetEnrolmentId() == ref.GetEnrolmentId() {
		t.Error("the removed store is offered again")
	}
}

// A wish is kept before the host's list is read. Noted only after the refusal, one that the host allows in between would be lost.
func TestAWishIsKeptBeforeTheListIsRead(t *testing.T) {
	c := newRig(t).start()
	kept := make(chan bool, 1)
	c.p.c.Register.free = func() (uint64, error) { // Reserve asks for it right before it reads the list
		c.p.mu.Lock()
		defer c.p.mu.Unlock()
		_, ok := c.p.refusedWishes[workspaceA]
		kept <- ok
		return 1 << 50, nil
	}
	c.wish(workspaceA, app2)
	c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	if !<-kept {
		t.Error("the list is read first")
	}
}

// A step of an ended connection may come to its wish when the next one has begun, which the gateway asks for everything anew.
func TestAWishOfAnEndedConnectionIsNotKept(t *testing.T) {
	c := newRig(t).start()
	before := c.l
	c.connect()
	c.p.noteWish(before, workspaceA, wish{app: app2})
	if c.p.Allowed(app2) {
		t.Error("it was kept")
	}
}

// What a wish comes after is kept with it, so it must be an enrolment's id, not as much as a frame holds.
func TestAWishAfterNoEnrolmentIsIgnored(t *testing.T) {
	c := newRig(t).start()
	for _, after := range []string{strings.Repeat("a", 400<<10), "enr_x", "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		c.wishAfter(workspaceA, app2, after)
	}
	c.wish(workspaceB, app2)
	if fr := c.next(); fr.GetRefusal().GetStore().GetWorkspace() != workspaceB {
		t.Errorf("%v, want only the refusal of the wish that is whole", fr)
	}
	c.settled(workspaceA)
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	if _, ok := c.p.refusedWishes[workspaceA]; ok || len(c.p.refusedWishes) != 1 {
		t.Errorf("%d wishes are kept", len(c.p.refusedWishes))
	}
}

// A gateway can't fill the pool's memory with wishes that the host refuses. Then the pool connects anew and is asked for all of them.
func TestTooManyRefusedWishesToKeep(t *testing.T) {
	c := newRig(t).start()
	for i := range MaxWaiting + 1 {
		c.wish("wsp_"+strings.ToLower(base32.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%016d", i)))[:26]), app2)
		c.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	}
	c.p.mu.Lock()
	kept := len(c.p.refusedWishes)
	c.p.mu.Unlock()
	if kept > MaxWaiting {
		t.Errorf("%d wishes are kept", kept)
	}
	if !c.p.Allowed(app2) || !c.l.over() {
		t.Error("the wishes that weren't kept are forgotten")
	}
}

// A store that was made and never caught up holds nothing, so it still goes with its enrolment. There is nothing to adopt either.
func TestAStoreThatWasNeverUsedIsDropped(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.enrol(workspaceA)
	o := c.offered()
	before := r.copied()
	c.bind(o)
	c.standing()
	c.stop()
	r.take(before, "pool.db")
	c = r.start()
	c.offered()
	if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, ErrConflict) {
		t.Errorf("%v, want ErrConflict", err)
	}
	if err := c.p.Reset(context.Background(), workspaceA); !errors.Is(err, ErrConflict) {
		t.Errorf("begun anew: %v, want ErrConflict", err)
	}
	c.refuse(o.GetStore(), brokerv1.StoreRefusal_CODE_UNKNOWN)
	c.enrol(workspaceA)
	if again := c.offered(); again.GetStore().GetEnrolmentId() == o.GetStore().GetEnrolmentId() {
		t.Error("the enrolment is still there")
	}
}

// A store hangs while the connection comes and goes. What it has to say waits once, so the others keep their places.
func TestReconnectingBehindAStoreThatHangs(t *testing.T) {
	r := newRig(t)
	hang, hangs := make(chan struct{}), make(chan struct{})
	r.open = func(_ context.Context, o *Opened) (Runner, error) {
		if o.Workspace == workspaceA {
			close(hangs)
			<-hang
		}
		return idle{}, nil
	}
	c := r.start()
	c.enrol(workspaceA)
	c.bind(c.offered())
	ref := c.standing().GetStore()
	c.word(ref, poolwire.List{})
	<-hangs
	list := poolwire.List{Highest: 1, Retired: []poolwire.Retirement{{Connection: con, Slot: "default", UpTo: 1}}}
	for range MaxWaiting + 1 {
		c.word(ref, list) // its bytes count too
		c.connect()
	}
	c.p.mu.Lock()
	queued, waiting, size := len(c.p.members[workspaceA].queue), c.p.waiting, c.p.bytes
	c.p.mu.Unlock()
	if queued != 1 || waiting != 1 || size != 0 {
		t.Errorf("%d steps wait in its lane and %d in all, with %d bytes; want one without any", queued, waiting, size)
	}
	c.inUse(workspaceB)
	close(hang)
	if s := c.standing(); s.GetStore().GetWorkspace() != workspaceA {
		t.Errorf("%v, want the first store's", s)
	}
	c.settled(workspaceA)
	c.settled(workspaceB)
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	if c.p.waiting != 0 || c.p.bytes != 0 {
		t.Errorf("%d steps and %d bytes are still counted", c.p.waiting, c.p.bytes)
	}
}

// A word of the connection before ends when the next one has begun. It isn't that one's first word, though it has its number.
func TestAWordOfTheConnectionBeforeDoesNotCount(t *testing.T) {
	r := newRig(t)
	hang, hangs := make(chan struct{}), make(chan struct{})
	r.open = func(context.Context, *Opened) (Runner, error) {
		return idle{caughtUp: func() error { close(hangs); <-hang; return nil }}, nil
	}
	c := r.start()
	c.enrol(workspaceA)
	c.bind(c.offered())
	ref := c.standing().GetStore()
	c.word(ref, poolwire.List{})
	<-hangs
	c.connect()
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: ref, Highest: 7,
		Parts: 1, Digest: []byte("another list's")}}})
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Permit{Permit: &brokerv1.StorePermit{Store: ref,
		Permit: make([]byte, poolwire.NonceSize)}}})
	close(hang)
	c.standing()
	c.refused(brokerv1.StoreRefusal_CODE_INVALID)
	if s := c.settled(workspaceA); s.InUse {
		t.Error("the store may connect, and hasn't carried out a word of this connection")
	}
}

// The register says bound: from then on a file that is missing or another store's is a loss, and nothing is made anew. The
// keys of the store stay as they are.
func TestNothingIsMadeAnewForABoundStore(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.inUse(workspaceB)
	c.stop()
	a, b := filepath.Join(storesDir, workspaceA), filepath.Join(storesDir, workspaceB)
	space := keywrap.WorkspaceID(r.entry(workspaceA).KeySpace)
	before := r.keyring().Versions(space, keywrap.PurposeCredential)
	for name, damage := range map[string]func(*rig){
		"no folder": func(r *rig) { r.remove(a) },
		"no store":  func(r *rig) { r.remove(filepath.Join(a, storeFile)) },
		"a store cut short": func(r *rig) {
			if err := os.Truncate(filepath.Join(r.dir, a, storeFile), 2*int64(os.Getpagesize())); err != nil {
				r.t.Fatal(err)
			}
		},
		"no identity":                  func(r *rig) { r.remove(filepath.Join(a, identityFile)) },
		"no enrolment":                 func(r *rig) { r.remove(filepath.Join(a, enrolmentFile)) },
		"no binding":                   func(r *rig) { r.remove(filepath.Join(a, bindingFile)) },
		"no certificate":               func(r *rig) { r.remove(filepath.Join(a, certFile)) },
		"another store's folder":       func(r *rig) { r.remove(a); mustRename(r, b, a) },
		"another store's identity":     func(r *rig) { mustRename(r, filepath.Join(b, identityFile), filepath.Join(a, identityFile)) },
		"another store's state":        func(r *rig) { mustRename(r, filepath.Join(b, storeFile), filepath.Join(a, storeFile)) },
		"another store's certificate":  func(r *rig) { mustRename(r, filepath.Join(b, certFile), filepath.Join(a, certFile)) },
		"another store's trust bundle": func(r *rig) { mustRename(r, filepath.Join(b, bindingFile), filepath.Join(a, bindingFile)) },
	} {
		t.Run(name, func(t *testing.T) {
			r := *r.copied()
			r.t = t
			damage(&r)
			files := r.list(a)
			c := r.start()
			var got *brokerv1.StoreRefusal
			for got == nil || got.GetStore().GetWorkspace() != workspaceA { // the other store speaks too
				got = c.next().GetRefusal()
			}
			if got.GetCode() != brokerv1.StoreRefusal_CODE_DAMAGED {
				t.Fatalf("%v, want damaged", got)
			}
			c.enrol(workspaceA) // the gateway asking again changes nothing
			for fr := c.next(); fr.GetRefusal().GetStore().GetWorkspace() != workspaceA; fr = c.next() {
				if fr.GetOffer().GetStore().GetWorkspace() == workspaceA && name != "no store" && name != "a store cut short" && name != "another store's state" {
					t.Fatalf("%v", fr)
				} else if fr.GetOffer() != nil {
					break // its keys are there: only the store is lost
				}
			}
			s, err := c.p.Stores()
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(s, func(s Status) bool { return s.Workspace == workspaceA }); s[i].InUse || s[i].State != "bound" {
				t.Errorf("status %+v", s[i])
			}
			c.stop()
			if after := r.list(a); !slices.Equal(files, after) {
				t.Errorf("files %v, before %v", after, files)
			}
			if got := r.keyring().Versions(space, keywrap.PurposeCredential); !slices.Equal(got, before) {
				t.Errorf("keys %v, before %v", got, before)
			}
		})
	}
}

func mustRename(r *rig, from, to string) {
	r.t.Helper()
	if err := os.Rename(filepath.Join(r.dir, from), filepath.Join(r.dir, to)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) list(dir string) (out []string) {
	es, err := os.ReadDir(filepath.Join(r.dir, dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.t.Fatal(err)
	}
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// A removal that broke off anywhere is finished at the next start, before the gateway asks again.
func TestRemovalGoesOnAfterACrash(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.stop()
	space := keywrap.WorkspaceID(r.entry(workspaceA).KeySpace)
	for name, until := range map[string]func(*rig){
		"only the note": func(*rig) {},
		"no keys": func(r *rig) {
			if err := r.keyring().ScheduleDestroy(context.Background(), space, 0); err != nil {
				r.t.Fatal(err)
			}
		},
		"half the folder": func(r *rig) {
			if err := r.keyring().ScheduleDestroy(context.Background(), space, 0); err != nil {
				r.t.Fatal(err)
			}
			r.remove(filepath.Join(storesDir, workspaceA, identityFile), filepath.Join(storesDir, workspaceA, storeFile))
		},
		"everything but the last note": func(r *rig) {
			if err := r.keyring().ScheduleDestroy(context.Background(), space, 0); err != nil {
				r.t.Fatal(err)
			}
			r.remove(filepath.Join(storesDir, workspaceA))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := *r.copied()
			r.t = t
			reg, err := OpenRegister(filepath.Join(r.dir, "pool.db"), r.id.BrokerID(), false)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(reg.Removing(workspaceA), reg.Close()); err != nil {
				t.Fatal(err)
			}
			until(&r)
			c := r.start()
			if fr := c.next(); fr.GetRemoved() == nil {
				t.Fatalf("%v, want removed", fr)
			}
			c.enrol(workspaceA)
			if fr := c.next(); fr.GetRemoved() == nil {
				t.Fatalf("%v, want removed", fr)
			}
			c.stop()
			r.nothingLeft(workspaceA, space)
		})
	}
}

func (r *rig) nothingLeft(workspace string, space keywrap.WorkspaceID) {
	r.t.Helper()
	if e := r.entry(workspace); e.State != Removed {
		r.t.Errorf("state %d, want removed", e.State)
	}
	if _, err := os.Lstat(r.folder(workspace)); !errors.Is(err, fs.ErrNotExist) {
		r.t.Errorf("the folder is still there (%v)", err)
	}
	if v := r.keyring().Versions(space, keywrap.PurposeCredential); len(v) > 0 {
		r.t.Errorf("keys %v are still there", v)
	}
}

// A backup brought the files and the keys of a removed store back. They go again.
func TestRemovedStoreThatCameBackGoesAgain(t *testing.T) {
	r := newRig(t)
	c := r.start()
	ref := c.inUse(workspaceA)
	c.stop()
	backup := r.copied()
	space := keywrap.WorkspaceID(r.entry(workspaceA).KeySpace)
	c = r.start()
	c.standing()
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref}}})
	if fr := c.next(); fr.GetRemoved() == nil {
		t.Fatalf("%v, want removed", fr)
	}
	c.stop()
	r.nothingLeft(workspaceA, space)
	if err := os.CopyFS(filepath.Join(r.dir, storesDir), os.DirFS(filepath.Join(backup.dir, storesDir))); err != nil {
		t.Fatal(err)
	}
	r.take(backup, "keyring")
	c = r.start()
	if fr := c.next(); fr.GetRemoved() == nil {
		t.Fatalf("%v, want removed", fr)
	}
	c.stop()
	r.nothingLeft(workspaceA, space)
}

func (c *peer) order(ref *brokerv1.StoreRef) {
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref}}})
}

// The register is from an older backup than the store. The pool must not say of what lies in its folder that it isn't here.
func TestAStrayStoreIsNotMissing(t *testing.T) {
	r := newRig(t)
	before := r.copied()
	c := r.start()
	ref := c.inUse(workspaceA)
	c.stop()
	r.take(before, "pool.db")
	c = r.start()
	c.order(ref)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	if err := c.p.Adopt(context.Background(), workspaceA); err != nil {
		t.Fatal(err)
	}
	c.standing()
	c.order(ref)
	if fr := c.next(); fr.GetRemoved() == nil {
		t.Fatalf("%v, want removed", fr)
	}
	c.order(&brokerv1.StoreRef{EnrolmentId: ref.GetEnrolmentId(), Workspace: workspaceB, BrokerId: ref.GetBrokerId()})
	c.refused(brokerv1.StoreRefusal_CODE_NOT_HERE)
}

// Of a store that the workspace had before, a backup brought the keys back. It counts as gone once they are destroyed again.
func TestAFormerStoresKeysAreDestroyedBeforeItsAnswer(t *testing.T) {
	r := newRig(t)
	c := r.start()
	ref := c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.stop()
	backup := r.copied()
	space := keywrap.WorkspaceID(r.entry(workspaceA).KeySpace)
	c = r.start()
	c.standing()
	c.order(ref)
	c.next()
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: &brokerv1.EnrolStore{Workspace: workspaceA, App: app,
		After: ref.GetEnrolmentId()}}})
	c.offered()
	c.stop()

	r.take(backup, "keyring")
	var stuck atomic.Bool
	stuck.Store(true)
	r.keys = func(b Backend) Backend { return &keptKeys{Backend: b, keeps: stuck.Load} }
	c = r.start()
	c.offered()
	c.order(ref)
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	stuck.Store(false)
	c.order(ref)
	if fr := c.next(); !proto.Equal(fr.GetRemoved().GetStore(), ref) {
		t.Fatalf("%v, want %v removed", fr, ref)
	}
	c.stop()
	if v := r.keyring().Versions(space, keywrap.PurposeCredential); len(v) > 0 {
		t.Errorf("keys %v are still there", v)
	}
}

// keptKeys is a key backend that fails to destroy.
type keptKeys struct {
	Backend
	keeps func() bool
}

func (k *keptKeys) ScheduleDestroy(ctx context.Context, ws keywrap.WorkspaceID, after time.Duration) error {
	if k.keeps() {
		return errors.New("the key backend doesn't answer")
	}
	return k.Backend.ScheduleDestroy(ctx, ws, after)
}

// The register is from an older backup than a store. The store isn't enrolled a second time over its folder, and comes back
// when the host says so.
func TestAdoptingAStore(t *testing.T) {
	r := newRig(t)
	before := r.copied()
	c := r.start()
	ref := c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.stop()
	r.take(before, "pool.db")
	c = r.start()
	c.enrol(workspaceA)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	if s, err := c.p.Stores(); err != nil || len(s) != 1 || s[0].State != "stray" {
		t.Fatalf("stores %+v %v, want the stray one", s, err)
	}
	if err := c.p.Adopt(context.Background(), workspaceB); err == nil {
		t.Error("a workspace without a folder is taken in")
	}
	if err := c.p.Adopt(context.Background(), "../"+workspaceA); !errors.Is(err, ErrInvalid) {
		t.Errorf("a path: %v, want ErrInvalid", err)
	}
	if err := c.p.Adopt(context.Background(), workspaceA); err != nil {
		t.Fatal(err)
	}
	if s := c.standing(); s.GetStore().GetEnrolmentId() != ref.GetEnrolmentId() || s.GetHighest() != 1 {
		t.Fatalf("%v, want the same store", s)
	}
	c.caughtUp(ref, poolwire.List{Highest: 1})
	if !c.opens(workspaceA) {
		t.Error("the credential is gone")
	}
	if err := c.p.Adopt(context.Background(), workspaceA); !errors.Is(err, ErrConflict) {
		t.Errorf("a second time: %v, want ErrConflict", err)
	}
	// A folder with another name, or of another pool, is nobody's.
	c.stop()
	r.take(before, "pool.db")
	mustRename(r, filepath.Join(storesDir, workspaceA), filepath.Join(storesDir, workspaceB))
	c = r.start()
	if err := c.p.Adopt(context.Background(), workspaceB); !errors.Is(err, errFiles) {
		t.Errorf("another workspace's folder: %v, want errFiles", err)
	}
}

// The keyring is older than the store. It stays closed until the host decides, and only this one store does.
func TestHostGoesOnWithoutTheKeys(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceB)
	old := r.copied()
	ref := c.inUse(workspaceA)
	c.signIn(workspaceA)
	c.stop()
	r.take(old, "keyring")
	c = r.start()
	c.standing()
	c.standing()
	c.word(ref, poolwire.List{Highest: 1})
	c.refused(brokerv1.StoreRefusal_CODE_KEY_UNKNOWN)
	if s, err := c.p.Stores(); err != nil || s[0].Trouble == "" || s[1].Trouble != "" {
		t.Fatalf("stores %+v %v, want trouble with the first alone", s, err)
	}
	if err := c.p.Accept(context.Background(), workspaceA); err != nil {
		t.Fatal(err)
	}
	c.standing() // it asks for the gateway's word again
	c.caughtUp(ref, poolwire.List{Highest: 1})
	if _, err := c.store(workspaceA).Credential(context.Background(), con, "default"); err == nil {
		t.Error("a credential opens whose key is lost")
	}
	// The decision counted once.
	c.stop()
	r.take(old, "keyring")
	c = r.start()
	c.standing()
	c.standing()
	c.word(ref, poolwire.List{Highest: 1})
	c.refused(brokerv1.StoreRefusal_CODE_KEY_UNKNOWN)
	if err := c.p.Accept(context.Background(), "wsp_cccccccccccccccccccccccccc"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown workspace: %v, want ErrNotFound", err)
	}
}

// A damaged credential keeps its store closed until the host removes that one. The gateway then asks nothing new of anybody.
func TestHostRemovesADamagedCredential(t *testing.T) {
	r := newRig(t)
	c := r.start()
	ref := c.inUse(workspaceA)
	n := c.signIn(workspaceA)
	c.stop()
	db, err := bolt.Open(filepath.Join(r.folder(workspaceA), storeFile), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("credentials")).Put([]byte(con+"\x00default"), []byte("no credential"))
	}), db.Close()); err != nil {
		t.Fatal(err)
	}
	c = r.start()
	c.refused(brokerv1.StoreRefusal_CODE_DAMAGED)
	if s, err := c.p.Stores(); err != nil || !strings.Contains(s[0].Trouble, con) || !strings.Contains(s[0].Trouble, "default") || s[0].InUse {
		t.Fatalf("stores %+v, %v, want the name of the credential to remove", s, err)
	}
	if err := c.p.RemoveCredential(context.Background(), workspaceB, con, "default"); !errors.Is(err, ErrNotFound) {
		t.Errorf("in an unknown workspace: %v, want ErrNotFound", err)
	}
	if err := c.p.RemoveCredential(context.Background(), workspaceA, con, "default"); err != nil {
		t.Fatal(err)
	}
	if s := c.standing(); len(s.GetRetired()) != 1 || s.GetRetired()[0].GetUpTo() != n {
		t.Fatalf("standing %v, want sign-in %d to be gone", s, n)
	}
	c.caughtUp(ref, poolwire.List{Highest: n, Retired: []poolwire.Retirement{{Connection: con, Slot: "default", UpTo: n}}})
	if c.opens(workspaceA) {
		t.Error("the credential is still there")
	}
}

// A pool that was off for longer than its certificate lives renews it before it connects. Nobody has to join it again.
func TestPoolComesBackAfterItsCertificateExpired(t *testing.T) {
	r := newRig(t)
	der, err := r.f.Expired(r.join.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	r.join.Certificate = der
	c := r.start()
	certs := c.p.c.Certificates
	if !certs.Expired() {
		t.Fatal("the certificate is still good")
	}
	c.p.c.Gateway.Certificate = certs.Current
	ctx, end := context.WithCancel(context.Background())
	defer end()
	ended := make(chan bool, 1)
	go func() {
		welcomed, _ := c.p.connect(ctx) // the test ends it
		ended <- welcomed
	}()
	for limit := time.Now().Add(20 * time.Second); certs.Expired() || !connected(c.p); time.Sleep(10 * time.Millisecond) {
		select {
		case <-ended:
			t.Fatal("the pool didn't connect")
		default:
		}
		if time.Now().After(limit) {
			t.Fatalf("not connected; the certificate has expired: %t", certs.Expired())
		}
	}
	end()
	if !<-ended {
		t.Error("the gateway didn't welcome the pool")
	}
}

// A revoked pool has nothing to gain from a broker's way out, which would cost what it holds.
func TestARevokedPoolSaysSo(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.p.c.Gateway.Certificate = c.p.c.Certificates.Current
	r.f.Revoke(r.id.BrokerID())
	if err := c.p.c.Certificates.Renew(context.Background(), c.p.c.Gateway); !errors.Is(err, tunnel.ErrPoolRevoked) {
		t.Errorf("the renewal: %v", err)
	}
}

// As TestARefusalBeforeTheHelloIsLoggedWithItsReason, for a pool.
func TestARefusalBeforeThePoolsHelloHasItsReason(t *testing.T) {
	for name, c := range map[string]struct {
		refuse func(r *rig)
		want   connect.Code
	}{
		"revoked":          {func(r *rig) { r.f.Revoke(r.id.BrokerID()) }, connect.CodePermissionDenied},
		"without a reason": {func(r *rig) { r.f.HangUp() }, connect.CodeInternal},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			p := r.start().p
			p.c.Gateway.Certificate = p.c.Certificates.Current
			p.c.Gateway.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := new(net.Dialer).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return tunneltest.LateHello(c), nil
			}
			c.refuse(r)
			welcomed, err := p.connect(t.Context())
			if welcomed || connect.CodeOf(err) != c.want {
				t.Errorf("welcomed %t, %v; want %v", welcomed, err, c.want)
			}
		})
	}
}

func connected(p *Pool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link != nil && p.link.stream != nil
}

// The service that renews a broker's certificate doesn't take a pool's.
func TestPoolRenewsItsCertificate(t *testing.T) {
	r := newRig(t)
	tb, err := tunnel.ReadTrustBundle(r.join.TrustBundle)
	if err != nil {
		t.Fatal(err)
	}
	r.f.CertLife = 2 * time.Hour
	gw := &tunnel.Gateway{URL: r.gate.URL, GID: r.gate.Identity, RootCAs: r.gate.RootCAs}
	renew := func(pool bool) (*tunnel.Certificates, error) {
		certs, err := tunnel.NewCertificates(r.id, r.join.Certificate, tb.BrokerCA, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if pool {
			certs.ForPool()
		}
		gw.Certificate = certs.Current
		return certs, certs.Renew(context.Background(), gw)
	}
	if _, err := renew(false); err == nil {
		t.Error("the gateway renews a pool's certificate as a broker's")
	}
	certs, err := renew(true)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(certs.NotAfter()); left < 90*time.Minute {
		t.Errorf("the certificate still ends in %s", left)
	}
}

// What went while the store caught up is noted for its broker until that has written it down, for each slot, also when the first
// try fails or the process ends before it.
func TestBrokerHearsWhatWentWhileCatchingUp(t *testing.T) {
	r := newRig(t)
	full, heard := true, []store.Order(nil)
	r.open = func(_ context.Context, o *Opened) (Runner, error) {
		return idle{func() error {
			return o.Store.Update(func(tx *store.Tx) error {
				went, err := tx.Unwritten()
				if err != nil || len(went) == 0 {
					return err
				}
				if full {
					return errors.New("the disk is full")
				}
				heard = append(heard, went...)
				return tx.Written(went)
			})
		}}, nil
	}
	c := r.start()
	ref := c.inUse(workspaceA)
	n := c.signIn(workspaceA)
	c.stop()
	c = r.start()
	c.standing()
	l := poolwire.List{Highest: n + 5, Retired: []poolwire.Retirement{{Connection: con, Slot: "default", UpTo: n}, {Connection: con, Slot: "other", UpTo: n},
		{Connection: strings.Replace(con, "_a", "_b", 1), Slot: "default", UpTo: n + 1}}}
	c.word(ref, l)
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	c.stop()
	full = false
	c = r.start()
	c.standing()
	c.caughtUp(ref, l)
	c.caughtUp(ref, l)
	if want := (store.Order{Connection: con, Slot: "default", UpTo: n}); len(heard) != 1 || heard[0] != want {
		t.Errorf("heard of %+v, want %+v once", heard, want)
	}
	if c.opens(workspaceA) {
		t.Error("the credential is still there")
	}
}

// A store that hangs holds up only itself, and what waits for it is bounded. The gateway hears that it must ask again.
func TestOneStoreHangs(t *testing.T) {
	r := newRig(t)
	hang, hangs := make(chan struct{}), make(chan struct{})
	r.open = func(_ context.Context, o *Opened) (Runner, error) {
		if o.Workspace == workspaceA {
			close(hangs)
			<-hang
		}
		return idle{}, nil
	}
	c := r.start()
	c.enrol(workspaceA)
	c.bind(c.offered())
	ref := c.standing().GetStore()
	c.word(ref, poolwire.List{})
	<-hangs
	other := c.inUse(workspaceB)
	for range MaxLane + 1 {
		c.enrol(workspaceA)
	}
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	c.caughtUp(other, poolwire.List{})
	close(hang)
	if fr := c.next(); fr.GetCaughtUp() == nil {
		t.Fatalf("%v, want the first store to have caught up", fr)
	}
}

// Every store has a list to send when the pool connects, and one to carry out. They don't all have theirs in memory at once.
func TestStoresTakeTurnsWithTheirLists(t *testing.T) {
	c := newRig(t).start()
	ref := c.inUse(workspaceA)
	waits := func(what string) {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		c.l.mu.Lock()
		defer c.l.mu.Unlock()
		if len(c.l.queue) > 0 {
			t.Fatalf("%s without a turn: %v", what, c.l.queue[0])
		}
	}
	for range MaxLists {
		c.p.turns <- struct{}{}
	}
	c.connect()
	waits("a standing")
	<-c.p.turns
	c.standing()
	c.p.turns <- struct{}{} // the store gave its own back
	c.word(ref, poolwire.List{})
	waits("a word carried out")
	<-c.p.turns
	if fr := c.next(); fr.GetCaughtUp() == nil {
		t.Fatalf("%v, want the store to have caught up", fr)
	}
	c.p.turns <- struct{}{}
	for range MaxLists {
		<-c.p.turns
	}
}

// Stores that hang give their turns back, however many they are.
func TestHangingStoresKeepNoTurn(t *testing.T) {
	r := newRig(t)
	hang := make(chan struct{})
	r.open = func(_ context.Context, o *Opened) (Runner, error) {
		if o.Workspace != workspaceB {
			<-hang
		}
		return idle{}, nil
	}
	c := r.start()
	t.Cleanup(func() { close(hang) })
	c.p.turnFor = 50 * time.Millisecond
	for i := range MaxLists {
		c.enrol("wsp_" + strings.Repeat("c", 25) + string(rune('a'+i)))
		c.bind(c.offered())
		c.word(c.standing().GetStore(), poolwire.List{})
	}
	c.inUse(workspaceB)
}

// slowKeys is a key backend whose writes wait.
type slowKeys struct {
	Backend
	hang chan struct{}
	on   func() bool
}

func (k *slowKeys) Rotate(ctx context.Context, ws keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if k.on() {
		<-k.hang
	}
	return k.Backend.Rotate(ctx, ws, p)
}

// A write to the shared keys that doesn't end ends the pool. It doesn't wait for that write.
func TestStuckKeysEndThePool(t *testing.T) {
	r := newRig(t)
	hang := make(chan struct{})
	r.keys = func(b Backend) Backend { return &slowKeys{Backend: b, hang: hang, on: func() bool { return true }} }
	c := r.start()
	c.p.c.Stuck = 50 * time.Millisecond
	c.enrol(workspaceA)
	c.bind(c.offered())
	c.word(c.standing().GetStore(), poolwire.List{})
	done := make(chan error, 1)
	go func() { done <- c.p.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStuck) {
			t.Fatalf("%v, want ErrStuck", err)
		}
	case <-time.After(stopGrace + 15*time.Second):
		t.Fatal("the pool goes on")
	}
	close(hang)
	<-c.p.ended // the write comes now, and the folder goes next
}

// A write to the register that doesn't end is noticed also while the keys of other stores are used.
func TestStuckRegisterEndsThePool(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.p.c.Stuck = 200 * time.Millisecond
	used := time.NewTicker(10 * time.Millisecond)
	defer used.Stop()
	defer c.p.c.Register.busy()()
	done := make(chan error, 1)
	go func() { done <- c.p.Run(context.Background()) }()
	for limit := time.After(stopGrace + 15*time.Second); ; {
		select {
		case <-used.C:
			c.p.keys.Versions(keywrap.WorkspaceID(c.p.members[workspaceA].entry.KeySpace), keywrap.PurposeCredential)
			continue
		case err := <-done:
			if !errors.Is(err, ErrStuck) {
				t.Errorf("%v, want ErrStuck", err)
			}
		case <-limit:
			t.Error("the pool goes on")
		}
		return
	}
}

// The host stops the pool while a write hangs. The pool doesn't wait for it for good, and says that it may still come.
func TestStopDoesNotWaitForAWriteThatHangs(t *testing.T) {
	r := newRig(t)
	hang, begun := make(chan struct{}), make(chan struct{})
	r.keys = func(b Backend) Backend {
		return &slowKeys{Backend: b, hang: hang, on: func() bool { close(begun); return true }}
	}
	c := r.start()
	c.enrol(workspaceA)
	c.bind(c.offered())
	c.word(c.standing().GetStore(), poolwire.List{})
	<-begun
	t.Cleanup(func() { close(hang); <-c.p.ended }) // or the write would come while the folder goes
	c.p.c.Stuck = 300 * time.Millisecond
	ctx, stop := context.WithCancel(context.Background())
	stop()
	done := make(chan error, 1)
	go func() { done <- c.p.Run(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStuck) {
			t.Errorf("%v, want ErrStuck", err)
		}
	case <-time.After(15 * time.Second):
		t.Error("the pool still waits")
	}
}

func TestGuardKnowsWaitingFromStuck(t *testing.T) {
	now := time.Unix(0, 0)
	g := &guard{now: func() time.Time { return now }}
	first, second := g.begin(), g.begin()
	now = now.Add(9 * time.Second)
	first()
	now = now.Add(9 * time.Second)
	if g.stuck(10 * time.Second) {
		t.Error("stuck although one ended 9 seconds ago")
	}
	now = now.Add(time.Second)
	if !g.stuck(10 * time.Second) {
		t.Error("not stuck although none ended for 10 seconds")
	}
	second()
	now = now.Add(time.Hour)
	if g.stuck(10 * time.Second) {
		t.Error("stuck with nothing to do")
	}
	g.begin()
	if g.stuck(10 * time.Second) {
		t.Error("stuck as it begins after a rest")
	}
}

// A certificate that ran out while the pool was down can't be renewed over the tunnel. The offer brings a new one.
func TestExpiredCertificateIsOfferedAgain(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.stop()
	old, err := os.ReadFile(filepath.Join(r.folder(workspaceA), certFile))
	if err != nil {
		t.Fatal(err)
	}
	late := func() time.Time { return time.Now().Add(2 * time.Hour) }
	r.now = late
	c = r.start()
	o := c.offered()
	c.standing()
	r.f.CertLife = 4 * time.Hour
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: r.f.Binding(t, o)}})
	c.word(o.GetStore(), poolwire.List{})
	if fr := c.next(); fr.GetCaughtUp() == nil {
		t.Fatalf("%v, want it to have caught up", fr)
	}
	got, err := os.ReadFile(filepath.Join(r.folder(workspaceA), certFile))
	if err != nil || bytes.Equal(old, got) {
		t.Errorf("the certificate is the old one (%v)", err)
	}
}

// A grant key was revoked while the pool was off, so no key that a store trusts signed the present ones. The gateway alone can't have
// a store trust others. Its host can, for every store at once, also if the pool ends before a store took them over.
func TestTheHostHasStoresTrustNewGrantKeys(t *testing.T) {
	r := newRig(t)
	var opened []Opened
	fail := false
	r.open = func(_ context.Context, o *Opened) (Runner, error) {
		opened = append(opened, *o)
		if fail {
			return nil, errors.New("the process ended here")
		}
		return idle{}, nil
	}
	c := r.start()
	ref := c.inUse(workspaceA)
	first := opened[0].TrustBundle
	next := r.f.NewGrantKeys(t, workspaceA)

	// The gateway offers a binding by itself.
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: r.f.Binding(t, c.offerOf(ref))}})
	c.stop()
	c = r.start()
	c.standing()
	c.word(ref, poolwire.List{})
	c.caughtUp(ref, poolwire.List{})
	if o := opened[len(opened)-1]; o.Repin || !bytes.Equal(o.TrustBundle, first) {
		t.Fatal("the store takes other keys although its host didn't say so")
	}

	if n := c.p.RepinKeys(); n != 1 {
		t.Fatalf("%d stores asked, want 1", n)
	}
	c.connect()
	o := c.offered()
	c.standing()
	fail = true
	c.p.receive(c.l, &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: r.f.Binding(t, o)}})
	c.standing()
	c.word(ref, poolwire.List{})
	c.next() // the refusal
	c.stop()
	fail = false
	for i, repin := range []bool{true, false} {
		c = r.start()
		c.standing()
		c.word(ref, poolwire.List{})
		c.caughtUp(ref, poolwire.List{})
		if o := opened[len(opened)-1]; o.Repin != repin || !bytes.Equal(o.TrustBundle, next) || o.Group != opened[0].Group {
			t.Errorf("start %d: repin %t, new bundle %t; want %t and the new one", i, o.Repin, bytes.Equal(o.TrustBundle, next), repin)
		}
		c.stop()
	}
}

// offerOf is an offer with the store's own keys, which the pool didn't make.
func (c *peer) offerOf(ref *brokerv1.StoreRef) *brokerv1.StoreOffer {
	c.t.Helper()
	id, err := tunnel.LoadIdentity(filepath.Join(c.r.folder(ref.GetWorkspace()), identityFile))
	if err != nil {
		c.t.Fatal(err)
	}
	csr, err := id.CSR()
	if err != nil {
		c.t.Fatal(err)
	}
	return &brokerv1.StoreOffer{Store: ref, IdentityPub: id.Public(), Csr: csr}
}

// The gateway moved to another identity since the store was bound, and the pool followed it. The stored trust bundle names the
// one before, and that is no reason to close the store.
func TestStoresOutliveTheGatewaysOldIdentity(t *testing.T) {
	r := newRig(t)
	c := r.start()
	c.inUse(workspaceA)
	c.stop()
	r.gate.Identity = bytes.Repeat([]byte{7}, 32)
	c = r.start()
	c.standing()
}
