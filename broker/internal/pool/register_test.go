package pool

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

const (
	wsA  = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	wsB  = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	wsC  = "wsp_cccccccccccccccccccccccccc"
	app1 = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	app2 = "app_bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func open(t *testing.T, dir string, create bool) (*Register, error) {
	t.Helper()
	r, err := OpenRegister(filepath.Join(dir, "pool.db"), "brk_pool", create)
	if err == nil {
		t.Cleanup(func() { _ = r.Close() })
	}
	return r, err
}

func newRegister(t *testing.T) (*Register, string) {
	t.Helper()
	dir := t.TempDir()
	r, err := open(t, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	r.free = func() (uint64, error) { return 1 << 40, nil }
	if err := r.AllowApp(app1, true); err != nil {
		t.Fatal(err)
	}
	return r, dir
}

func reserve(t *testing.T, r *Register, ws, app string) Entry {
	t.Helper()
	e, err := r.Reserve(ws, app, "")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// A pool that lost its register would enrol every workspace anew beside the stores it has.
func TestRegisterIsMadeOnlyOnOrder(t *testing.T) {
	dir := t.TempDir()
	if _, err := open(t, dir, false); !errors.Is(err, ErrNoRegister) {
		t.Fatalf("a missing register: %v, want ErrNoRegister", err)
	}
	r, err := open(t, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if _, err := open(t, dir, true); err == nil {
		t.Fatal("a second setup took the register over")
	}
	if _, err := OpenRegister(filepath.Join(dir, "pool.db"), "brk_other", false); err == nil {
		t.Fatal("another pool opened it")
	}
	if _, err := open(t, dir, false); err != nil {
		t.Fatal(err)
	}
}

// The gateway may ask again at any time, also after a crash. It must meet the same enrolment, or a second store.
func TestReserveIsRepeatable(t *testing.T) {
	r, dir := newRegister(t)
	e := reserve(t, r, wsA, app1)
	if !strings.HasPrefix(e.ID, "enr_") || e.State != Reserved || e.Workspace != wsA || e.App != app1 || e.Ordinary {
		t.Fatalf("%+v", e)
	}
	_ = r.Close()
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	r.free = func() (uint64, error) { return 0, nil } // it has its place already
	if again := reserve(t, r, wsA, app1); again != e {
		t.Fatalf("%+v, want %+v", again, e)
	}
	// The identity is fixed once, and only then is it an enrolment for a store.
	if err := r.SetBroker(wsA, "brk_one"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetBroker(wsA, "brk_one"); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := r.SetBroker(wsA, "brk_two"); !errors.Is(err, ErrConflict) {
		t.Fatalf("another identity: %v, want ErrConflict", err)
	}
	e, _, err = r.Get(wsA)
	if want := (store.Enrolment{ID: e.ID, Pool: "brk_pool", Broker: "brk_one", App: app1, KeySpace: e.KeySpace}); err != nil || r.Enrolment(e) != want {
		t.Fatalf("%+v %v, want %+v", r.Enrolment(e), err, want)
	}
}

// What the gateway names is checked before anything is made of it: the workspace becomes a folder.
func TestReserveRefusesWhatTheHostDidNotAllow(t *testing.T) {
	r, _ := newRegister(t)
	reserve(t, r, wsA, app1)
	for name, tc := range map[string]struct {
		ws, app string
		want    error
	}{
		"an app the host doesn't know":  {wsB, app2, ErrNotAllowed},
		"an ordinary workspace":         {wsB, "", ErrNotAllowed},
		"another app for the workspace": {wsA, app2, ErrConflict},
		"no app for a managed one":      {wsA, "", ErrConflict},
		"a path":                        {"wsp_../../../../etc/passwd..aa", app1, ErrInvalid},
		"a folder up":                   {"..", app1, ErrInvalid},
		"no workspace":                  {"", app1, ErrInvalid},
		"upper case":                    {strings.ToUpper(wsB), app1, ErrInvalid},
	} {
		if _, err := r.Reserve(tc.ws, tc.app, ""); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if err := r.AllowOrdinary(true); err != nil {
		t.Fatal(err)
	}
	if e := reserve(t, r, wsB, ""); !e.Ordinary {
		t.Fatalf("%+v", e)
	}
	// Taken off the list, an app gets no new store. The one it has stays.
	if err := r.AllowApp(app1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reserve(wsC, app1, ""); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("%v, want ErrNotAllowed", err)
	}
	reserve(t, r, wsA, app1)
}

// A damaged row must neither open writing nor stand in the way of setting the cap again.
func TestACapThatCantBeReadIsReadOnly(t *testing.T) {
	r, _ := newRegister(t)
	open := brokerlocal.DefaultCreationCap()
	open.Access = "read_write"
	if _, err := r.SetApp(app1, true, &open); err != nil {
		t.Fatal(err)
	}
	if c, err := r.CreationCap(app1); err != nil || c.Access != open.Access {
		t.Fatalf("%+v, %v", c, err)
	}
	if err := r.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketCaps).Put([]byte(app1), []byte("x")) }); err != nil {
		t.Fatal(err)
	}
	if c, err := r.CreationCap(app1); err == nil || c.Access != brokerlocal.DefaultCreationCap().Access {
		t.Fatalf("%+v, %v, want read only and an error", c, err)
	}
	if s, err := r.Settings(); err != nil || len(s.BadCaps) != 1 || s.BadCaps[0] != app1 {
		t.Fatalf("%+v, %v, want the app named", s, err)
	}
	if err := r.AllowApp(app1, false); err != nil {
		t.Fatalf("refuse: %v", err)
	}
	if s, err := r.Settings(); err != nil || len(s.Apps) != 0 {
		t.Fatalf("refused, and still allowed: %+v, %v", s, err)
	}
	if _, err := r.SetApp(app1, true, &open); err != nil {
		t.Fatal(err)
	}
	if c, err := r.CreationCap(app1); err != nil || c.Access != open.Access {
		t.Fatalf("set again: %+v, %v", c, err)
	}
}

// The limits hold before any file or key exists, or refused requests would fill the disk.
func TestReserveKeepsTheLimits(t *testing.T) {
	r, _ := newRegister(t)
	if err := r.SetLimits(Limits{Stores: 2, Pending: 1, FreeBytes: 100, StoreBytes: 10}); err != nil {
		t.Fatal(err)
	}
	reserve(t, r, wsA, app1)
	if _, err := r.Reserve(wsB, app1, ""); !errors.Is(err, ErrFull) {
		t.Fatalf("a second one under way: %v, want ErrFull", err)
	}
	bind := func(ws string) {
		t.Helper()
		if err := errors.Join(r.SetBroker(ws, "brk_of_"+ws), r.Bind(ws)); err != nil {
			t.Fatal(err)
		}
	}
	bind(wsA)
	r.free = func() (uint64, error) { return 109, nil }
	if _, err := r.Reserve(wsB, app1, ""); !errors.Is(err, ErrFull) {
		t.Fatalf("no room on the disk: %v, want ErrFull", err)
	}
	r.free = func() (uint64, error) { return 0, errors.New("statfs") }
	if _, err := r.Reserve(wsB, app1, ""); err == nil {
		t.Fatal("a disk that can't be measured passes for an empty one")
	}
	r.free = func() (uint64, error) { return 110, nil }
	reserve(t, r, wsB, app1)
	bind(wsB)
	if _, err := r.Reserve(wsC, app1, ""); !errors.Is(err, ErrFull) {
		t.Fatalf("a third store: %v, want ErrFull", err)
	}
	if err := errors.Join(r.Removing(wsA), r.Removed(wsA)); err != nil {
		t.Fatal(err)
	}
	reserve(t, r, wsC, app1) // the removed one has made room
}

// Whatever comes late, a removed store doesn't come back.
func TestRemovedStays(t *testing.T) {
	r, dir := newRegister(t)
	reserve(t, r, wsA, app1)
	if err := r.Removed(wsA); !errors.Is(err, ErrConflict) {
		t.Fatalf("removed without a note before its files went: %v, want ErrConflict", err)
	}
	if err := errors.Join(r.SetBroker(wsA, "brk_one"), r.Bind(wsA), r.Removing(wsA)); err != nil {
		t.Fatal(err)
	}
	late := func(when string) {
		t.Helper()
		if _, err := r.Reserve(wsA, app1, ""); !errors.Is(err, ErrRemoved) {
			t.Errorf("%s: reserve: %v, want ErrRemoved", when, err)
		}
		if err := r.Bind(wsA); !errors.Is(err, ErrRemoved) {
			t.Errorf("%s: bind: %v, want ErrRemoved", when, err)
		}
		if err := r.Drop(wsA); err == nil {
			t.Errorf("%s: the note was dropped", when)
		}
	}
	late("removing")
	_ = r.Close()
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok, err := r.Get(wsA); err != nil || !ok || e.State != Removing {
		t.Fatalf("after a crash: %+v %t %v, want removing", e, ok, err)
	}
	for range 2 {
		if err := r.Removed(wsA); err != nil {
			t.Fatal(err)
		}
		if err := r.Removing(wsA); err != nil { // the order came again
			t.Fatal(err)
		}
	}
	late("removed")
	if e, _, _ := r.Get(wsA); e.State != Removed {
		t.Fatalf("%+v: a repeated order brought it back to removing", e)
	}
}

// An enrolment that never got a store holds nothing, so its place is free again. One with a store never goes like that.
func TestDropFreesOnlyAnUnboundPlace(t *testing.T) {
	r, _ := newRegister(t)
	first := reserve(t, r, wsA, app1)
	if err := r.Drop(wsA); err != nil {
		t.Fatal(err)
	}
	second := reserve(t, r, wsA, app1)
	if second.ID == first.ID || second.KeySpace == first.KeySpace {
		t.Fatal("a new enrolment has the old one's names")
	}
	if err := errors.Join(r.SetBroker(wsA, "brk_one"), r.Bind(wsA)); err != nil {
		t.Fatal(err)
	}
	if err := r.Drop(wsA); !errors.Is(err, ErrConflict) {
		t.Fatalf("%v, want ErrConflict", err)
	}
	if err := r.Bind(wsB); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bind without an enrolment: %v, want ErrNotFound", err)
	}
}

// Only who heard that the old store is gone gets the workspace another one, and the old one never takes its place again.
func TestTheNextStoreFollowsTheRemovedOne(t *testing.T) {
	r, dir := newRegister(t)
	first := reserve(t, r, wsA, app1)
	if err := errors.Join(r.SetBroker(wsA, "brk_one"), r.Bind(wsA)); err != nil {
		t.Fatal(err)
	}
	first, _, _ = r.Get(wsA)
	refused := func(when, app, after string, want error) {
		t.Helper()
		if _, err := r.Reserve(wsA, app, after); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", when, err, want)
		}
	}
	refused("a store that is here", app1, first.ID, ErrConflict)
	if err := r.Removing(wsA); err != nil {
		t.Fatal(err)
	}
	refused("one that is going", app1, first.ID, ErrRemoved)
	if err := r.Removed(wsA); err != nil {
		t.Fatal(err)
	}
	refused("without its name", app1, "", ErrRemoved)
	refused("another app", app2, first.ID, ErrConflict)
	second, err := r.Reserve(wsA, app1, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID || second.KeySpace == first.KeySpace || second.Broker != "" || second.State != Reserved {
		t.Fatalf("the next store %+v has something of %+v", second, first)
	}
	if again, err := r.Reserve(wsA, app1, first.ID); err != nil || again != second {
		t.Fatalf("asked again: %+v %v", again, err)
	}
	_ = r.Close()
	if r, err = open(t, dir, false); err != nil {
		t.Fatal(err)
	}
	r.free = func() (uint64, error) { return 1 << 40, nil }
	if former, err := r.Former(wsA); err != nil || len(former) != 1 || former[0].KeySpace != first.KeySpace {
		t.Fatalf("the register forgot the first store: %+v %v", former, err)
	}
	if err := r.Adopt(first); !errors.Is(err, ErrRemoved) {
		t.Errorf("the first store's folder is taken in again: %v", err)
	}
	if err := r.Drop(wsA); err != nil {
		t.Fatal(err)
	}
	refused("after the next one was dropped", app1, "", ErrRemoved)
	if _, err := r.Reserve(wsA, app1, first.ID); err != nil {
		t.Errorf("after the next one was dropped: %v", err)
	}
}
