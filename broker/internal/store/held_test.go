package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

func enrolment() store.Enrolment {
	return store.Enrolment{ID: "enr_1", Pool: "brk_pool", Broker: "brk_store", App: "app_1", KeySpace: store.NewKeySpace()}
}

// openHeld opens a pool's store as the pool does.
func openHeld(t *testing.T, dir string, kw keywrap.KeyWrapper, e store.Enrolment) (*store.Store, error) {
	t.Helper()
	path := filepath.Join(dir, "state.db")
	_, missing := os.Lstat(path)
	s, err := store.Open(context.Background(), store.Options{Path: path, KeyWrapper: kw, Workspace: workspace, BrokerGroup: group,
		Managed: true, Enrolment: &e, Create: missing != nil})
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

func mustHeld(t *testing.T, dir string, kw keywrap.KeyWrapper, e store.Enrolment) *store.Store {
	t.Helper()
	s, err := openHeld(t, dir, kw, e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// enrolled returns a store in use with a credential of con1 and one of con2, signed in as 1 and 2.
func enrolled(t *testing.T) (*store.Store, *faultyKeys, string, store.Enrolment) {
	t.Helper()
	dir, e := t.TempDir(), enrolment()
	kw := &faultyKeys{Keyring: keyring(t, dir)}
	s := mustHeld(t, dir, kw, e)
	catchUp(t, s, 0)
	if err := s.Update(func(tx *store.Tx) error { return errors.Join(tx.PutRecord(record(con1)), tx.PutRecord(record(con2))) }); err != nil {
		t.Fatal(err)
	}
	for _, con := range []string{con1, con2} {
		if err := signIn(s, con, generation(t, s), "secret of "+con); err != nil {
			t.Fatal(err)
		}
	}
	return s, kw, dir, e
}

func catchUp(t *testing.T, s *store.Store, highest uint64, orders ...store.Order) {
	t.Helper()
	if err := s.CatchUp(context.Background(), store.Standing{Highest: highest, Retired: orders}, false); err != nil {
		t.Fatal(err)
	}
}

func upTo(con string, n uint64) store.Order {
	return store.Order{Connection: con, Slot: "default", UpTo: n}
}

func versions(kw *faultyKeys, e store.Enrolment) []keywrap.KeyRef {
	return kw.Versions(keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential)
}

func TestHeldStoreIsOfNoUse(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	s = mustHeld(t, dir, kw, e)
	_, read := s.Credential(context.Background(), con1, "default")
	_, number := s.NewGeneration()
	for what, err := range map[string]error{
		"reading a credential": read,
		"a new sign-in":        number,
		"a view":               s.View(func(*store.Tx) error { return nil }),
		"a change":             s.Update(func(*store.Tx) error { return nil }),
		"a key change":         s.ReplaceKey(context.Background(), 1),
		"making up for one":    s.DestroyRetired(context.Background()),
	} {
		if !errors.Is(err, store.ErrHeld) {
			t.Errorf("%s: %v, want ErrHeld", what, err)
		}
	}
	if s.Available() {
		t.Error("a held store says it can be used")
	}
	catchUp(t, s, 2)
	opens(t, s, con1, "secret of "+con1)
	if !s.Available() {
		t.Error("the store stays held")
	}
}

// Opening alone changes no key, or looking at an old copy would make the newer file unreadable.
func TestHeldOpeningChangesNoKey(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	kw.destroy = true
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatalf("destroy: %v", err)
	}
	kw.destroy = false
	_ = s.Close()
	before := versions(kw, e)
	s = mustHeld(t, dir, kw, e)
	if got := versions(kw, e); len(before) < 2 || !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
	catchUp(t, s, 2)
	if got := versions(kw, e); len(got) != 1 {
		t.Fatalf("keys after catching up: %v, want the open destruction done", got)
	}
	gone(t, s, con1)
	opens(t, s, con2, "secret of "+con2)
}

func TestNewHeldStoreMakesNoKey(t *testing.T) {
	dir, e := t.TempDir(), enrolment()
	kw := &faultyKeys{Keyring: keyring(t, dir)}
	s := mustHeld(t, dir, kw, e)
	if got := versions(kw, e); len(got) != 0 {
		t.Fatalf("keys %v before the gateway was heard", got)
	}
	if st, err := s.Standing(); err != nil || st.Highest != 0 || len(st.Retired) != 0 {
		t.Fatalf("standing %+v, %v", st, err)
	}
	catchUp(t, s, 7)
	if n := generation(t, s); n != 8 {
		t.Fatalf("the next sign-in is %d, want 8: 7 was given before", n)
	}
}

// A store from a backup still has what was destroyed since, and would give numbers a second time.
func TestOlderStoreCatchesUp(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	file := filepath.Join(dir, "state.db")
	copyFile(t, file, file+".old")
	copyFile(t, filepath.Join(dir, "keyring"), filepath.Join(dir, "keyring.bak"))
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 2)
	if err := destroy(s, con1, 3); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	// Both the store and its keys come back, so nothing but the gateway's word can tell.
	copyFile(t, file+".old", file)
	copyFile(t, filepath.Join(dir, "keyring.bak"), filepath.Join(dir, "keyring"))
	kr, err := localfile.New(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	kw = &faultyKeys{Keyring: kr}
	old := versions(kw, e)
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 3, upTo(con1, 3))
	gone(t, s, con1)
	opens(t, s, con2, "secret of "+con2)
	if got := versions(kw, e); len(got) != 1 || slices.Contains(old, got[0]) {
		t.Fatalf("keys %v, want one new key: the old one opens the destroyed credential", got)
	}
	if n := generation(t, s); n != 4 {
		t.Fatalf("the next sign-in is %d, want 4", n)
	}
	if err := signIn(s, con1, 3, "late"); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("a destroyed sign-in: %v, want ErrRetired", err)
	}
}

// Where nothing is missing the credentials keep their key, but other versions, as from a keyring of a backup, go.
func TestCatchingUpLeavesOneKey(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	have := versions(kw, e)
	s = mustHeld(t, dir, kw, e)
	catchUp(t, s, 2)
	if got := versions(kw, e); !slices.Equal(got, have) {
		t.Fatalf("keys %v, want %v: nothing went", got, have)
	}
	// A keyring from a backup that was made before the old key went.
	ring := filepath.Join(dir, "keyring")
	kw.destroy = true
	if err := destroy(s, con1, 1); !errors.Is(err, errKeys) {
		t.Fatal(err)
	}
	copyFile(t, ring, ring+".old")
	kw.destroy = false
	if err := s.DestroyRetired(context.Background()); err != nil {
		t.Fatal(err)
	}
	have = versions(kw, e)
	copyFile(t, ring+".old", ring)
	kw.Keyring = keyring(t, dir)
	if got := versions(kw, e); len(got) != len(have)+1 {
		t.Fatalf("keys %v, want an older one beside %v", got, have)
	}
	catchUp(t, s, 2) // also a store in use: the pool connected again
	if got := versions(kw, e); !slices.Equal(got, have) {
		t.Fatalf("keys %v, want only the store's own %v", got, have)
	}
	opens(t, s, con2, "secret of "+con2)
}

func TestCatchingUpGoesOnAfterAFailure(t *testing.T) {
	for name, fail := range map[string]func(*faultyKeys, bool){
		"rotate":        func(k *faultyKeys, v bool) { k.rotate = v },
		"after rotate":  func(k *faultyKeys, v bool) { k.afterRotate = v },
		"wrap":          func(k *faultyKeys, v bool) { k.wrap = v },
		"destroy":       func(k *faultyKeys, v bool) { k.destroy = v },
		"after destroy": func(k *faultyKeys, v bool) { k.afterDestroy = v },
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir, e := enrolled(t)
			_ = s.Close()
			s = mustHeld(t, dir, kw, e)
			fail(kw, true)
			word := store.Standing{Highest: 2, Retired: []store.Order{upTo(con1, 1)}}
			if err := s.CatchUp(context.Background(), word, false); !errors.Is(err, errKeys) {
				t.Fatalf("catching up: %v", err)
			}
			if _, err := s.Credential(context.Background(), con2, "default"); !errors.Is(err, store.ErrHeld) {
				t.Fatalf("the store is in use although its key change failed: %v", err)
			}
			fail(kw, false)
			_ = s.Close()
			s = mustHeld(t, dir, kw, e)
			catchUp(t, s, 2, upTo(con1, 1))
			gone(t, s, con1)
			opens(t, s, con2, "secret of "+con2)
			if got := versions(kw, e); len(got) != 1 {
				t.Fatalf("keys %v", got)
			}
		})
	}
}

// The store or the keyring is older than the other. A new key would destroy the one the newer file needs.
func TestStoreWithoutItsKeyWaitsForTheHost(t *testing.T) {
	for _, same := range []bool{false, true} { // whether the keyring has another key under the lost one's name
		s, kw, dir, e := enrolled(t)
		_ = s.Close()
		file := filepath.Join(dir, "state.db")
		ring := filepath.Join(dir, "keyring")
		copyFile(t, file, file+".old")
		copyFile(t, ring, ring+".old")
		s = mustHeld(t, dir, kw, e)
		catchUp(t, s, 2, upTo(con1, 1))
		_ = s.Close()
		if same { // the old keyring made a second version of its own, which isn't this store's second
			copyFile(t, ring+".old", ring)
			kr, err := localfile.New(ring)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kr.Rotate(context.Background(), keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential); err != nil {
				t.Fatal(err)
			}
			kw = &faultyKeys{Keyring: kr}
		} else {
			copyFile(t, file+".old", file)
		}
		before := versions(kw, e)
		s = mustHeld(t, dir, kw, e)
		word := store.Standing{Highest: 2, Retired: []store.Order{upTo(con1, 1)}}
		if err := s.CatchUp(context.Background(), word, false); !errors.Is(err, store.ErrKeyUnknown) {
			t.Fatalf("same name %t: %v, want ErrKeyUnknown", same, err)
		}
		if got := versions(kw, e); !slices.Equal(got, before) {
			t.Fatalf("same name %t: keys %v, before %v", same, got, before)
		}
		if err := s.CatchUp(context.Background(), word, true); err != nil {
			t.Fatalf("the host accepted it: %v", err)
		}
		if err := signIn(s, con1, generation(t, s), "again"); err != nil {
			t.Fatal(err)
		}
		opens(t, s, con1, "again")
	}
}

// A key backend that is away is no lost key.
func TestCatchingUpWithoutTheBackend(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	s = mustHeld(t, dir, awayKeys{kw}, e)
	before := versions(kw, e)
	for _, newKey := range []bool{false, true} { // the host's yes is for a lost key only
		err := s.CatchUp(context.Background(), store.Standing{Highest: 2}, newKey)
		if !errors.Is(err, errKeys) || errors.Is(err, store.ErrKeyUnknown) {
			t.Fatalf("%v, want the backend's own error", err)
		}
	}
	if got := versions(kw, e); !slices.Equal(got, before) {
		t.Fatalf("keys %v, before %v", got, before)
	}
}

type awayKeys struct{ *faultyKeys }

func (awayKeys) Unwrap(context.Context, keywrap.WrappedKey, []byte) ([]byte, error) {
	return nil, errKeys
}

func TestStandingNamesWhatIsRetired(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	if err := destroy(s, con1, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con2, "default"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := signIn(s, con1, generation(t, s), "third"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	st, err := mustHeld(t, dir, kw, e).Standing()
	if err != nil {
		t.Fatal(err)
	}
	// con1's third sign-in is in use, so all before it are gone. con2's was deleted on the host, without an order.
	if want := []store.Order{upTo(con1, 2), upTo(con2, 2)}; st.Highest != 3 || !slices.Equal(st.Retired, want) {
		t.Fatalf("standing %+v, want 3 and %v", st, want)
	}
}

// Nothing of a list with one bad entry counts: a confirmation covers the list as a whole.
func TestBadWordChangesNothing(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	s = mustHeld(t, dir, kw, e)
	for _, word := range []store.Standing{
		{Highest: store.MaxGeneration + 1},
		{Highest: store.MaxGeneration},                                     // no number would be left
		{Highest: 2, Retired: []store.Order{upTo(con1, 1), upTo(con2, 3)}}, // beyond the highest
		{Highest: 2, Retired: []store.Order{upTo(con1, 1), upTo(con2, 0)}},
		{Highest: 2, Retired: []store.Order{upTo(con1, 1), {Connection: con2, UpTo: 1}}},
		{Highest: 2, Retired: []store.Order{upTo(con1, 1), {Connection: con2, Slot: "app", UpTo: 1}}},
	} {
		if err := s.CatchUp(context.Background(), word, false); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%+v: %v, want ErrInvalid", word, err)
		}
	}
	catchUp(t, s, 2)
	opens(t, s, con1, "secret of "+con1)
	if n := generation(t, s); n != 3 {
		t.Fatalf("the next sign-in is %d, want 3", n)
	}
}

func TestOrdinaryWorkspaceTakesNoOrders(t *testing.T) {
	dir, e := t.TempDir(), enrolment()
	e.App, e.Ordinary = "", true
	s := mustHeld(t, dir, keyring(t, dir), e)
	err := s.CatchUp(context.Background(), store.Standing{Highest: 1, Retired: []store.Order{upTo(con1, 1)}}, false)
	if !errors.Is(err, store.ErrNoOrders) {
		t.Fatalf("%v, want ErrNoOrders", err)
	}
	catchUp(t, s, 1)
	if err := destroy(s, con1, 1); !errors.Is(err, store.ErrNoOrders) {
		t.Fatalf("an order in use: %v, want ErrNoOrders", err)
	}
	if s.TakesOrders() {
		t.Fatal("the store of an ordinary workspace takes the gateway's orders")
	}
	managed, _, _, _ := enrolled(t)
	if !managed.TakesOrders() {
		t.Fatal("a managed workspace's store takes no orders")
	}
}

func TestEnrolmentNeverChanges(t *testing.T) {
	s, kw, dir, e := enrolled(t)
	_ = s.Close()
	for name, change := range map[string]func(*store.Enrolment){
		"id":        func(e *store.Enrolment) { e.ID = "enr_2" },
		"pool":      func(e *store.Enrolment) { e.Pool = "brk_other" },
		"broker":    func(e *store.Enrolment) { e.Broker = "brk_other" },
		"app":       func(e *store.Enrolment) { e.App = "app_2" },
		"kind":      func(e *store.Enrolment) { e.App, e.Ordinary = "", true },
		"key space": func(e *store.Enrolment) { e.KeySpace = store.NewKeySpace() },
	} {
		other := e
		change(&other)
		if _, err := openHeld(t, dir, kw, other); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("another %s: %v, want ErrInvalid", name, err)
		}
	}
	// Without the enrolment the store wouldn't be held.
	if _, err := openManaged(t, dir, kw); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("without the enrolment: %v, want ErrInvalid", err)
	}
	catchUp(t, mustHeld(t, dir, kw, e), 2)
}

func TestEnrolmentIsComplete(t *testing.T) {
	for name, change := range map[string]func(*store.Enrolment){
		"no id":              func(e *store.Enrolment) { e.ID = "" },
		"no pool":            func(e *store.Enrolment) { e.Pool = "" },
		"no broker":          func(e *store.Enrolment) { e.Broker = "" },
		"managed by nobody":  func(e *store.Enrolment) { e.App = "" },
		"ordinary with app":  func(e *store.Enrolment) { e.Ordinary = true },
		"a workspace's keys": func(e *store.Enrolment) { e.KeySpace = workspace },
		"the pool's keys":    func(e *store.Enrolment) { e.KeySpace = "pool" },
	} {
		dir, e := t.TempDir(), enrolment()
		change(&e)
		if _, err := openHeld(t, dir, keyring(t, dir), e); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	dir, e := t.TempDir(), enrolment()
	if _, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir),
		Workspace: workspace, BrokerGroup: group, Enrolment: &e}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("an ordinary store with an enrolment: %v, want ErrInvalid", err)
	}
}

// Whoever wants to drop an enrolment asks this first. Damage that makes a store look new doesn't let it go.
func TestLook(t *testing.T) {
	is := func(what, dir string, want store.Contents, wantErr error) {
		t.Helper()
		if got, err := store.Look(filepath.Join(dir, "state.db")); got != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: %v %v, want %v and the error %v", what, got, err, want, wantErr)
		}
	}
	dir := t.TempDir()
	write := func(b []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, "state.db")
		if err := errors.Join(os.RemoveAll(path), os.WriteFile(path, b, mode)); err != nil { //nolint:gosec // G703: a folder of this test alone
			t.Fatal(err)
		}
	}
	is("no file", dir, store.Nothing, nil)
	write(nil, 0o600)
	is("an empty file", dir, store.Nothing, nil)
	fresh := freshFile(t)
	write(fresh, 0o600)
	is("a file without anything in it", dir, store.Nothing, nil)
	write([]byte("something else"), 0o644)
	if got, err := store.Look(filepath.Join(dir, "state.db")); got != 0 || !errors.Is(err, store.ErrInsecureFile) || errors.Is(err, store.ErrCorrupt) {
		t.Errorf("a file that others can read: %v %v, want ErrInsecureFile alone: it may be a good one", got, err)
	}
	// A power cut can leave any part of the first write. Reading on would end the whole process.
	page := len(fresh) / 4
	for n := range 4 {
		write(fresh[:n*page+1], 0o600)
		is(fmt.Sprintf("%d pages and a byte", n), dir, 0, store.ErrCorrupt)
		if n == 0 {
			continue
		}
		write(fresh[:n*page], 0o600)
		is(fmt.Sprintf("%d pages", n), dir, 0, store.ErrCorrupt)
		write(append(bytes.Clone(fresh[:n*page]), make([]byte, len(fresh)-n*page)...), 0o600)
		is(fmt.Sprintf("%d pages and zeros", n), dir, 0, store.ErrCorrupt)
	}
	write(make([]byte, len(fresh)), 0o600)
	is("zeros", dir, 0, store.ErrCorrupt)

	dir = t.TempDir()
	kw := &faultyKeys{Keyring: keyring(t, dir)}
	e := enrolment()
	s := mustHeld(t, dir, kw, e)
	_ = s.Close()
	is("never caught up", dir, store.Unused, nil)
	s, err := openHeld(t, dir, kw, e)
	if err != nil {
		t.Fatal(err)
	}
	catchUp(t, s, 0)
	_ = s.Close()
	is("caught up", dir, store.Used, nil)
	whole, err := os.ReadFile(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	write(whole[:2*page], 0o600)
	is("cut short", dir, 0, store.ErrCorrupt)

	for name, damage := range map[string]change{
		"called new":      func(tx *bolt.Tx) error { return tx.Bucket([]byte("meta")).Put([]byte("new"), []byte{1}) },
		"without meta":    func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("meta")) },
		"without a table": func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("consents")) },
	} {
		s, _, dir, _ := enrolled(t)
		if err := s.Damage(false, damage); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		is(name, dir, 0, store.ErrCorrupt)
	}
}

// freshFile is what the database writes at once when it makes a file: four pages.
func freshFile(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fresh")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	return b
}
