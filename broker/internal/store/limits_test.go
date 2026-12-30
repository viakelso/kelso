package store_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/keywrap"
)

const (
	otherWorkspace = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	theAccount     = "account-4711-of-a-customer"
)

// openLimits sets the file up if there is none.
func openLimits(t *testing.T, dir string, kw keywrap.KeyWrapper, newKey bool) (*store.Limits, error) {
	t.Helper()
	path := filepath.Join(dir, "limits.db")
	_, err := os.Stat(path)
	l, err := store.OpenLimits(context.Background(), store.LimitsOptions{Path: path, KeyWrapper: kw, NewKey: newKey, Create: err != nil})
	if err == nil {
		t.Cleanup(func() { _ = l.Close() })
	}
	return l, err
}

func mustOpenLimits(t *testing.T, dir string, kw keywrap.KeyWrapper, newKey bool) *store.Limits {
	t.Helper()
	l, err := openLimits(t, dir, kw, newKey)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func names(t *testing.T, l *store.Limits, workspace, connector, instance, account string) store.AccountKeys {
	t.Helper()
	k, err := l.Account(context.Background(), workspace, connector, instance, account)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func narrow() brokerlocal.Ceiling {
	c := brokerlocal.DefaultCreationCap()
	c.Access = brokerlocal.AccessRead
	return c
}

func putLimit(s *store.Store, k store.AccountKeys) error {
	return s.Update(func(tx *store.Tx) error { return tx.PutLimit(k, store.AccountLimit{Ceiling: narrow()}) })
}

func limit(s *store.Store, k store.AccountKeys) (ok bool, err error) {
	err = s.View(func(tx *store.Tx) error { _, ok, err = tx.Limit(k); return err })
	return ok, err
}

// Two accounts under one name would share a limit, and a host limit under a workspace's name would not hold in another.
func TestAccountNames(t *testing.T) {
	dir := t.TempDir()
	l := mustOpenLimits(t, dir, keyring(t, dir), false)
	base := names(t, l, workspace, "gitlab", "a.example", "1")
	for what, k := range map[string]store.AccountKeys{
		"connector":       names(t, l, workspace, "github", "a.example", "1"),
		"instance":        names(t, l, workspace, "gitlab", "b.example", "1"),
		"account":         names(t, l, workspace, "gitlab", "a.example", "2"),
		"longer instance": names(t, l, workspace, "gitlab", "a.example1", "1"),
		"moved boundary":  names(t, l, workspace, "gitlaba", ".example", "1"),
	} {
		if bytes.Equal(k.Workspace[0], base.Workspace[0]) || bytes.Equal(k.Host[0], base.Host[0]) {
			t.Errorf("another %s has the same name", what)
		}
	}
	other := names(t, l, otherWorkspace, "gitlab", "a.example", "1")
	if bytes.Equal(other.Workspace[0], base.Workspace[0]) {
		t.Error("a limit of one workspace applies in another")
	}
	if !bytes.Equal(other.Host[0], base.Host[0]) {
		t.Error("a host limit doesn't apply in every workspace")
	}
	if bytes.Equal(base.Workspace[0], base.Host[0]) {
		t.Error("a workspace's limit and the host's have one name")
	}
	if _, err := l.Account(context.Background(), workspace, "gitlab", "a.example", ""); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("no account: %v", err)
	}
}

func TestLimitsFilesDontNameTheAccount(t *testing.T) {
	s, kw, dir := managed(t)
	l := mustOpenLimits(t, dir, kw, false)
	k := names(t, l, workspace, "github", "", theAccount)
	if err := errors.Join(putLimit(s, k), l.SetHost(k, narrow()), s.Close(), l.Close()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"state.db", "limits.db"} {
		path := filepath.Join(dir, f)
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", f, fi.Mode().Perm())
		}
		b, err := os.ReadFile(path) // #nosec G304 -- a test temp dir
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range []string{theAccount, base64.StdEncoding.EncodeToString([]byte(theAccount)), hex.EncodeToString([]byte(theAccount))} {
			if bytes.Contains(b, []byte(form)) {
				t.Errorf("%s names the account", f)
			}
		}
	}
	if err := os.Chmod(filepath.Join(dir, "limits.db"), 0o644); err != nil { //nolint:gosec // G302: readable on purpose
		t.Fatal(err)
	}
	if _, err := openLimits(t, dir, kw, false); !errors.Is(err, store.ErrInsecureFile) {
		t.Errorf("readable file: %v", err)
	}
}

func TestOrdinaryStoreHasNoLimits(t *testing.T) {
	s, dir := open(t)
	k := names(t, mustOpenLimits(t, dir, keyring(t, dir), false), workspace, "github", "", theAccount)
	if err := putLimit(s, k); !errors.Is(err, store.ErrNotManaged) {
		t.Errorf("write: %v", err)
	}
	if _, err := limit(s, k); !errors.Is(err, store.ErrNotManaged) {
		t.Errorf("read: %v", err)
	}
}

// With a new limits file, or one from before the latest key, no limit is found under its name. That must not look like an
// account without a limit.
func TestLostLimitsFileIsNoticed(t *testing.T) {
	s, kw, dir := managed(t)
	l := mustOpenLimits(t, dir, kw, false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "limits.db")
	old := filepath.Join(t.TempDir(), "limits.db")
	copyFile(t, path, old)

	l = mustOpenLimits(t, dir, kw, true)
	k := names(t, l, workspace, "github", "", theAccount)
	if err := errors.Join(putLimit(s, k), l.Close()); err != nil {
		t.Fatal(err)
	}
	newest := filepath.Join(t.TempDir(), "limits.db")
	copyFile(t, path, newest)

	refused := func(when string) {
		t.Helper()
		l := mustOpenLimits(t, dir, kw, false)
		for _, account := range []string{theAccount, "another"} {
			k := names(t, l, workspace, "github", "", account)
			if _, err := limit(s, k); !errors.Is(err, store.ErrCorrupt) {
				t.Errorf("%s, read: %v", when, err)
			}
			if err := putLimit(s, k); !errors.Is(err, store.ErrCorrupt) {
				t.Errorf("%s, write: %v", when, err)
			}
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(t, old, path)
	refused("an older file")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	refused("a new file")

	copyFile(t, newest, path)
	k = names(t, mustOpenLimits(t, dir, kw, false), workspace, "github", "", theAccount)
	if ok, err := limit(s, k); !ok || err != nil {
		t.Fatalf("the right file again: %v, %v", ok, err)
	}
}

// A keyring that lost the pool's MAC key answers no name, so nothing is taken for unlimited.
func TestLostLimitsKey(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	l := mustOpenLimits(t, dir, keyring(t, dir), false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = mustOpenLimits(t, dir, keyring(t, elsewhere), false)
	if _, err := l.Account(context.Background(), workspace, "github", "", theAccount); err == nil {
		t.Fatal("an account got a name without the pool's key")
	}
}

// A pool whose limits file is gone must not go on with a new one: a workspace made since then would connect an account
// that the host had limited.
func TestLimitsFileIsMadeOnce(t *testing.T) {
	dir := t.TempDir()
	o := store.LimitsOptions{Path: filepath.Join(dir, "limits.db"), KeyWrapper: keyring(t, dir)}
	for _, o.NewKey = range []bool{false, true} {
		if _, err := store.OpenLimits(context.Background(), o); !errors.Is(err, store.ErrNoLimits) {
			t.Fatalf("no file: %v", err)
		}
		if _, err := os.Stat(o.Path); err == nil {
			t.Fatal("a refused opening left a file")
		}
	}
	o.Create, o.NewKey = true, false
	l, err := store.OpenLimits(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenLimits(context.Background(), o); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("set up twice: %v", err)
	}
}

func TestLimitsKeyAfterACrash(t *testing.T) {
	dir := t.TempDir()
	kw := &faultyKeys{Keyring: keyring(t, dir), afterRotate: true}
	o := store.LimitsOptions{Path: filepath.Join(dir, "limits.db"), KeyWrapper: kw, Create: true}
	if _, err := store.OpenLimits(context.Background(), o); !errors.Is(err, errKeys) {
		t.Fatalf("setup: %v", err)
	}
	kw.afterRotate = false
	if _, err := openLimits(t, dir, kw, false); !errors.Is(err, store.ErrNoLimits) {
		t.Fatalf("a setup that didn't end: %v", err)
	}
	l, err := store.OpenLimits(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	k := names(t, l, workspace, "github", "", theAccount)
	if err := errors.Join(l.SetHost(k, narrow()), l.Close()); err != nil {
		t.Fatal(err)
	}
	kw.afterRotate = true
	if _, err := openLimits(t, dir, kw, true); !errors.Is(err, errKeys) {
		t.Fatalf("new key: %v", err)
	}
	kw.afterRotate = false
	l = mustOpenLimits(t, dir, kw, false)
	if _, ok, err := l.Host(names(t, l, workspace, "github", "", theAccount)); !ok || err != nil {
		t.Fatalf("host limit after a crash at a new key: %v, %v", ok, err)
	}
}

// Destroying every credential of a workspace changes its store key and removes the old ones. The limits' key stays.
func TestDestructionKeepsTheLimits(t *testing.T) {
	s, kw, dir := managed(t)
	l := mustOpenLimits(t, dir, kw, false)
	k := names(t, l, workspace, "github", "", theAccount)
	n := generation(t, s)
	if err := errors.Join(signIn(s, con1, n, "first"), putLimit(s, k), l.SetHost(k, narrow()), destroy(s, con1, n), l.Close()); err != nil {
		t.Fatal(err)
	}
	gone(t, s, con1)
	l = mustOpenLimits(t, dir, keyring(t, dir), false)
	k = names(t, l, workspace, "github", "", theAccount)
	if ok, err := limit(s, k); !ok || err != nil {
		t.Errorf("workspace limit: %v, %v", ok, err)
	}
	if _, ok, err := l.Host(k); !ok || err != nil {
		t.Errorf("host limit: %v, %v", ok, err)
	}
}

func TestDamagedLimitAllowsNothing(t *testing.T) {
	s, kw, dir := managed(t)
	k := names(t, mustOpenLimits(t, dir, kw, false), workspace, "github", "", theAccount)
	if err := putLimit(s, k); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return store.PutRawLimit(tx, k, []byte{0xa0}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := limit(s, k); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("damaged row: %v", err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		return tx.PutLimitNamed(k.Workspace[0], store.AccountLimit{Ceiling: narrow(), Locks: map[string]brokerlocal.Lock{"con_a": {Full: true}}})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := limit(s, k); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("a lock without a ceiling: %v", err)
	}
}

// A setup that ended while the file was written leaves one that is no database. Opening it must say what to do: neither a
// start nor the setup gets past it.
func TestHalfWrittenLimitsFile(t *testing.T) {
	for _, size := range []int{5000, 64 << 10} {
		dir := t.TempDir()
		path := filepath.Join(dir, "limits.db")
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		kw := keyring(t, dir)
		for _, create := range []bool{false, true} {
			_, err := store.OpenLimits(context.Background(), store.LimitsOptions{Path: path, KeyWrapper: kw, Create: create})
			if !errors.Is(err, store.ErrCorrupt) || !strings.Contains(err.Error(), "delete it and set the pool up again") {
				t.Fatalf("%d bytes, create %t: %v", size, create, err)
			}
		}
	}
}
