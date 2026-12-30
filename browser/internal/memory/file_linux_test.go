package memory

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unsafe"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// inside is a private field of bbolt, which has no other way to make its file fail.
func inside[T any](t *testing.T, db *bolt.DB, path ...string) *T {
	t.Helper()
	v := reflect.ValueOf(db).Elem()
	for _, name := range path {
		if v = v.FieldByName(name); !v.IsValid() {
			t.Fatalf("bbolt has no %v any more", path)
		}
	}
	return (*T)(unsafe.Pointer(v.UnsafeAddr())) //nolint:gosec // a test
}

// failing makes one step of the file's writes fail: the n-th write, counted from 0, or the sync after it. n -1: none. It
// returns how many writes there were, and a function that gives the disk back.
func failing(t *testing.T, m *Memory, n int, how string) (*int, func()) {
	t.Helper()
	fd := int((*inside[*os.File](t, m.db, "file")).Fd())
	write := inside[func([]byte, int64) (int, error)](t, m.db, "ops", "writeAt")
	real := *write
	writes, heal := new(int), func() { *write = real }
	*write = func(b []byte, at int64) (int, error) {
		*writes++
		if *writes-1 != n {
			return real(b, at)
		}
		switch how {
		case "nothing written":
			return 0, unix.EIO
		case "half written": // a sector is written whole or not at all
			_, _ = real(b[:512], at)
			return 0, unix.EIO
		}
		saved, err := unix.Dup(fd)
		null, err2 := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if errors.Join(err, err2) != nil {
			t.Fatal(err, err2)
		}
		heal = func() {
			*write = real
			if err := errors.Join(unix.Dup3(saved, fd, unix.O_CLOEXEC), unix.Close(saved), unix.Close(null)); err != nil {
				t.Error(err)
			}
		}
		w, err := real(b, at)
		if err := unix.Dup3(null, fd, unix.O_CLOEXEC); err != nil { // it takes every write, and no sync
			t.Fatal(err)
		}
		return w, err
	}
	return writes, func() { heal() }
}

// all is everything a memory knows.
func all(m *Memory) string {
	out := fmt.Sprint(m.last, m.lost, len(m.started), m.Started("a"), m.Started("b"))
	for _, id := range m.Profiles() {
		p, _ := m.Profile(id)
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(p.Want)
		out += fmt.Sprintf(" %s %d %x", id, p.Failure, b)
	}
	for _, e := range m.Events() {
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(e)
		out += fmt.Sprintf(" %x", b)
	}
	return out
}

// some is a memory with something of everything.
func some(t *testing.T) *Memory {
	t.Helper()
	m := first(t)
	_, err := m.Add(moved("p"))
	_, err2 := m.Add(moved("p"))
	if err := errors.Join(err, err2, m.Set(running("p", 1, "a"), true), m.Set(stopped("q", 1), false)); err != nil {
		t.Fatal(err)
	}
	return m
}

// Wherever a write fails, the caller hears of it, nothing is written on top of it, and the next process finds the state
// before or after the change and nothing between. A sync that fails counts as well: without it a power cut takes back what
// the caller has acted on.
func TestDiskThatFails(t *testing.T) {
	for name, do := range map[string]func(*Memory) error{
		"set":     func(m *Memory) error { return m.Set(running("p", 2, "b"), true) },
		"fail":    func(m *Memory) error { return m.Fail("p", 1, v1.Failure_FAILURE_GONE) },
		"add":     func(m *Memory) error { _, err := m.Add(moved("p")); return err },
		"confirm": func(m *Memory) error { return m.Confirm(1) },
	} {
		good := some(t)
		before := all(good)
		steps, _ := failing(t, good, -1, "")
		if err := do(good); err != nil {
			t.Fatal(err)
		}
		after := all(good)
		if *steps < 3 {
			t.Fatalf("%s: only %d writes", name, *steps)
		}
		for n := range *steps {
			for _, how := range []string{"nothing written", "half written", "no sync"} {
				t.Run(fmt.Sprint(name, " ", n, " ", how), func(t *testing.T) {
					m := some(t)
					_, heal := failing(t, m, n, how)
					err := do(m)
					heal()
					if !errors.Is(err, ErrStuck) || all(m) != before {
						t.Errorf("%v, and it knows %s", err, all(m))
					}
					_, added := m.Add(moved("p"))
					for _, err := range []error{added, m.Set(running("p", 9, "z"), true), m.Set(stopped("p", 9), false), m.Fail("q", 1, 1), m.Confirm(2)} {
						if !errors.Is(err, ErrStuck) {
							t.Errorf("a change after it: %v", err)
						}
					}
					m = restart(t, m)
					if got := all(m); got != before && got != after {
						t.Errorf("then it knows %s\nbefore %s\nafter  %s", got, before, after)
					}
					if err := m.Set(running("p", 9, "a"), true); !errors.Is(err, ErrStarted) {
						t.Errorf("the session starts again: %v", err)
					}
				})
			}
		}
	}
}

// A copy from the past stays lost although the disk fails just when it is noticed.
func TestOldCopyOnADiskThatFails(t *testing.T) {
	for _, how := range []string{"nothing written", "no sync"} {
		m := some(t)
		_, heal := failing(t, m, 0, how)
		err := m.Confirm(9)
		heal()
		if !errors.Is(err, ErrLost) {
			t.Errorf("%s: %v", how, err)
		}
		if err := m.Set(running("p", 2, "b"), true); err == nil {
			t.Errorf("%s: a session starts", how)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(m.dir); !errors.Is(err, ErrLost) {
			t.Errorf("%s: after a restart: %v", how, err)
		}
	}
}

// When the disk refuses everything just then, nothing on it says that the copy is old. The next process must not trust it
// either: it starts nothing until the gateway has spoken, and then never again.
func TestOldCopyOnADiskThatRefusesEverything(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to every folder")
	}
	m := some(t)
	_, heal := failing(t, m, 0, "nothing written")
	if err := os.Chmod(m.dir, 0o500); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	err := m.Confirm(9)
	heal()
	if err2 := os.Chmod(m.dir, 0o700); !errors.Is(err, ErrLost) || err2 != nil { //nolint:gosec // a folder
		t.Fatal(err, err2)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = unconfirmed(t, m.dir) // the disk is good again, and the copy looks whole
	if err := m.Set(running("p", 2, "b"), true); !errors.Is(err, ErrUnconfirmed) {
		t.Errorf("before the gateway has spoken: %v", err)
	}
	if err := m.Confirm(9); !errors.Is(err, ErrLost) {
		t.Errorf("the gateway: %v", err)
	}
	if err := m.Set(running("p", 2, "b"), true); !errors.Is(err, ErrLost) {
		t.Errorf("after it: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(m.dir); !errors.Is(err, ErrLost) {
		t.Errorf("after another restart: %v", err)
	}
}

// Damage that bbolt itself can't see: a record that is missing or from an earlier time, in a file that is fine otherwise.
func TestMissingRecord(t *testing.T) {
	for name, do := range map[string]func(*bolt.Tx) error{
		"a session":         func(tx *bolt.Tx) error { return tx.Bucket(sessions).Delete([]byte("a")) },
		"a profile":         func(tx *bolt.Tx) error { return tx.Bucket(profiles).Delete([]byte("q")) },
		"an event":          func(tx *bolt.Tx) error { return tx.Bucket(events).Delete(number(2)) },
		"an earlier number": func(tx *bolt.Tx) error { return tx.Bucket(about).Put(last, number(1)) },
		"another's profile": func(tx *bolt.Tx) error {
			return tx.Bucket(profiles).Put([]byte("r"), tx.Bucket(profiles).Get([]byte("q")))
		},
		"all sessions":      func(tx *bolt.Tx) error { return tx.DeleteBucket(sessions) },
		"what it is about":  func(tx *bolt.Tx) error { return tx.DeleteBucket(about) },
		"the sum":           func(tx *bolt.Tx) error { return tx.DeleteBucket(whole) },
		"what the sum says": func(tx *bolt.Tx) error { return tx.Bucket(whole).Delete(whole) },
		"only one sum": func(tx *bolt.Tx) error {
			return tx.Bucket(whole).Put([]byte("x"), bytes.Clone(tx.Bucket(whole).Get(whole)))
		},
		"the format": func(tx *bolt.Tx) error { return tx.Bucket(about).Delete(format) },
	} {
		m := some(t)
		if err := errors.Join(m.db.Update(do), m.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(m.dir); !errors.Is(err, ErrLost) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := some(t)
	if err := errors.Join(commit(m.db, func(c *change) { c.put(about, format, []byte{version + 1}) }), m.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(m.dir); err == nil || errors.Is(err, ErrLost) {
		t.Errorf("a newer format, which isn't lost: %v", err)
	}
}

// A host without its memory never makes a new one by itself, and enrolment never puts one over what is there.
func TestLost(t *testing.T) {
	for name, lose := range map[string]func(dir string) error{
		"the folder": os.RemoveAll,
		"the file":   func(dir string) error { return os.Remove(file(dir)) },
	} {
		m := some(t)
		if err := errors.Join(m.Close(), lose(m.dir)); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := Open(m.dir); !errors.Is(err, ErrLost) {
				t.Errorf("without %s: %v", name, err)
			}
		}
		if err := Create(m.dir); err != nil { // to open it must leave nothing behind
			t.Errorf("a new enrolment without %s: %v", name, err)
		}
	}
	if err := Create(some(t).dir); err == nil {
		t.Error("a new memory in place of one that is there")
	}
	other := t.TempDir()
	if err := errors.Join(os.Chmod(other, 0o700), os.WriteFile(filepath.Join(other, "notes"), nil, 0o600)); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	if err := Create(other); err == nil {
		t.Error("a memory in a folder of something else")
	}
}

// Somebody else who can write to the folder or the file could take a session out of it, or put another file in its place.
func TestNotPrivate(t *testing.T) {
	link := func(path string) error {
		return errors.Join(os.Rename(path, path+"-real"), os.Symlink(path+"-real", path))
	}
	for name, open := range map[string]func(dir string) error{
		"an open folder":   func(dir string) error { return os.Chmod(dir, 0o750) }, //nolint:gosec // the point of the test
		"a linked folder":  link,
		"an open file":     func(dir string) error { return os.Chmod(file(dir), 0o640) }, //nolint:gosec // the point of the test
		"a linked file":    func(dir string) error { return link(file(dir)) },
		"a folder as file": func(dir string) error { return errors.Join(os.Remove(file(dir)), os.Mkdir(file(dir), 0o700)) },
	} {
		m := some(t)
		if err := errors.Join(m.Close(), open(m.dir)); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(m.dir); err == nil || errors.Is(err, ErrLost) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := Create(dir); !errors.Is(err, errNotPrivate) {
		t.Errorf("made in an open folder: %v", err)
	}
}

// A new folder that isn't on the disk yet is gone after a power cut. A parent that can't be read can't be synced either.
func TestNewFolderIsSynced(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read every folder")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o300); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) }) //nolint:gosec // a folder
	if err := Create(filepath.Join(parent, "memory")); !errors.Is(err, os.ErrPermission) {
		t.Errorf("its parent wasn't synced: %v", err)
	}
}

// Another process on the same file would start a session a second time. So would this one, if it went on after it has given
// the file away.
func TestOneOwner(t *testing.T) {
	m := some(t)
	if _, err := Open(m.dir); !errors.Is(err, ErrOpen) {
		t.Errorf("a second owner: %v", err)
	}
	next := restart(t, m)
	if err := next.Set(stopped("p", 10), false); err != nil {
		t.Fatal(err)
	}
	_, added := m.Add(moved("p"))
	for _, err := range []error{added, m.Set(running("p", 2, "b"), true), m.Fail("p", 1, 1), m.Confirm(0), m.Confirm(1), m.Confirm(9)} {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("the old owner changes something: %v", err)
		}
	}
	if err := m.Close(); err != nil {
		t.Errorf("closed twice: %v", err)
	}
	if p, _ := restart(t, next).Profile("p"); p.Want.GetNumber() != 10 {
		t.Errorf("number %d", p.Want.GetNumber())
	}
}
