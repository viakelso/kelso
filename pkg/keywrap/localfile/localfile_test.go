//go:build unix

package localfile_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

var ctx = context.Background()

func newRing(t *testing.T) (*localfile.Keyring, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sub", "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	k, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func inode(t *testing.T, p string) uint64 {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sys().(*syscall.Stat_t).Ino
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func TestCreateModesAndRefusals(t *testing.T) {
	k, p := newRing(t)
	_ = k
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("keyring mode %o", m)
	}
	if m := mode(t, filepath.Dir(p)); m != 0o700 {
		t.Fatalf("directory mode %o", m)
	}
	if err := localfile.Create(p); !errors.Is(err, localfile.ErrExists) {
		t.Fatalf("overwrite: %v", err)
	}
}

// Acceptance: localfile refuses a key file not 0600.
func TestRefusesNonPrivateFile(t *testing.T) {
	_, p := newRing(t)
	for _, m := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o601, 0o610} {
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		if _, err := localfile.New(p); !errors.Is(err, localfile.ErrInsecureFile) {
			t.Errorf("mode %o: %v", m, err)
		}
	}
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := localfile.New(p); err != nil {
		t.Errorf("read-only 0400 refused: %v", err)
	}
	if _, err := localfile.New(filepath.Dir(p)); err == nil {
		t.Error("a directory accepted as keyring")
	}
	if _, err := localfile.New(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestCorruptFileErrorsDoNotLeak(t *testing.T) {
	k, p := newRing(t)
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for name, bad := range map[string][]byte{
		"truncated":   b[:len(b)/2],
		"extra field": bytes.Replace(b, []byte(`"state"`), []byte(`"KELSOCANARY":1,"state"`), 1),
		"short key":   bytes.Replace(b, []byte(`"secret": "`), []byte(`"secret": "AAAA`), 1),
		"bad alg":     bytes.Replace(b, []byte(`"A256GCM"`), []byte(`"Ed25519"`), 1),
		"bad state":   bytes.Replace(b, []byte(`"active"`), []byte(`"paused"`), 1),
		"bad version": bytes.Replace(b, []byte(`"v": 1`), []byte(`"v": 2`), 1),
	} {
		if err := os.WriteFile(p, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := localfile.New(p)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "KELSOCANARY") || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error leaks file content: %v", name, err)
		}
	}
}

func TestRotatePersistsAndReplacesByRename(t *testing.T) {
	k, p := newRing(t)
	ino := inode(t, p)
	r1, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Version != 1 || r1.Backend != localfile.Backend || !strings.HasPrefix(r1.KeyID, "key_") {
		t.Fatalf("first version %+v", r1)
	}
	if inode(t, p) == ino {
		t.Fatal("keyring rewritten in place, not renamed")
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("mode after rotate %o", m)
	}
	if got := entries(t, filepath.Dir(p)); len(got) != 1 {
		t.Fatalf("directory holds %v", got)
	}
	r2, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if r2.Version != 2 || r2.KeyID != r1.KeyID {
		t.Fatalf("second version %+v", r2)
	}
	w, err := k.Wrap(ctx, r1, bytes.Repeat([]byte{9}, 32), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	// A fresh process sees both versions; current is the newest.
	k2, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if cur, _ := k2.Current(ctx, "wsp_01", keywrap.PurposeData); cur != r2 {
		t.Fatalf("current %+v", cur)
	}
	if dek, err := k2.Unwrap(ctx, w, []byte("aad")); err != nil || !bytes.Equal(dek, bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("unwrap after reopen: %v", err)
	}
	if v := k2.Versions("wsp_01", keywrap.PurposeData); len(v) != 2 || v[0] != r1 {
		t.Fatalf("versions %+v", v)
	}
}

// A crash between writing the new keyring and the rename leaves the old one intact, and no temp file.
func TestCrashBeforeRename(t *testing.T) {
	k, p := newRing(t)
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p)
	localfile.SetBeforeRename(k, func() error { return errors.New("power cut") })
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err == nil || !strings.Contains(err.Error(), "power cut") {
		t.Fatalf("rotate: %v", err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("keyring changed")
	}
	if got := entries(t, filepath.Dir(p)); len(got) != 1 {
		t.Fatalf("temp file left: %v", got)
	}
	// The in-memory keyring didn't move either.
	if cur, _ := k.Current(ctx, "wsp_01", keywrap.PurposeData); cur.Version != 1 {
		t.Fatalf("in-memory keyring advanced to %d", cur.Version)
	}
	localfile.SetBeforeRename(k, nil)
	if r, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil || r.Version != 2 {
		t.Fatalf("rotate after recovery: %+v %v", r, err)
	}
}

// Short writes still land the whole keyring; an error after a partial write keeps the old keyring.
func TestShortWrites(t *testing.T) {
	k, p := newRing(t)
	localfile.SetWrite(k, func(f *os.File, b []byte) (int, error) { return f.Write(b[:min(len(b), 10)]) })
	r, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeGrantSign)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := k2.Current(ctx, "wsp_01", keywrap.PurposeGrantSign); err != nil || cur != r {
		t.Fatalf("after short writes: %+v %v", cur, err)
	}

	good, _ := os.ReadFile(p)
	calls := 0
	localfile.SetWrite(k, func(f *os.File, b []byte) (int, error) {
		calls++
		if calls > 1 {
			return 0, syscall.ENOSPC
		}
		return f.Write(b[:min(len(b), 10)])
	})
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeGrantSign); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("rotate on a full disk: %v", err)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(after, good) {
		t.Fatal("keyring changed after a failed write")
	}
	if got := entries(t, filepath.Dir(p)); len(got) != 1 {
		t.Fatalf("temp file left: %v", got)
	}
	localfile.SetWrite(k, func(*os.File, []byte) (int, error) { return 0, nil })
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeGrantSign); err == nil {
		t.Fatal("a write that makes no progress succeeded")
	}
}

// Prune keeps only the current version, through the same crash-safe replace.
func TestPrune(t *testing.T) {
	k, p := newRing(t)
	r1, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	r2, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	r3, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	other, _ := k.Rotate(ctx, "wsp_02", keywrap.PurposeData)
	before, _ := os.ReadFile(p)
	localfile.SetBeforeRename(k, func() error { return errors.New("power cut") })
	if _, err := k.Prune(ctx, "wsp_01", keywrap.PurposeData); err == nil {
		t.Fatal("prune ignored the crash")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("keyring changed")
	}
	localfile.SetBeforeRename(k, nil)
	removed, err := k.Prune(ctx, "wsp_01", keywrap.PurposeData)
	if err != nil || len(removed) != 2 || removed[0] != r1 || removed[1] != r2 {
		t.Fatalf("removed %+v %v", removed, err)
	}
	if v := k.Versions("wsp_01", keywrap.PurposeData); len(v) != 1 || v[0] != r3 {
		t.Fatalf("left %+v", v)
	}
	if _, err := k.Unwrap(ctx, keywrap.WrappedKey{Ref: r1, Ciphertext: make([]byte, 60)}, nil); !errors.Is(err, keywrap.ErrNotFound) {
		t.Fatalf("pruned version: %v", err)
	}
	if v := k.Versions("wsp_02", keywrap.PurposeData); len(v) != 1 || v[0] != other {
		t.Fatal("prune touched another workspace")
	}
	if removed, err := k.Prune(ctx, "wsp_01", keywrap.PurposeData); err != nil || len(removed) != 0 {
		t.Fatalf("second prune: %+v %v", removed, err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("mode %o", m)
	}
}

// A keyring on a read-only mount can't be rotated; the error says what to do and nothing changes.
func TestReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	k, p := newRing(t)
	before, _ := os.ReadFile(p)
	dir := filepath.Dir(p)
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a read-only directory, as on a read-only mount
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // restore the directory mode
	_, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if err == nil || !strings.Contains(err.Error(), "can't be replaced here") || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("rotate on a read-only directory: %v", err)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("keyring changed")
	}
	_ = os.Chmod(dir, 0o700) //nolint:gosec // restore the directory mode
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil {
		t.Fatalf("rotate where writable: %v", err)
	}
}

func TestSignPublicMAC(t *testing.T) {
	k, _ := newRing(t)
	sref, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeGrantSign)
	sig, err := k.Sign(ctx, sref, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.Public(ctx, sref)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub.(ed25519.PublicKey), []byte("message"), sig) {
		t.Fatal("signature does not verify (pure Ed25519)")
	}
	mref, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeMAC)
	m1, _ := k.MAC(ctx, mref, "pseudonym", []byte("x"))
	m2, _ := k.MAC(ctx, mref, "pseudonym", []byte("x"))
	m3, _ := k.MAC(ctx, mref, "cursor", []byte("x"))
	m4, _ := k.MAC(ctx, mref, "pseudony", []byte("mx"))
	if !bytes.Equal(m1, m2) || bytes.Equal(m1, m3) || bytes.Equal(m1, m4) || len(m1) != 32 {
		t.Fatal("MAC not deterministic or not separated by purpose label")
	}
	if _, err := k.MAC(ctx, mref, "", []byte("x")); err == nil {
		t.Fatal("empty MAC label accepted")
	}
	// Keys are used only for their purpose.
	dref, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	for name, err := range map[string]error{
		"sign with data key": func() error { _, err := k.Sign(ctx, dref, nil); return err }(),
		"wrap with sign key": func() error { _, err := k.Wrap(ctx, sref, make([]byte, 32), nil); return err }(),
		"mac with sign key":  func() error { _, err := k.MAC(ctx, sref, "p", nil); return err }(),
		"public of mac key":  func() error { _, err := k.Public(ctx, mref); return err }(),
	} {
		if !errors.Is(err, keywrap.ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
	foreign := dref
	foreign.Backend = "awskms"
	if _, err := k.Wrap(ctx, foreign, make([]byte, 32), nil); !errors.Is(err, keywrap.ErrUnsupported) {
		t.Errorf("foreign backend: %v", err)
	}
	if _, err := k.Wrap(ctx, dref, make([]byte, 16), nil); err == nil {
		t.Error("16-byte DEK accepted")
	}
	if _, err := k.Rotate(ctx, "wsp_01", "unknown"); !errors.Is(err, keywrap.ErrUnsupported) {
		t.Errorf("unknown purpose: %v", err)
	}
	if _, err := k.Current(ctx, "wsp_09", keywrap.PurposeData); !errors.Is(err, keywrap.ErrNotFound) {
		t.Errorf("no key: %v", err)
	}
}

func TestWrapBindsAADAndRef(t *testing.T) {
	k, _ := newRing(t)
	a, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	dek := bytes.Repeat([]byte{5}, 32)
	w, _ := k.Wrap(ctx, a, dek, []byte("row-1"))
	if _, err := k.Unwrap(ctx, w, []byte("row-2")); !errors.Is(err, keywrap.ErrUnwrap) {
		t.Fatalf("other AAD: %v", err)
	}
	b, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	moved := w
	moved.Ref = b
	if _, err := k.Unwrap(ctx, moved, []byte("row-1")); !errors.Is(err, keywrap.ErrUnwrap) {
		t.Fatalf("relabelled ref: %v", err)
	}
	if bytes.Contains(w.Ciphertext, dek) {
		t.Fatal("DEK in clear")
	}
}

func TestDisableAndDestroy(t *testing.T) {
	k, p := newRing(t)
	d1, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	s1, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeGrantSign)
	d2, _ := k.Rotate(ctx, "wsp_02", keywrap.PurposeData)
	if err := k.Disable(ctx, "wsp_01"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Wrap(ctx, d1, make([]byte, 32), nil); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("wrap: %v", err)
	}
	if _, err := k.Sign(ctx, s1, nil); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("sign: %v", err)
	}
	if _, err := k.Current(ctx, "wsp_01", keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("current: %v", err)
	}
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("rotate: %v", err)
	}
	if _, err := k.Wrap(ctx, d2, make([]byte, 32), nil); err != nil {
		t.Errorf("other workspace affected: %v", err)
	}
	// Disabled persists.
	k2, _ := localfile.New(p)
	if _, err := k2.Current(ctx, "wsp_01", keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("after reopen: %v", err)
	}
	if err := k.ScheduleDestroy(ctx, "wsp_01", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(ctx, s1, nil); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("after destroy: %v", err)
	}
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("rotate after destroy: %v", err)
	}
	raw, _ := os.ReadFile(p)
	var f struct {
		Keys []struct {
			Workspace string `json:"workspace"`
		} `json:"keys"`
		Disabled []string `json:"disabled_workspaces"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, k := range f.Keys {
		if k.Workspace == "wsp_01" {
			t.Error("a destroyed workspace's key is still in the file")
		}
	}
	if len(f.Disabled) != 1 || f.Disabled[0] != "wsp_01" {
		t.Errorf("disabled workspaces %v", f.Disabled)
	}
}

func TestConcurrentUse(t *testing.T) {
	k, _ := newRing(t)
	ref, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%4 == 0 {
				if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil {
					t.Error(err)
				}
				return
			}
			w, err := k.Wrap(ctx, ref, make([]byte, 32), nil)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := k.Unwrap(ctx, w, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if v := k.Versions("wsp_01", keywrap.PurposeData); len(v) != 3 {
		t.Fatalf("versions %d", len(v))
	}
}

// Regression: Disable is sticky per workspace, also for purposes the workspace had no key for yet.
func TestDisableIsSticky(t *testing.T) {
	k, p := newRing(t)
	if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	if err := k.Disable(ctx, "wsp_01"); err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []keywrap.Purpose{keywrap.PurposeMAC, keywrap.PurposeGrantSign, keywrap.PurposeData} {
		if _, err := k.Rotate(ctx, "wsp_01", purpose); !errors.Is(err, keywrap.ErrDisabled) {
			t.Errorf("rotate %s after disable: %v", purpose, err)
		}
		if _, err := k.Current(ctx, "wsp_01", purpose); !errors.Is(err, keywrap.ErrDisabled) {
			t.Errorf("current %s after disable: %v", purpose, err)
		}
	}
	k2, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k2.Rotate(ctx, "wsp_01", keywrap.PurposeMAC); !errors.Is(err, keywrap.ErrDisabled) {
		t.Errorf("rotate after reopen: %v", err)
	}
	if _, err := k2.Rotate(ctx, "wsp_02", keywrap.PurposeMAC); err != nil {
		t.Errorf("another workspace: %v", err)
	}
	if err := k.Disable(ctx, ""); err == nil {
		t.Error("empty workspace disabled")
	}
}

// Regression: a keyring in a directory others can write is refused; a symlinked keyring is resolved once and the
// link keeps pointing at the replaced file.
func TestDirectoryAndSymlink(t *testing.T) {
	_, p := newRing(t)
	dir := filepath.Dir(p)
	for _, m := range []os.FileMode{0o770, 0o707, 0o777} {
		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
		if _, err := localfile.New(p); !errors.Is(err, localfile.ErrInsecureFile) {
			t.Errorf("directory mode %o: %v", m, err)
		}
	}
	if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // group may read and enter, not write
		t.Fatal(err)
	}
	if _, err := localfile.New(p); err != nil {
		t.Fatalf("0750 directory refused: %v", err)
	}

	linkDir := t.TempDir()
	link := filepath.Join(linkDir, "keyring-link.json")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	k, err := localfile.New(link)
	if err != nil {
		t.Fatal(err)
	}
	r, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a regular file")
	}
	k2, err := localfile.New(link)
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := k2.Current(ctx, "wsp_01", keywrap.PurposeData); err != nil || cur != r {
		t.Fatalf("rotation not visible through the link: %+v %v", cur, err)
	}
	if entries(t, linkDir)[0] != "keyring-link.json" || len(entries(t, linkDir)) != 1 {
		t.Fatal("files written next to the link")
	}
}

// The event purposes: event-queue wraps subscription data keys, event-cursor MACs cursors; neither does the other's
// job.
func TestEventPurposes(t *testing.T) {
	k, _ := newRing(t)
	q, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeEventQueue)
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{7}, 32)
	w, err := k.Wrap(ctx, q, dek, []byte("sub_1"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.Unwrap(ctx, w, []byte("sub_1")); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := k.MAC(ctx, q, "cursor", []byte("x")); err == nil {
		t.Fatal("an event-queue key computed a MAC")
	}
	c, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeEventCursor)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := k.MAC(ctx, c, "cursor", []byte("sub_1|7")); err != nil || len(m) != 32 {
		t.Fatalf("cursor MAC: %v", err)
	}
	if _, err := k.Wrap(ctx, c, dek, nil); err == nil {
		t.Fatal("an event-cursor key wrapped a key")
	}
}

const crashEnv = "KELSO_TEST_KEYRING_CRASH"

// TestCrashHelper is the process that dies in TestRemovedKeysLeaveNoLeftover. On its own it does nothing.
func TestCrashHelper(t *testing.T) {
	where, path, _ := strings.Cut(os.Getenv(crashEnv), ":")
	if where == "" {
		t.Skip("run by TestRemovedKeysLeaveNoLeftover")
	}
	die := func() {
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Kill()
		}
		select {}
	}
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	if where == "half-written" {
		localfile.SetWrite(k, func(f *os.File, b []byte) (int, error) {
			_, _ = f.Write(b[:len(b)*9/10])
			die()
			return 0, nil
		})
	} else {
		localfile.SetBeforeRename(k, func() error { die(); return nil })
	}
	_, _ = k.Rotate(ctx, "wsp_01", keywrap.PurposeRoot)
}

// A process that dies while it replaces the keyring leaves a file with every key beside it. Whoever removes a key after
// that expects it to be gone, so the file goes too, or the removal fails and can be repeated.
func TestRemovedKeysLeaveNoLeftover(t *testing.T) {
	removals := map[string]func(k *localfile.Keyring, old keywrap.KeyRef) error{
		"prune": func(k *localfile.Keyring, old keywrap.KeyRef) error {
			_, err := k.Prune(ctx, "wsp_01", keywrap.PurposeRoot)
			return err
		},
		"retire": func(k *localfile.Keyring, old keywrap.KeyRef) error {
			return k.Retire(ctx, "wsp_01", keywrap.PurposeRoot, []uint32{old.Version})
		},
		"destroy others": func(k *localfile.Keyring, _ keywrap.KeyRef) error {
			keep, err := k.Current(ctx, "wsp_01", keywrap.PurposeRoot)
			if err != nil {
				return err
			}
			return k.DestroyOthers(ctx, keep)
		},
		"delete a workspace": func(k *localfile.Keyring, _ keywrap.KeyRef) error { return k.ScheduleDestroy(ctx, "wsp_01", 0) },
	}
	for name, remove := range removals {
		for _, where := range []string{"before-rename", "half-written"} {
			t.Run(name+" "+where, func(t *testing.T) {
				k, path := newRing(t)
				old, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeRoot)
				if err != nil {
					t.Fatal(err)
				}
				secret := onlySecret(t, path)
				crash(t, where, path)
				if got := holders(t, path, secret); len(got) != 2 {
					t.Fatalf("the old key is in %v, want the keyring and what the crash left", got)
				}
				// Files that only look alike, and what a link points at, aren't the keyring's to remove.
				target := filepath.Join(t.TempDir(), "target")
				for _, p := range []string{target, path + ".notes.tmp", path + ".00112233445566.tmp"} {
					if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, path+".aabbccddeeff.tmp"); err != nil {
					t.Fatal(err)
				}
				if k, err = localfile.New(path); err != nil {
					t.Fatal(err)
				}
				if _, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeRoot); err != nil {
					t.Fatal(err)
				}
				// One that can't be removed: an error, and the key stays so that the removal can be repeated.
				blocked := path + ".ffeeddccbbaa.tmp"
				if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := remove(k, old); err == nil {
					t.Fatal("a leftover that can't be removed isn't reported")
				}
				if !slices.Contains(k.Versions("wsp_01", keywrap.PurposeRoot), old) {
					t.Fatal("the key is gone though its removal failed")
				}
				if err := os.RemoveAll(blocked); err != nil {
					t.Fatal(err)
				}
				if err := remove(k, old); err != nil {
					t.Fatal(err)
				}
				if got := holders(t, path, secret); len(got) != 0 {
					t.Fatalf("the removed key is still in %v", got)
				}
				if got := entries(t, filepath.Dir(path)); len(got) != 3 {
					t.Fatalf("left: %v, want the keyring and the two files that aren't its own", got)
				}
				if _, err := os.Stat(target); err != nil {
					t.Fatalf("a link was followed: %v", err)
				}
			})
		}
	}
}

// A key removed before a release that removes leftovers may still be in one, with nothing left to remove.
func TestNothingToRemoveRemovesLeftovers(t *testing.T) {
	for name, remove := range map[string]func(k *localfile.Keyring, only keywrap.KeyRef) error{
		"retire": func(k *localfile.Keyring, _ keywrap.KeyRef) error {
			return k.Retire(ctx, "wsp_01", keywrap.PurposeRoot, nil)
		},
		"destroy others": func(k *localfile.Keyring, only keywrap.KeyRef) error { return k.DestroyOthers(ctx, only) },
	} {
		t.Run(name, func(t *testing.T) {
			k, path := newRing(t)
			only, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeRoot)
			if err != nil {
				t.Fatal(err)
			}
			crash(t, "before-rename", path)
			if err := remove(k, only); err != nil {
				t.Fatal(err)
			}
			if got := entries(t, filepath.Dir(path)); len(got) != 1 {
				t.Fatalf("left: %v, want the keyring alone", got)
			}
		})
	}
}

// crash lets another process die while it adds a key to the keyring.
func crash(t *testing.T, where, path string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), crashEnv+"="+where+":"+path)
	if err := cmd.Run(); err == nil {
		t.Fatal("the helper didn't die")
	}
}

// onlySecret returns the encoded secret of a keyring with one key.
func onlySecret(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ring struct {
		Keys []struct {
			Secret string `json:"secret"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &ring); err != nil || len(ring.Keys) != 1 || ring.Keys[0].Secret == "" {
		t.Fatalf("keyring: %v", err)
	}
	return []byte(ring.Keys[0].Secret)
}

// holders names the files beside the keyring, itself included, that hold secret.
func holders(t *testing.T, path string, secret []byte) (names []string) {
	t.Helper()
	for _, n := range entries(t, filepath.Dir(path)) {
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(path), n)); err == nil && bytes.Contains(b, secret) {
			names = append(names, n)
		}
	}
	return names
}

// DestroyOthers is what makes a destroyed credential unreadable in every copy of a broker pool's store: no older version
// may stay, and nobody else's key may go.
func TestDestroyOthers(t *testing.T) {
	ctx := context.Background()
	k, path := newRing(t)
	rotate := func(ws keywrap.WorkspaceID, p keywrap.Purpose) keywrap.KeyRef {
		t.Helper()
		r, err := k.Rotate(ctx, ws, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const mine, other = keywrap.WorkspaceID("ws_1"), keywrap.WorkspaceID("ws_2")
	old, keep := rotate(mine, keywrap.PurposeCredential), rotate(mine, keywrap.PurposeCredential)
	untouched := []keywrap.KeyRef{rotate(other, keywrap.PurposeCredential), rotate(mine, keywrap.PurposeMAC)}

	missing := keep
	missing.Version += 7
	if err := k.DestroyOthers(ctx, missing); !errors.Is(err, keywrap.ErrNotFound) {
		t.Fatalf("a key to keep that isn't there: %v", err)
	}
	refs := func(k *localfile.Keyring) map[keywrap.KeyRef]bool {
		m := map[keywrap.KeyRef]bool{}
		for _, r := range slices.Concat(k.Versions(mine, keywrap.PurposeCredential), k.Versions(mine, keywrap.PurposeMAC),
			k.Versions(other, keywrap.PurposeCredential)) {
			m[r] = true
		}
		return m
	}
	if !refs(k)[old] {
		t.Fatal("a refused order destroyed a key")
	}

	localfile.SetBeforeRename(k, func() error { return errors.New("power cut") })
	if err := k.DestroyOthers(ctx, keep); err == nil {
		t.Fatal("a destruction that wasn't written was confirmed")
	}
	localfile.SetBeforeRename(k, nil)
	for range 2 { // a repeated order is no error
		if err := k.DestroyOthers(ctx, keep); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, ring := range map[string]*localfile.Keyring{"open": k, "reopened": reopened} {
		got := refs(ring)
		if got[old] {
			t.Errorf("%s: the old version is still there", name)
		}
		for _, r := range append(untouched, keep) {
			if !got[r] {
				t.Errorf("%s: %v is gone", name, r)
			}
		}
	}
}
