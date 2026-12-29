//go:build unix

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"pgregory.net/rapid"

	kelso "viakelso.com/kelso/sdk/go"
)

// world is a folder with the default roots and a config directory, all under one temporary directory.
type world struct {
	base, folder, cache, state string
	roots                      WriteRoots
}

func newWorld(t *testing.T) *world {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{base: base, folder: filepath.Join(base, "work"), cache: filepath.Join(base, "cache"), state: filepath.Join(base, "state")}
	for _, d := range []string{w.folder, w.state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"XDG_CACHE_HOME": w.cache, "HOME": base, "KELSO_CONFIG_DIR": w.state}
	w.roots, err = DefaultWriteRoots(func(k string) string { return env[k] }, w.folder)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) downloads() string { return filepath.Join(w.folder, "downloads") }

func reasonOf(t *testing.T, err error) string {
	t.Helper()
	r, ok := IsRefused(err)
	if !ok {
		t.Fatalf("want file_refused, got %v", err)
	}
	return r
}

// both runs f with openat2 and renameat2 (where the kernel has them), with the component walk, and with the
// linkat then unlinkat move that macOS and old or filtered kernels use.
func both(t *testing.T, f func(t *testing.T)) {
	t.Run("openat2", f)
	t.Run("walk", func(t *testing.T) {
		forceWalk = true
		t.Cleanup(func() { forceWalk = false })
		f(t)
	})
	t.Run("linkat", func(t *testing.T) {
		forceWalk, forceLink = true, true
		t.Cleanup(func() { forceWalk, forceLink = false, false })
		f(t)
	})
}

func TestDefaultWriteRoots(t *testing.T) {
	w := newWorld(t)
	if len(w.roots.Roots) != 2 || w.roots.Roots[0] != w.downloads() ||
		w.roots.Roots[1] != filepath.Join(w.cache, "kelso", "downloads") || !w.roots.Private[w.roots.Roots[1]] {
		t.Fatalf("roots %+v", w.roots)
	}
	if _, err := DefaultWriteRoots(func(string) string { return "" }, "relative"); err == nil {
		t.Fatal("a relative folder is accepted")
	}
}

func TestRefusedTargets(t *testing.T) {
	both(t, func(t *testing.T) {
		w := newWorld(t)
		outside := filepath.Join(w.base, "elsewhere")
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(w.downloads(), "real"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(w.downloads(), "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "x"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "x"), filepath.Join(w.downloads(), "file-link")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.downloads(), "exists.txt"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name, out string
			force     bool
			reason    string
		}{
			{"outside the roots", filepath.Join(outside, "a.pdf"), false, ReasonOutsideRoots},
			{"the folder itself", filepath.Join(w.folder, "a.pdf"), false, ReasonOutsideRoots},
			{"dot-dot out of a root", "downloads/../a.pdf", false, ReasonName},
			{"dot-dot through a symlink", "downloads/link/../a.pdf", false, ReasonName},
			{"the state directory", filepath.Join(w.state, "a.pdf"), false, ReasonOutsideRoots},
			{"through a directory symlink", "downloads/link/a.pdf", false, ReasonSymlink},
			{"into a directory symlink", "downloads/link/", false, ReasonSymlink},
			{"onto a symlink", "downloads/file-link", false, ReasonSymlink},
			{"onto a symlink with force", "downloads/file-link", true, ReasonSymlink},
			{"onto an existing file", "downloads/exists.txt", false, ReasonExists},
			{"a missing directory", "downloads/missing/", false, ReasonNotFound},
			{"below a missing directory", "downloads/missing/a.pdf", false, ReasonNotFound},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				tg, err := w.roots.Open(w.folder, c.out, c.force)
				if err == nil {
					_ = tg.Close()
					t.Fatalf("%s accepted", c.out)
				}
				if r := reasonOf(t, err); r != c.reason {
					t.Fatalf("reason %q, want %q", r, c.reason)
				}
			})
		}
		// The accepted ones.
		for _, out := range []string{"downloads/", "downloads", "downloads/real/", "downloads/real", "downloads/new.pdf",
			filepath.Join(w.cache, "kelso", "downloads", "a.pdf")} {
			tg, err := w.roots.Open(w.folder, out, false)
			if err != nil {
				t.Fatalf("%s: %v", out, err)
			}
			_ = tg.Close()
		}
		tg, err := w.roots.Open(w.folder, "downloads/exists.txt", true)
		if err != nil {
			t.Fatalf("--force onto a regular file: %v", err)
		}
		_ = tg.Close()
	})
}

// A state directory inside a write root is refused by identity, also when reached by another spelling.
func TestStateDirectoryInsideARoot(t *testing.T) {
	both(t, func(t *testing.T) {
		w := newWorld(t)
		state := filepath.Join(w.downloads(), "state")
		if err := os.MkdirAll(filepath.Join(state, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		w.roots.Forbidden = []string{state}
		for _, out := range []string{"downloads/state/", "downloads/state/a.pdf", "downloads/state/sub/a.pdf"} {
			tg, err := w.roots.Open(w.folder, out, false)
			if err == nil {
				_ = tg.Close()
				t.Fatalf("%s accepted", out)
			}
			if r := reasonOf(t, err); r != ReasonStateDir {
				t.Fatalf("%s: reason %q", out, r)
			}
		}
		// A root inside the state directory is refused whole.
		w.roots.Forbidden = []string{w.folder}
		tg, err := w.roots.Open(w.folder, "downloads/a.pdf", false)
		if err == nil {
			_ = tg.Close()
			t.Fatal("a root inside the state directory accepted")
		}
		if r := reasonOf(t, err); r != ReasonStateDir {
			t.Fatalf("reason %q", r)
		}
	})
}

// An intermediate directory swapped for a symlink between resolving the path and opening it is refused.
func TestSymlinkRace(t *testing.T) {
	both(t, func(t *testing.T) {
		w := newWorld(t)
		outside := filepath.Join(w.base, "elsewhere")
		for _, d := range []string{filepath.Join(w.downloads(), "a", "b"), filepath.Join(outside, "b")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		testHookBeforeOpen = func() {
			if err := os.Rename(filepath.Join(w.downloads(), "a"), filepath.Join(w.base, "moved")); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(outside, filepath.Join(w.downloads(), "a")); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { testHookBeforeOpen = nil })
		tg, err := w.roots.Open(w.folder, "downloads/a/b/report.pdf", false)
		if err == nil {
			_ = tg.Close()
			t.Fatal("the swapped path was followed")
		}
		if r := reasonOf(t, err); r != ReasonSymlink {
			t.Fatalf("reason %q", r)
		}
	})
}

func TestRootIsASymlink(t *testing.T) {
	w := newWorld(t)
	if err := os.Symlink(w.base, w.downloads()); err != nil {
		t.Fatal(err)
	}
	_, err := w.roots.Open(w.folder, "downloads/a.pdf", false)
	if r := reasonOf(t, err); r != ReasonSymlink {
		t.Fatalf("reason %q", r)
	}
}

func TestPrivateRootIsCreatedPrivate(t *testing.T) {
	w := newWorld(t)
	priv := w.roots.Roots[1]
	tg, err := w.roots.Open(w.folder, filepath.Join(priv, "a.pdf"), false)
	if err != nil {
		t.Fatal(err)
	}
	_ = tg.Close()
	st, err := os.Stat(priv)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("private root %v %v", st.Mode(), err)
	}
	if err := os.Chmod(priv, 0o755); err != nil { //nolint:gosec // the test widens it to see kelso narrow it
		t.Fatal(err)
	}
	tg, err = w.roots.Open(w.folder, filepath.Join(priv, "")+"/", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = tg.Close()
	if st, _ := os.Stat(priv); st.Mode().Perm() != 0o700 {
		t.Fatalf("private root left at %v", st.Mode())
	}
}

func TestCheckPlatform(t *testing.T) {
	if r := reasonOf(t, CheckPlatform("windows")); r != ReasonPlatform {
		t.Fatalf("reason %q", r)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if err := CheckPlatform(goos); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
	}
}

// response builds a handle response: headers as the gateway sends them, the body, and the trailer.
func response(body io.Reader, size int64, ctype, name, digest string) *http.Response {
	h := http.Header{}
	h.Set("Content-Type", ctype)
	if name != "" {
		h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+name)
	}
	if size >= 0 {
		h.Set("Kelso-File-Size", strconv.FormatInt(size, 10))
	}
	tr := http.Header{}
	if digest != "" {
		tr.Set("Repr-Digest", digest)
	}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(body), Trailer: tr}
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(s[:]) + ":"
}

// entries lists a directory's names.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestReceive(t *testing.T) {
	both(t, func(t *testing.T) {
		data := []byte("%PDF-1.7 quarterly numbers")
		w := newWorld(t)
		tg, err := w.roots.Open(w.folder, "downloads/", false)
		if err != nil {
			t.Fatal(err)
		}
		s, err := tg.Receive(response(bytes.NewReader(data), int64(len(data)), "application/pdf", "report.exe", digestOf(data)), "") //nolint:bodyclose // Receive closes the body
		if err != nil {
			t.Fatal(err)
		}
		if s.Path != filepath.Join(w.downloads(), "report.pdf") || s.Size != int64(len(data)) || s.SHA256 != sha256.Sum256(data) {
			t.Fatalf("saved %+v", s)
		}
		got, err := os.ReadFile(s.Path)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("content %q %v", got, err)
		}
		if st, _ := os.Stat(s.Path); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
		if es := entries(t, w.downloads()); len(es) != 1 {
			t.Fatalf("left behind: %v", es)
		}
	})
}

// cutReader returns some bytes and then fails, as a reset stream does.
type cutReader struct {
	data []byte
	done bool
}

func (c *cutReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.ErrUnexpectedEOF
	}
	c.done = true
	return copy(p, c.data), nil
}

func TestReceiveIntegrity(t *testing.T) {
	data := []byte("0123456789")
	cases := []struct {
		name string
		resp func() *http.Response
		code string
	}{
		{"missing trailer", func() *http.Response {
			return response(bytes.NewReader(data), 10, "text/plain", "a.txt", "")
		}, "digest_missing"},
		{"cut transfer", func() *http.Response {
			return response(&cutReader{data: data[:4]}, 10, "text/plain", "a.txt", digestOf(data))
		}, "transient"},
		{"one byte short", func() *http.Response {
			return response(bytes.NewReader(data[:9]), 10, "text/plain", "a.txt", digestOf(data[:9]))
		}, "upstream_error"},
		{"one byte over", func() *http.Response {
			return response(bytes.NewReader(append(data, 'x')), 10, "text/plain", "a.txt", digestOf(data))
		}, "upstream_error"},
		{"wrong digest", func() *http.Response {
			return response(bytes.NewReader(data), 10, "text/plain", "a.txt", digestOf([]byte("other")))
		}, "upstream_error"},
		{"malformed digest", func() *http.Response {
			return response(bytes.NewReader(data), 10, "text/plain", "a.txt", "sha-256=abc")
		}, "upstream_error"},
		{"bad size header", func() *http.Response {
			return response(bytes.NewReader(data), -1, "text/plain", "a.txt", digestOf(data))
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			tg, err := w.roots.Open(w.folder, "downloads/", false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tg.Receive(c.resp(), "") //nolint:bodyclose // Receive closes the body
			if c.code == "" {
				if err != nil {
					t.Fatalf("unknown size: %v", err)
				}
				return
			}
			var p *kelso.Problem
			if !errors.As(err, &p) || p.Code != c.code {
				t.Fatalf("got %v, want %s", err, c.code)
			}
			if es := entries(t, w.downloads()); len(es) != 0 {
				t.Fatalf("a failed transfer left %v", es)
			}
		})
	}
	t.Run("invalid size header", func(t *testing.T) {
		w := newWorld(t)
		tg, err := w.roots.Open(w.folder, "downloads/", false)
		if err != nil {
			t.Fatal(err)
		}
		r := response(bytes.NewReader(data), 10, "text/plain", "a.txt", digestOf(data))
		r.Header.Set("Kelso-File-Size", "+10")
		if _, err := tg.Receive(r, ""); err == nil {
			t.Fatal("accepted +10")
		}
	})
}

// appearing creates a file at the target while the transfer runs.
type appearing struct {
	r      io.Reader
	target string
	t      *testing.T
	once   bool
}

func (a *appearing) Read(p []byte) (int, error) {
	if !a.once {
		a.once = true
		if err := os.WriteFile(a.target, []byte("theirs"), 0o600); err != nil {
			a.t.Error(err)
		}
	}
	return a.r.Read(p)
}

// A file created at the target during the transfer is never replaced: a file target is refused, a directory target
// takes the next free name.
func TestNoClobber(t *testing.T) {
	both(t, func(t *testing.T) {
		data := []byte("ours")
		for _, c := range []struct{ out, landed string }{{"downloads/", "a (2).txt"}, {"downloads/a.txt", ""}} {
			w := newWorld(t)
			if err := os.MkdirAll(w.downloads(), 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(w.downloads(), "a.txt")
			tg, err := w.roots.Open(w.folder, c.out, false)
			if err != nil {
				t.Fatal(err)
			}
			s, err := tg.Receive(response(&appearing{r: bytes.NewReader(data), target: target, t: t}, 4, "text/plain", "a.txt", digestOf(data)), "") //nolint:bodyclose // Receive closes the body
			if c.landed == "" {
				if r := reasonOf(t, err); r != ReasonExists {
					t.Fatalf("%s: reason %q", c.out, r)
				}
			} else if err != nil || s.Path != filepath.Join(w.downloads(), c.landed) {
				t.Fatalf("%s: %+v %v", c.out, s, err)
			}
			if got, _ := os.ReadFile(target); string(got) != "theirs" {
				t.Fatalf("%s: the file created meanwhile was replaced: %q", c.out, got)
			}
			want := 1
			if c.landed != "" {
				want = 2
			}
			if es := entries(t, w.downloads()); len(es) != want {
				t.Fatalf("%s: left %v", c.out, es)
			}
		}
	})
}

// A directory target takes free names for files of the same name; --force replaces instead.
func TestUniqueNames(t *testing.T) {
	both(t, func(t *testing.T) {
		w := newWorld(t)
		var paths []string
		for i := range 3 {
			body := []byte{byte('a' + i)}
			tg, err := w.roots.Open(w.folder, "downloads/", false)
			if err != nil {
				t.Fatal(err)
			}
			s, err := tg.Receive(response(bytes.NewReader(body), 1, "image/png", "image.png", digestOf(body)), "") //nolint:bodyclose // Receive closes the body
			if err != nil {
				t.Fatal(err)
			}
			paths = append(paths, filepath.Base(s.Path))
		}
		if strings.Join(paths, ",") != "image.png,image (2).png,image (3).png" {
			t.Fatalf("names %v", paths)
		}
		tg, err := w.roots.Open(w.folder, "downloads/", true)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := tg.Receive(response(bytes.NewReader([]byte("z")), 1, "image/png", "image.png", digestOf([]byte("z"))), ""); err != nil || filepath.Base(s.Path) != "image.png" { //nolint:bodyclose // Receive closes the body
			t.Fatalf("--force: %+v %v", s, err)
		}
		if got, _ := os.ReadFile(filepath.Join(w.downloads(), "image.png")); string(got) != "z" {
			t.Fatalf("--force left %q", got)
		}
	})
}

func TestUniqueName(t *testing.T) {
	cases := []struct {
		name string
		n    int
		want string
	}{
		{"a.pdf", 1, "a.pdf"}, {"a.pdf", 2, "a (2).pdf"}, {"README", 12, "README (12)"}, {"x.tar.gz", 3, "x.tar (3).gz"},
	}
	for _, c := range cases {
		if got := uniqueName(c.name, c.n); got != c.want {
			t.Errorf("uniqueName(%q, %d) = %q", c.name, c.n, got)
		}
	}
	long := strings.Repeat("é", 127) + ".pdf"
	if got := uniqueName(long, 999); len(got) > MaxNameBytes || !strings.HasSuffix(got, " (999).pdf") || !utf8Valid(got) {
		t.Errorf("long: %d %q", len(got), got)
	}
}

func TestForceReplacesARegularFile(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(w.downloads(), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(w.downloads(), "a.txt")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"downloads/", "downloads/a.txt"} {
		tg, err := w.roots.Open(w.folder, out, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tg.Receive(response(bytes.NewReader([]byte("new")), 3, "text/plain", "a.txt", digestOf([]byte("new"))), ""); err != nil { //nolint:bodyclose // Receive closes the body
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(target); string(got) != "new" {
			t.Fatalf("%s: content %q", out, got)
		}
		if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// --force never replaces through a symlink.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.base, "elsewhere"), target); err != nil {
		t.Fatal(err)
	}
	tg, err := w.roots.Open(w.folder, "downloads/", true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tg.Receive(response(bytes.NewReader([]byte("new")), 3, "text/plain", "a.txt", digestOf([]byte("new"))), "") //nolint:bodyclose // Receive closes the body
	if r := reasonOf(t, err); r != ReasonSymlink {
		t.Fatalf("reason %q", r)
	}
}

// A write root or target directory others own or may write to is refused; a sticky one is not.
func TestOwnerAndPermissions(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(filepath.Join(w.downloads(), "shared"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod := func(p string, m os.FileMode) {
		t.Helper()
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
	}
	chmod(w.downloads(), 0o777)
	_, err := w.roots.Open(w.folder, "downloads/", false)
	if r := reasonOf(t, err); r != ReasonPermissions {
		t.Fatalf("world-writable root: %q", r)
	}
	chmod(w.downloads(), 0o777|os.ModeSticky)
	tg, err := w.roots.Open(w.folder, "downloads/", false)
	if err != nil {
		t.Fatalf("sticky root: %v", err)
	}
	_ = tg.Close()
	chmod(w.downloads(), 0o700)
	chmod(filepath.Join(w.downloads(), "shared"), 0o770)
	_, err = w.roots.Open(w.folder, "downloads/shared/", false)
	if r := reasonOf(t, err); r != ReasonPermissions {
		t.Fatalf("group-writable target: %q", r)
	}
}

// The identity walk fails closed: a target it can't walk up to the root from is refused.
func TestForbiddenWalkFailsClosed(t *testing.T) {
	w := newWorld(t)
	for _, d := range []string{w.downloads(), filepath.Join(w.base, "other")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.Open(w.downloads())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	notAnAncestor, err := os.Open(filepath.Join(w.base, "other"))
	if err != nil {
		t.Fatal(err)
	}
	defer notAnAncestor.Close()
	if r := reasonOf(t, w.roots.checkForbidden(dir, notAnAncestor)); r != ReasonStateDir {
		t.Fatalf("reason %q", r)
	}
}

func TestUsersOwnConfigDirIsForbidden(t *testing.T) {
	w := newWorld(t)
	env := map[string]string{"XDG_CACHE_HOME": w.cache, "HOME": w.base, "KELSO_CONFIG_DIR": w.state, "XDG_CONFIG_HOME": filepath.Join(w.base, "cfg")}
	roots, err := DefaultWriteRoots(func(k string) string { return env[k] }, w.folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(roots.Forbidden) != 2 || roots.Forbidden[1] != filepath.Join(w.base, "cfg", "kelso") {
		t.Fatalf("forbidden %v", roots.Forbidden)
	}
}

func TestPreferPrivate(t *testing.T) {
	env := func(k string) string { return map[string]string{"HOME": "/home/u"}[k] }
	for dir, want := range map[string]bool{"/": true, "/home/u": true, "/home/u/": true, "/home/u/project": false} {
		if got := PreferPrivate(env, dir); got != want {
			t.Errorf("%s: %v", dir, got)
		}
	}
}

func TestStaleTemporaryFilesAreSwept(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(w.downloads(), 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(w.downloads(), tempPrefix+"aaaa"+tempSuffix)
	fresh := filepath.Join(w.downloads(), tempPrefix+"bbbb"+tempSuffix)
	other := filepath.Join(w.downloads(), "keep.part")
	for _, p := range []string{old, fresh, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * staleAge)
	for _, p := range []string{old, other} {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	tg, err := w.roots.Open(w.folder, "downloads/", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = tg.Close()
	if es := entries(t, w.downloads()); strings.Join(es, ",") != filepath.Base(fresh)+",keep.part" {
		t.Fatalf("left %v", es)
	}
}

func TestSafeName(t *testing.T) {
	const h = "fh_abcdefghijklmnopqrstuvwxyz"
	cases := []struct{ name, typ, want string }{
		{"../../.bashrc", "text/plain", "bashrc"},
		{"../../.bashrc", "application/octet-stream", "bashrc"},
		{"run.command", "text/plain", "run.txt"},
		{"report.pdf", "application/pdf", "report.pdf"},
		{"report.PDF", "application/pdf", "report.PDF"},
		{"report.pdf.exe", "application/pdf", "report.pdf.pdf"},
		{"page.html", "application/octet-stream", "page.bin"},
		{"notes.md", "text/plain", "notes.md"},
		{"photo.jpeg", "image/jpeg", "photo.jpeg"},
		{"photo.png", "image/jpeg", "photo.jpg"},
		// A kept name keeps a source file's extension under a text type
		{"main.go", "text/x-go", "main.go"},
		{"tool.py", "text/plain", "tool.py"},
		{"lib.RS", "text/plain", "lib.RS"},
		{"settings.toml", "text/plain", "settings.toml"},
		{"query.sql", "text/plain", "query.sql"},
		// ... never one that runs or renders when opened, whatever the type
		{"run.sh", "text/plain", "run.txt"},
		{"page.html", "text/plain", "page.txt"},
		{"app.js", "text/plain", "app.txt"},
		{"x.ps1", "text/plain", "x.txt"},
		{"tool.py", "application/pdf", "tool.pdf"},
		{"a/b\\c.txt", "text/plain", "abc.txt"},
		{"evil\u202egnp.exe", "image/png", "evilgnp.png"},
		{"tab\there\x00.txt", "text/plain", "tabhere.txt"},
		{"CON.txt", "text/plain", "txt"},
		{"lpt1", "text/plain", ""},
		{"...", "application/pdf", "download-" + h + ".pdf"},
		{"", "application/octet-stream", "download-" + h},
		{"trailing. . ", "text/plain", "trailing"},
		{"\xff\xfe.txt", "text/plain", "txt"},
		{"-rf", "application/octet-stream", "_-rf"},
		{"a\r\nb\u2066c.txt", "text/plain", "abc.txt"}, // CR, LF and bidi isolates from FileMeta.Name
	}
	for _, c := range cases {
		want := c.want
		if want == "" {
			want = "download-" + h + ".txt"
		}
		if got := SafeName(c.name, c.typ, h); got != want {
			t.Errorf("SafeName(%q, %q) = %q, want %q", c.name, c.typ, got, want)
		}
	}
	if got := SafeName("", "", "not-a-handle"); got != "download" {
		t.Errorf("bad handle: %q", got)
	}
	long := strings.Repeat("é", 300) + ".pdf"
	if got := SafeName(long, "application/pdf", h); len(got) > MaxNameBytes || !strings.HasSuffix(got, ".pdf") || !utf8Valid(got) {
		t.Errorf("long name: %d bytes %q", len(got), got[len(got)-8:])
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "\x00") == s }

// safeNameOK is the property every sanitised name has.
func safeNameOK(s string) bool {
	if s == "" || len(s) > MaxNameBytes || strings.ContainsAny(s, "/\\\x00") || strings.Contains(s, "..") ||
		strings.HasPrefix(s, ".") || !utf8Valid(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func TestSafeNameProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		name := rapid.String().Draw(t, "name")
		typ := rapid.SampledFrom([]string{"text/plain", "application/pdf", "image/png", "application/octet-stream", "", "text/x-sh"}).Draw(t, "type")
		got := SafeName(name, typ, "fh_abcdefghijklmnopqrstuvwxyz")
		if !safeNameOK(got) {
			t.Fatalf("SafeName(%q) = %q", name, got)
		}
		if again := SafeName(got, typ, "fh_abcdefghijklmnopqrstuvwxyz"); again != got {
			t.Fatalf("not idempotent: %q then %q", got, again)
		}
	})
}

func FuzzSafeName(f *testing.F) {
	for _, s := range []string{"../../.bashrc", "run.command", "CON", "a\u202eb", strings.Repeat("x", 300)} {
		f.Add(s, "text/plain")
	}
	f.Fuzz(func(t *testing.T, name, typ string) {
		if got := SafeName(name, typ, "fh_abcdefghijklmnopqrstuvwxyz"); !safeNameOK(got) {
			t.Fatalf("SafeName(%q, %q) = %q", name, typ, got)
		}
	})
}

func TestParseReprDigest(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	b64 := base64.StdEncoding.EncodeToString(sum[:])
	good := []string{
		"sha-256=:" + b64 + ":",
		"sha-512=:AAAA:, sha-256=:" + b64 + ":",
		"SHA-256=:" + b64 + ":;p=1",
	}
	for _, v := range good {
		if got, ok := ParseReprDigest(v); !ok || got != sum {
			t.Errorf("%q: %v", v, ok)
		}
	}
	bad := []string{"", "sha-256=" + b64, "sha-256=:" + b64[:20] + ":", "sha-256=:" + b64 + ":, sha-256=:" + b64 + ":",
		"sha-512=:" + b64 + ":", "sha-256=:!!:", "sha-256=::"}
	for _, v := range bad {
		if _, ok := ParseReprDigest(v); ok {
			t.Errorf("%q accepted", v)
		}
	}
}

func FuzzParseReprDigest(f *testing.F) {
	f.Add("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
	f.Add("sha-512=:x:, sha-256=:y:")
	f.Fuzz(func(t *testing.T, v string) {
		_, _ = ParseReprDigest(v)
	})
}

func TestDispositionName(t *testing.T) {
	cases := map[string]string{
		"attachment; filename*=UTF-8''quarterly%20report.pdf": "quarterly report.pdf",
		`attachment; filename="a.txt"`:                        "a.txt",
		"attachment; filename*=UTF-8''..%2F..%2F.bashrc":      "../../.bashrc",
		"garbage;;;": "",
		"":           "",
	}
	for v, want := range cases {
		if got := DispositionName(v); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
}

func FuzzDispositionName(f *testing.F) {
	f.Add("attachment; filename*=UTF-8''a%20b.pdf")
	f.Fuzz(func(t *testing.T, v string) {
		if got := SafeName(DispositionName(v), "application/pdf", ""); !safeNameOK(got) {
			t.Fatalf("%q -> %q", v, got)
		}
	})
}
