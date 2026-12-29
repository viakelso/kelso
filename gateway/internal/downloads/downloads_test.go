package downloads

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenAndServe(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "linux_amd64", "kelso"), "linux build")
	write(t, filepath.Join(dir, "windows_arm64", "kelso.exe"), "windows build")
	write(t, filepath.Join(dir, "linux_amd64", "kelso-gateway"), "not served")
	write(t, filepath.Join(dir, "plan9_386", "kelso"), "not served")
	write(t, filepath.Join(dir, "VERSION"), "v0.3.0\n")
	write(t, filepath.Join(dir, "licenses", "LICENSE"), "the licence")
	write(t, filepath.Join(dir, "licenses", "THIRD_PARTY_NOTICES.txt"), "the notices")
	write(t, filepath.Join(dir, "licenses", "other.txt"), "not served")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != "v0.3.0" || len(s.Files) != 2 {
		t.Fatalf("%+v", s)
	}
	sum := sha256.Sum256([]byte("linux build"))
	f := s.Files[0]
	if f.OS != "linux" || f.SHA256 != hex.EncodeToString(sum[:]) || f.URL != "/downloads/cli/linux_amd64/kelso" || f.Size != 11 {
		t.Fatalf("%+v", f)
	}
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		return w
	}
	w := get("/downloads/cli/linux_amd64/kelso")
	if w.Code != 200 || w.Body.String() != "linux build" || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %q %v", w.Code, w.Body.String(), w.Header())
	}
	if !slices.Equal(s.Licences, []string{"LICENSE", "THIRD_PARTY_NOTICES.txt"}) {
		t.Fatalf("licences %q", s.Licences)
	}
	w = get("/downloads/cli/licenses/THIRD_PARTY_NOTICES.txt")
	if w.Code != 200 || w.Body.String() != "the notices" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %q %v", w.Code, w.Body.String(), w.Header())
	}
	for _, p := range []string{"/downloads/cli/licenses/NOTICE", "/downloads/cli/licenses/other.txt", "/downloads/cli/licenses/", "/downloads/cli/licenses/../VERSION",
		"/downloads/cli/linux_amd64/kelso-gateway", "/downloads/cli/plan9_386/kelso", "/downloads/cli/../VERSION", "/downloads/cli/VERSION"} {
		if w := get(p); w.Code != 404 {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	if w := get("/downloads/cli/SHA256SUMS"); w.Code != 200 || !strings.Contains(w.Body.String(), "  linux_amd64/kelso\n") {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/downloads/cli/linux_amd64/kelso", nil))
	if w.Code != 405 {
		t.Fatal(w.Code)
	}
}

func TestOpenRefusesOddInput(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing dir accepted")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "linux_amd64"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "linux_amd64", "kelso")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("symlink accepted")
	}
	s, err := Open("")
	if err != nil || len(s.List()) != 0 {
		t.Fatal(err)
	}
	var none *Set
	w := httptest.NewRecorder()
	none.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/downloads/cli/SHA256SUMS", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
