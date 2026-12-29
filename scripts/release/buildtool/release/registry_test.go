package release

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeRegistry serves blobs over the distribution API on loopback, behind an anonymous bearer token.
type fakeRegistry struct {
	srv      *httptest.Server
	blobs    Blobs
	requests atomic.Int64
	tamper   string // a digest whose content is served changed
	noAuth   bool
}

const fakeToken = "anon-token-not-a-secret"

func newFakeRegistry(t *testing.T, blobs Blobs) *fakeRegistry {
	r := &fakeRegistry{blobs: blobs}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("scope") != "repository:distroless/static:pull" || req.URL.Query().Get("service") != "fake" {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"token":"` + fakeToken + `"}`))
	})
	mux.HandleFunc("/v2/distroless/static/", func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		if !r.noAuth && req.Header.Get("Authorization") != "Bearer "+fakeToken {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+r.srv.URL+`/token",service="fake",scope="repository:distroless/static:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(req.URL.Path, "/")
		d := parts[len(parts)-1]
		data, ok := r.blobs[d]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if parts[len(parts)-2] == "manifests" && !strings.Contains(req.Header.Get("Accept"), MediaDockerList) {
			http.Error(w, "no accept", http.StatusNotAcceptable)
			return
		}
		if d == r.tamper {
			data = append([]byte("x"), data...)
		}
		_, _ = w.Write(data)
	})
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRegistry) ref(t *testing.T, digest string) BaseRef {
	ref, err := ParseBaseRef(strings.TrimPrefix(r.srv.URL, "http://") + "/distroless/static:nonroot@" + digest)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestFetchBase(t *testing.T) {
	blobs, digest := fakeBaseBlobs(t)
	reg := newFakeRegistry(t, blobs)
	f := &Fetcher{Client: reg.srv.Client(), Cache: Cache{Dir: t.TempDir()}, PlainHTTP: true}
	b, err := f.Fetch(context.Background(), reg.ref(t, digest), []string{"linux/amd64", "linux/arm64"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Platforms) != 2 || b.Digest != digest {
		t.Fatalf("base %+v", b)
	}
	// A warm cache fetches nothing: the build then needs no registry.
	n := reg.requests.Load()
	reg.srv.Close()
	if _, err := f.Fetch(context.Background(), reg.ref(t, digest), []string{"linux/amd64", "linux/arm64"}); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	if reg.requests.Load() != n {
		t.Fatal("a warm cache fetched again")
	}
}

func TestFetchBaseRefuses(t *testing.T) {
	blobs, digest := fakeBaseBlobs(t)
	t.Run("tampered layer", func(t *testing.T) {
		reg := newFakeRegistry(t, blobs)
		for d, data := range blobs {
			if len(data) > 0 && data[0] == 0x1f { // gzip: a layer
				reg.tamper = d
			}
		}
		f := &Fetcher{Client: reg.srv.Client(), Cache: Cache{Dir: t.TempDir()}, PlainHTTP: true}
		_, err := f.Fetch(context.Background(), reg.ref(t, digest), []string{"linux/amd64", "linux/arm64"})
		if err == nil || !strings.Contains(err.Error(), "does not match its digest") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered index", func(t *testing.T) {
		reg := newFakeRegistry(t, blobs)
		reg.tamper = digest
		f := &Fetcher{Client: reg.srv.Client(), Cache: Cache{Dir: t.TempDir()}, PlainHTTP: true}
		if _, err := f.Fetch(context.Background(), reg.ref(t, digest), []string{"linux/amd64"}); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("missing platform", func(t *testing.T) {
		reg := newFakeRegistry(t, blobs)
		f := &Fetcher{Client: reg.srv.Client(), Cache: Cache{Dir: t.TempDir()}, PlainHTTP: true}
		if _, err := f.Fetch(context.Background(), reg.ref(t, digest), []string{"linux/riscv64"}); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("plain http to a non-loopback host", func(t *testing.T) {
		ref, err := ParseBaseRef("registry.example:5000/distroless/static@" + digest)
		if err != nil {
			t.Fatal(err)
		}
		f := &Fetcher{Cache: Cache{Dir: t.TempDir()}, PlainHTTP: true}
		if _, err := f.Fetch(context.Background(), ref, []string{"linux/amd64"}); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("changed cache", func(t *testing.T) {
		_, ref, c := fakeBase(t)
		p := c.path(ref.Digest)
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadBase(c, ref, []string{"linux/amd64"}); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not cached", func(t *testing.T) {
		ref, err := ParseBaseRef("registry.test/distroless/static@" + digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoadBase(Cache{Dir: t.TempDir()}, ref, []string{"linux/amd64"}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestParseBaseRef(t *testing.T) {
	d := "sha256:" + hexA
	good := map[string]BaseRef{
		"gcr.io/distroless/static-debian12:nonroot@" + d: {"gcr.io", "distroless/static-debian12", "nonroot", d},
		"localhost:5000/a/b@" + d:                        {"localhost:5000", "a/b", "", d},
		"127.0.0.1:5000/a@" + d:                          {"127.0.0.1:5000", "a", "", d},
	}
	for in, want := range good {
		got, err := ParseBaseRef(in)
		if err != nil || got != want {
			t.Errorf("ParseBaseRef(%q) = %+v, %v", in, got, err)
		}
		if got.String() != in {
			t.Errorf("String() = %q", got.String())
		}
	}
	for _, in := range []string{
		"gcr.io/distroless/static:nonroot",
		"distroless/static@" + d,
		"gcr.io/distroless/static@sha256:abc",
		"gcr.io/Distroless/static@" + d,
		"gcr.io/distroless/static:bad tag@" + d,
		"gcr.io/@" + d,
		"https://gcr.io/a@" + d,
	} {
		if r, err := ParseBaseRef(in); err == nil {
			t.Errorf("ParseBaseRef(%q) accepted: %+v", in, r)
		}
	}
}

func TestParseBearer(t *testing.T) {
	p, ok := parseBearer(`Bearer realm="https://gcr.io/v2/token",service="gcr.io", scope="repository:x:pull"`)
	if !ok || p["realm"] != "https://gcr.io/v2/token" || p["service"] != "gcr.io" || p["scope"] != "repository:x:pull" {
		t.Fatalf("%v %v", p, ok)
	}
	for _, h := range []string{"", "Basic realm=\"x\"", `Bearer realm=x`, `Bearer realm="x`, `Bearer =`} {
		if p, ok := parseBearer(h); ok && p["realm"] != "" {
			t.Errorf("parseBearer(%q) = %v", h, p)
		}
	}
}

func FuzzParseBearer(f *testing.F) {
	f.Add(`Bearer realm="https://a/token",service="a"`)
	f.Fuzz(func(t *testing.T, h string) { _, _ = parseBearer(h) })
}

func FuzzParseBaseRef(f *testing.F) {
	f.Add("gcr.io/distroless/static-debian12:nonroot@sha256:" + hexA)
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseBaseRef(s)
		if err == nil && r.String() != s {
			t.Fatalf("String() = %q, parsed from %q", r.String(), s)
		}
	})
}
