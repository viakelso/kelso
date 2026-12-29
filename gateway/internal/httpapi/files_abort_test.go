package httpapi_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

type fetchFunc func(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error

func (f fetchFunc) Fetch(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error {
	return f(ctx, w, p, id)
}

// Over a real server and client: a fetch cut after the headers reaches the client as a broken body without the
// Repr-Digest trailer, never a clean end; a whole one ends cleanly with it.
func TestFileFetchCutIsABrokenBody(t *testing.T) {
	var cut atomic.Bool
	cut.Store(true)
	w := newWorld(t, func(c *httpapi.Config) {
		c.Files = fetchFunc(func(_ context.Context, rw http.ResponseWriter, _ core.Principal, _ core.FileHandleID) error {
			files.SetHeaders(rw.Header(), "text/plain", "a.txt", 10, "fh_1")
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte("hello"))
			_ = http.NewResponseController(rw).Flush()
			if cut.Load() {
				return errors.Join(errors.New("deliver"), files.ErrCut)
			}
			_, _ = rw.Write([]byte("world"))
			rw.Header().Set(files.HeaderReprDigest, "sha-256=:x:")
			return nil
		})
	})
	srv := httptest.NewServer(w.h)
	defer srv.Close()
	// get returns the status, the trailer, the body read and the read error.
	get := func() (int, http.Header, []byte, error) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/files/fh_1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+w.token(w.principal()))
		req.Header.Set(client, "cli")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return res.StatusCode, res.Trailer, b, err
	}

	code, tr, b, err := get()
	if code != http.StatusOK || string(b) != "hello" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("cut: %d %q %v", code, b, err)
	}
	if tr.Get(files.HeaderReprDigest) != "" {
		t.Fatal("a cut body has a Repr-Digest trailer")
	}

	cut.Store(false)
	code, tr, b, err = get()
	if code != http.StatusOK || err != nil || string(b) != "helloworld" || tr.Get(files.HeaderReprDigest) == "" {
		t.Fatalf("whole: %d %q %v %v", code, b, err, tr)
	}
}
