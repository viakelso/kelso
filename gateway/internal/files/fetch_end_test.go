package files_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
)

// A file whose end can't be recorded is cut: its closing digest never leaves, so a client doesn't keep a file the log
// doesn't know as delivered, and the handle can't be fetched again. The attempt ends in the transaction of the entry or
// not at all.
func TestFetchEndsWithItsEntry(t *testing.T) {
	for name, broken := range map[string]bool{"recorded": false, "not recorded": true} {
		t.Run(name, func(t *testing.T) {
			e := newFetchEnv(t)
			id := e.handle(t, "")
			f, err := files.NewFetcher(files.FetchConfig{Handles: e.h, Catalog: e.cat, Runtime: e.rt, Policy: e.policy,
				Approvals: e.appr, Holds: e.holds, Taints: e.taints, Deliverer: e.deliver, Sniffer: files.Sniffer{}, Clock: e.clock,
				Audit: e.audit(t, func(context.Context, core.AuditEntry) error {
					if broken {
						return errors.New("the entry can't be written")
					}
					return nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := f.Fetch(r.Context(), w, e.p, id); err != nil {
					if !errors.Is(err, files.ErrCut) {
						t.Errorf("fetch: %v", err)
					}
					panic(http.ErrAbortHandler) // as httpapi
				}
			}))
			defer srv.Close()
			res, err := srv.Client().Get(srv.URL)
			if err == nil {
				_, err = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
				if d := res.Trailer.Get(files.HeaderReprDigest); (d == "") != broken {
					t.Errorf("closing digest %q", d)
				}
			}
			if (err != nil) != broken {
				t.Errorf("the client reads %v", err)
			}
			want := problem.FileHandleGone // delivered
			if broken {
				want = problem.Conflict // the attempt is still open
			}
			if _, err := e.h.Claim(context.Background(), e.p.Workspace, id, e.p.Chain, ""); kelso.CodeOf(err) != want {
				t.Errorf("another fetch: %v, want %s", err, want)
			}
		})
	}
}
