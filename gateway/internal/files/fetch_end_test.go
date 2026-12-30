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
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
)

// fetcher is e's fetcher with another deliverer (nil: the same), whose entries fail with entry.
func (e *fetchEnv) fetcher(t *testing.T, d core.FileDeliverer, entry error) *files.Fetcher {
	t.Helper()
	if d == nil {
		d = e.deliver
	}
	f, err := files.NewFetcher(files.FetchConfig{Handles: e.h, Catalog: e.cat, Runtime: e.rt, Policy: e.policy,
		Approvals: e.appr, Holds: e.holds, Taints: e.taints, Deliverer: d, Sniffer: files.Sniffer{}, Clock: e.clock,
		Audit: e.audit(t, func(context.Context, core.AuditEntry) error { return entry })})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// brokenDelivery calls first and then delivers the file, or fails with err.
type brokenDelivery struct {
	*fakes.FileDeliverer
	first func()
	err   error
}

func (d brokenDelivery) HTTP(ctx context.Context, w http.ResponseWriter, f core.FileDelivery) (core.FileSent, error) {
	if d.first != nil {
		d.first()
	}
	if d.err != nil {
		_, _ = io.WriteString(w, "the first")
		return core.FileSent{}, d.err
	}
	return d.FileDeliverer.HTTP(ctx, w, f)
}

// A fetch that delivered nothing whole can be repeated, though its entry is lost.
func TestFetchWithoutAFileCanBeRepeated(t *testing.T) {
	lost := errors.New("the entry can't be written")
	for name, broken := range map[string]bool{"refused": false, "cut": true} {
		t.Run(name, func(t *testing.T) {
			e := newFetchEnv(t)
			id := e.handle(t, "")
			var d core.FileDeliverer
			if broken {
				d = brokenDelivery{FileDeliverer: e.deliver, err: errors.New("the client went away")}
			} else {
				e.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeDeny}
				}
			}
			err := e.fetcher(t, d, lost).Fetch(context.Background(), httptest.NewRecorder(), e.p, id)
			if err == nil || errors.Is(err, files.ErrCut) != broken {
				t.Fatalf("fetch: %v", err)
			}
			if _, err := e.h.Claim(context.Background(), e.p.Workspace, id, e.p.Chain, ""); err != nil {
				t.Errorf("another fetch: %v", err)
			}
		})
	}
}

// A file whose attempt was ended by somebody else meanwhile is cut: it isn't the open attempt that would be recorded as
// delivered.
func TestFetchOfAnEndedAttemptIsCut(t *testing.T) {
	e := newFetchEnv(t)
	id := e.handle(t, "")
	err := e.fetcher(t, brokenDelivery{FileDeliverer: e.deliver, first: func() {
		if err := e.h.Finish(context.Background(), e.p.Workspace, id, 1, core.FileFailed); err != nil {
			t.Error(err)
		}
	}}, nil).Fetch(context.Background(), httptest.NewRecorder(), e.p, id)
	if !errors.Is(err, files.ErrCut) {
		t.Fatalf("fetch: %v", err)
	}
}

// A file whose end can't be recorded is cut: its closing digest never leaves, so a client doesn't keep a file the log
// doesn't know as delivered, and the handle can't be fetched again. The attempt ends in the transaction of the entry or
// not at all.
func TestFetchEndsWithItsEntry(t *testing.T) {
	for name, broken := range map[string]bool{"recorded": false, "not recorded": true} {
		t.Run(name, func(t *testing.T) {
			e := newFetchEnv(t)
			id := e.handle(t, "")
			var lost error
			if broken {
				lost = errors.New("the entry can't be written")
			}
			f := e.fetcher(t, nil, lost)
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
