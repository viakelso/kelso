package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

type fetcherFunc func(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error

func (f fetcherFunc) Fetch(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error {
	return f(ctx, w, p, id)
}

// A fetch that fails after the headers aborts the response (the client sees a cut, never a clean end); one that
// fails before returns its problem.
func TestFileResponse(t *testing.T) {
	cut := fileResponse{ctx: context.Background(), id: "fh_1", f: fetcherFunc(func(_ context.Context, w http.ResponseWriter,
		_ core.Principal, _ core.FileHandleID) error {
		w.WriteHeader(http.StatusOK)
		return fmt.Errorf("deliver: %w", files.ErrCut)
	})}
	func() {
		defer func() {
			if v := recover(); v != http.ErrAbortHandler { //nolint:errorlint // the sentinel value itself
				t.Fatalf("recovered %v", v)
			}
		}()
		_ = cut.VisitFetchFileResponse(httptest.NewRecorder())
		t.Fatal("no abort")
	}()

	refused := fileResponse{ctx: context.Background(), id: "fh_1", f: fetcherFunc(func(context.Context, http.ResponseWriter,
		core.Principal, core.FileHandleID) error {
		return kelso.New(problem.FileHandleGone, "")
	})}
	if err := refused.VisitFetchFileResponse(httptest.NewRecorder()); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("refusal: %v", err)
	}

	s := &Server{}
	if _, err := s.FetchFile(context.Background(), gen.FetchFileRequestObject{Handle: "fh_1"}); err == nil || errors.Is(err, files.ErrCut) {
		t.Fatalf("without Files: %v", err)
	}
}
