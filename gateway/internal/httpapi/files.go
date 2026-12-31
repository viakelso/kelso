package httpapi

import (
	"context"
	"errors"
	"net/http"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// File routes (docs/design/25-files.md, deliver handle). Without Config.Files, GET /v1/files/{handle} answers internal
// ("not available in this build"), as for every optional port that isn't wired; no handle can exist then, since every
// download op answers deliver metadata or broker_upgrade_needed.

// FileFetcher serves one fetch of a file handle (*files.Fetcher). An error returned before anything was written is
// answered as a problem; once the headers went out it must be (or wrap) an error with a FileCut() method (files.ErrCut),
// and the response is aborted so the client sees a cut transfer, never a complete one.
type FileFetcher interface {
	Fetch(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error
}

// fileCut is the marker of an error returned after the headers were sent.
type fileCut interface{ FileCut() }

// FetchFile streams the bytes of a file handle.
func (s *Server) FetchFile(ctx context.Context, req gen.FetchFileRequestObject) (gen.FetchFileResponseObject, error) {
	if s.cfg.Files == nil {
		return nil, unavailable("files")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	return fileResponse{ctx: ctx, f: s.cfg.Files, p: p, id: core.FileHandleID(req.Handle), used: s.cfg.Used}, nil
}

// fileResponse streams in Visit: the strict handler hands it the response writer, and a refusal before the first
// write goes back to the strict handler's error path as a problem.
type fileResponse struct {
	ctx context.Context //nolint:containedctx // the strict server's Visit takes no context
	f   FileFetcher
	p   core.Principal
	id  core.FileHandleID
	// used is Config.Used: whether the file was handed out is known only here, after the handler.
	used func(ctx context.Context, p core.Principal)
}

func (r fileResponse) VisitFetchFileResponse(w http.ResponseWriter) error {
	err := r.f.Fetch(r.ctx, w, r.p, r.id)
	var cut fileCut
	if (err == nil || errors.As(err, &cut)) && r.used != nil {
		r.used(r.ctx, r.p)
	}
	if errors.As(err, &cut) {
		// The headers went out: cut the connection, no clean end. http.ErrAbortHandler is net/http's documented
		// way to abort a response (the server recovers it without logging); a returned error can't undo the 200.
		panic(http.ErrAbortHandler) //nolint:forbidigo // net/http's abort sentinel, recovered by the server
	}
	return err
}
