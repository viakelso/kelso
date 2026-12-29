package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Stage routes (docs/design/25-files.md, Uploads).

// FileStager stages a file for an upload op (files.StageService): the principal's chain and DPoP key own it.
type FileStager interface {
	Stage(ctx context.Context, p core.Principal, name, declared string, body io.Reader) (core.StageFacts, error)
}

// stageIdle is how long a stage's body may stall between reads before the request is cut; stageMaxDuration is how
// long a whole body may take (100 MiB at under 120 KB/s), so a body that trickles a byte a minute can't hold a
// stage, its chain's slot and the files memory budget for ever.
const (
	stageIdle        = time.Minute
	stageMaxDuration = 15 * time.Minute
)

// streamedBody reports the one route whose body is streamed to its handler instead of read up front: the staged
// file's bytes, which are larger than other bodies (Config.Bodies) and never held whole in memory.
func streamedBody(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/v1/stages"
}

// CreateStage stages the request body.
func (s *Server) CreateStage(ctx context.Context, req gen.CreateStageRequestObject) (gen.CreateStageResponseObject, error) {
	if s.cfg.Stages == nil {
		return nil, unavailable("stages")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	name, err := fileNameHeader(req.Params.KelsoFileName)
	if err != nil {
		return nil, err
	}
	ri := info(ctx)
	declared := ri.r.Header.Get("Content-Type")
	body := req.Body
	if ri.w != nil {
		body = &idleReader{r: body, rc: http.NewResponseController(ri.w), end: time.Now().Add(stageMaxDuration)}
	}
	f, err := s.cfg.Stages.Stage(ctx, p, name, declared, body)
	if err != nil {
		return nil, err
	}
	out := gen.CreateStage201JSONResponse{Stage: string(f.ID), Name: f.Name, Size: f.Size, Sha256: f.SHA256,
		Type: f.Type, Class: gen.StageClass(f.Class), ExpiresAt: f.ExpiresAt}
	if f.Declared != "" {
		out.DeclaredType = &f.Declared
	}
	if f.Sniffed != "" {
		out.SniffedType = &f.Sniffed
	}
	if f.TextLike {
		out.TextLike = &f.TextLike
	}
	if f.Preview != "" {
		out.Preview = &f.Preview
	}
	if f.Unscanned != "" {
		u := gen.StageUnscanned(f.Unscanned)
		out.Unscanned = &u
	}
	if len(f.Findings) > 0 {
		fs := make([]gen.StageFinding, len(f.Findings))
		for i, x := range f.Findings {
			fs[i] = gen.StageFinding{Kind: x.Kind}
			if x.Label != "" {
				fs[i].Label = &x.Label
			}
			if x.Line > 0 {
				fs[i].Line = &x.Line
			}
		}
		out.Findings = &fs
	}
	return out, nil
}

// fileNameHeader decodes Kelso-File-Name: RFC 8187 (UTF-8”percent-encoded) or plain printable ASCII.
func fileNameHeader(v string) (string, error) {
	if rest, ok := strings.CutPrefix(v, "UTF-8''"); ok {
		n, err := url.PathUnescape(rest)
		if err != nil {
			return "", kelso.New(problem.InvalidInput, "Kelso-File-Name is not valid RFC 8187")
		}
		return n, nil
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "", kelso.New(problem.InvalidInput, "Kelso-File-Name: use the UTF-8'' form for non-ASCII names")
		}
	}
	return v, nil
}

// idleReader sets a read deadline before each read, so a body that stalls, or takes longer than its end, is cut
// rather than holding a stage open.
type idleReader struct {
	r   io.Reader
	rc  *http.ResponseController
	end time.Time // the whole body's deadline
}

func (r *idleReader) Read(p []byte) (int, error) {
	now := time.Now()
	if !now.Before(r.end) {
		return 0, kelso.New(problem.InvalidInput, "the upload body took too long")
	}
	dl := now.Add(stageIdle)
	if r.end.Before(dl) {
		dl = r.end
	}
	if err := r.rc.SetReadDeadline(dl); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return r.r.Read(p) // reqbody.ErrSlow when it stalls
}
