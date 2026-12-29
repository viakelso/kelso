package kelso

// Staged uploads (docs/design/25-files.md, Uploads): POST /v1/stages streams a file to the gateway, which seals
// it, scans it and answers its facts; an upload op then names it ({"stage": "stg_…"}).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"viakelso.com/kelso/sdk/go/api"
)

// MaxStageBytes is the gateway's global cap on one staged file; a workspace's own cap may be lower.
const MaxStageBytes = 100 << 20

// streamKey marks a request whose body the Transport streams instead of buffering; it replays it with GetBody.
type streamKey struct{}

// Stages is the stage endpoint of a Client.
type Stages struct{ c *Client }

// Stages returns the client's stage endpoint.
func (c *Client) Stages() Stages { return Stages{c} }

// Create stages r as a file named name with the declared media type ctype ("" for application/octet-stream) and
// returns the stage's facts. A seekable r (an *os.File) is streamed and, when the gateway asks for a fresh DPoP proof
// or token, sent again from its start; any other reader is first copied to a private temporary file, at most
// MaxStageBytes. The transfer has no client timeout; ctx bounds it.
func (s Stages) Create(ctx context.Context, name, ctype string, r io.Reader) (*api.Stage, error) {
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	rs, ok := r.(io.ReadSeeker)
	if !ok {
		f, err := spool(r)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
		rs = f
	}
	start, err := rs.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("kelso: stage: %w", err)
	}
	end, err := rs.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("kelso: stage: %w", err)
	}
	size := end - start
	if size > MaxStageBytes {
		return nil, &Problem{Code: "file_too_large", Status: http.StatusRequestEntityTooLarge,
			Title: fmt.Sprintf("the file is larger than %d bytes", MaxStageBytes)}
	}
	open := func() (io.ReadCloser, error) {
		if _, err := rs.Seek(start, io.SeekStart); err != nil {
			return nil, err
		}
		return io.NopCloser(io.LimitReader(rs, size)), nil
	}
	body, err := open()
	if err != nil {
		return nil, fmt.Errorf("kelso: stage: %w", err)
	}
	req, err := api.NewCreateStageRequestWithBody(s.c.BaseURL(), &api.CreateStageParams{KelsoFileName: FileNameHeader(name)},
		ctype, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength, req.GetBody = size, open
	ctx = context.WithValue(ctx, streamKey{}, true)
	hc := s.c.HTTPClient(ResourceAPI)
	hc.Timeout = 0
	resp, err := hc.Do(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	parsed, err := api.ParseCreateStageResponse(resp)
	if err != nil {
		return nil, err
	}
	if parsed.JSON201 == nil {
		return nil, ProblemFrom(resp, parsed.Body)
	}
	return parsed.JSON201, nil
}

// spool copies r to a new private temporary file, at most MaxStageBytes, and returns it at its start.
func spool(r io.Reader) (*os.File, error) {
	f, err := os.CreateTemp("", "kelso-stage-*")
	if err != nil {
		return nil, fmt.Errorf("kelso: stage: %w", err)
	}
	fail := func(err error) (*os.File, error) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(r, MaxStageBytes+1))
	switch {
	case err != nil:
		return fail(fmt.Errorf("kelso: stage: %w", err))
	case n > MaxStageBytes:
		return fail(&Problem{Code: "file_too_large", Status: http.StatusRequestEntityTooLarge,
			Title: fmt.Sprintf("the file is larger than %d bytes", MaxStageBytes)})
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(errors.Join(errors.New("kelso: stage"), err))
	}
	return f, nil
}

// FileNameHeader encodes a file name for Kelso-File-Name: as it is when it is printable ASCII, else RFC 8187
// (UTF-8” and percent-encoding).
func FileNameHeader(name string) string {
	plain := !strings.HasPrefix(name, "UTF-8''") // a plain name that looks encoded is encoded, so it decodes as given
	for i := 0; plain && i < len(name); i++ {
		plain = name[i] >= 0x20 && name[i] <= 0x7e
	}
	if plain {
		return name
	}
	return "UTF-8''" + url.PathEscape(name)
}
