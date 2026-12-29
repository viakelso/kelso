package outbound

// The final hop's body of a file step (docs/design/25-files.md#streaming, Compression). The broker asks for
// Accept-Encoding: identity. A Content-Encoding: gzip answer (storage hosts often keep it as object metadata) is
// decoded here, with a ratio cap of MaxGzipRatio:1 over the bytes read so far (plus GzipSlack), and the decoded
// bytes are what the executor counts against the cap and leak-scans. Any other coding is refused
// (upstream_error); a file that is itself an archive is not an encoding.

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// Gzip limits.
const (
	// MaxGzipRatio is the most decoded bytes per encoded byte a file step accepts.
	MaxGzipRatio = 100
	// GzipSlack is decoded output allowed beyond the ratio, so a small but legitimately compressible file passes.
	GzipSlack = 64 << 10
)

// final turns the final hop's answer into the step's response.
func (d *download) final(resp *http.Response) error {
	d.resp.Status = resp.StatusCode
	d.resp.Header = resp.Header.Clone()
	body, err := decodeFile(resp)
	if err != nil {
		_ = resp.Body.Close()
		return err
	}
	if resp.Header.Get("Content-Encoding") != "" {
		d.resp.Header.Del("Content-Length") // the length of the coded body
	}
	d.resp.Header.Del("Content-Encoding")
	d.resp.Body = body
	return nil
}

// decodeFile returns the decoded body: as is without a coding, gzip within the ratio cap, anything else refused.
func decodeFile(resp *http.Response) (io.ReadCloser, error) {
	var codings []string
	for _, line := range resp.Header.Values("Content-Encoding") {
		for c := range strings.SplitSeq(line, ",") {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
				codings = append(codings, c)
			}
		}
	}
	switch {
	case len(codings) == 0 || (resp.Request != nil && resp.Request.Method == http.MethodHead):
		return resp.Body, nil // a HEAD answer has no body to decode
	case len(codings) > 1 || (codings[0] != "gzip" && codings[0] != "x-gzip"):
		return nil, fail(grant.RefusalUpstreamError, true, "unsupported content coding")
	}
	cr := &countReader{r: resp.Body}
	zr, err := gzip.NewReader(cr)
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, true, "corrupt gzip body")
	}
	// Every member is decoded (a storage object may be written as appended gzip members); the ratio cap counts all
	// of them, so a chain of small bombs stops like one.
	return &ratioReader{zr: zr, in: cr, closer: resp.Body}, nil
}

// countReader counts the encoded bytes read.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ratioReader decodes gzip and stops when the decoded bytes exceed MaxGzipRatio times the encoded bytes read plus
// GzipSlack (response_too_large).
type ratioReader struct {
	zr     *gzip.Reader
	in     *countReader
	out    int64
	closer io.Closer
	err    error
}

var errGzipRatio = &verify.OutboundError{Code: grant.RefusalResponseTooLarge, Sent: true,
	Err: errors.New("gzip ratio cap")}

func (r *ratioReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.zr.Read(p)
	r.out += int64(n)
	if r.out > MaxGzipRatio*r.in.n+GzipSlack {
		r.err = errGzipRatio
		return 0, r.err
	}
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: classify(err)}
		return n, r.err
	}
	return n, err
}

func (r *ratioReader) Close() error { return r.closer.Close() }
