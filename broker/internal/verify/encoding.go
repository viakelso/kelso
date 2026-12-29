package verify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"viakelso.com/kelso/pkg/grant"
)

// codings returns the content codings a header lists over all its lines, lower-cased, without "identity".
func codings(h http.Header, name string) []string {
	var out []string
	for _, line := range h.Values(name) {
		for c := range strings.SplitSeq(line, ",") {
			c = strings.ToLower(strings.TrimSpace(c))
			if c != "" && c != "identity" {
				out = append(out, c)
			}
		}
	}
	return out
}

// decodeBody is the compression part of step 12: a compressed body can't be leak-scanned (06 Outbound), so the
// body the scan sees is always decoded. With no content coding (every Content-Encoding line, every comma-separated
// value, counted) the body is returned as is. A connector that allows decompression may receive one gzip or
// deflate coding, which is decoded with the response size cap applied to the decoded size; anything else (other
// or stacked codings, a transfer coding other than chunked, a corrupt stream) is refused. The code is "" on
// success, response_too_large or upstream_error.
func decodeBody(h http.Header, body []byte, maxb int64, decompress bool) ([]byte, string) {
	for _, te := range codings(h, "Transfer-Encoding") {
		if te != "chunked" { // the outbound removed chunking; any other transfer coding is a coded body
			return nil, grant.RefusalUpstreamError
		}
	}
	ce := codings(h, "Content-Encoding")
	if len(ce) == 0 {
		return body, ""
	}
	if !decompress || len(ce) > 1 {
		return nil, grant.RefusalUpstreamError
	}
	var r io.ReadCloser
	switch ce[0] {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, grant.RefusalUpstreamError
		}
		zr.Multistream(false)
		r = zr
	case "deflate": // the zlib format (RFC 9110 8.4.1.2)
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, grant.RefusalUpstreamError
		}
		r = zr
	default:
		return nil, grant.RefusalUpstreamError
	}
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, maxb+1))
	switch {
	case err != nil:
		return nil, grant.RefusalUpstreamError
	case int64(len(out)) > maxb:
		return nil, grant.RefusalResponseTooLarge
	}
	return out, ""
}
