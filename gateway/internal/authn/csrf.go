package authn

import (
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// RequestHeader is the header a browser sends on a web-session request with a body that isn't DPoP-bound
// ("Kelso-Request: 1"), and on POST /v1/auth/upstream/begin. A cross-site form can't set it and a script on another
// origin can't without a CORS preflight the gateway never grants; a DPoP-bound session already proves the page's key on
// every request, so it needs no header.
const RequestHeader = "Kelso-Request"

// CheckRequestHeader refuses (unauthenticated) a request with a body that carries no Authorization header, is not
// DPoP-bound (bound false) and lacks exactly one RequestHeader with the value 1. A request without a body passes.
func CheckRequestHeader(r *http.Request, bound bool) error {
	if bound || len(r.Header.Values("Authorization")) > 0 || !hasBody(r) {
		return nil
	}
	if v := r.Header.Values(RequestHeader); len(v) != 1 || v[0] != "1" {
		return kelso.New(problem.Unauthenticated, "the "+RequestHeader+" header is required")
	}
	return nil
}

// hasBody reports whether a request carries a body: a declared length, or a chunked one.
func hasBody(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) > 0
}
