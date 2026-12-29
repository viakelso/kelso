package authn

import (
	"net/http"
	"regexp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// ClientHeader is the custom request header browser clients send on every API call (22 Authentication to the API:
// CSRF). The web admin sends "Kelso-Client: web-admin". A cross-site form or simple request can't set a custom
// header, and setting it from a script on another origin needs a CORS preflight the gateway never grants.
const ClientHeader = "Kelso-Client"

// BackgroundHeader marks a request the page made on its own (polling), not on a user action: "Kelso-Background: 1".
// It authenticates as usual but doesn't move the web session's idle expiry.
const BackgroundHeader = "Kelso-Background"

var clientName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// CheckClientHeader is the CSRF check of a browser request: a request without an Authorization header that carries
// a cookie or uses a state-changing method (sign-in and enrolment included, against login CSRF) needs exactly one
// ClientHeader naming the client ([a-z][a-z0-9-]{0,31}). Token requests (Authorization) are exempt: a browser never
// attaches those on its own. The refusal is unauthenticated.
func CheckClientHeader(r *http.Request) error {
	if len(r.Header.Values("Authorization")) > 0 {
		return nil
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		if len(r.Header.Values("Cookie")) == 0 {
			return nil
		}
	}
	if v := r.Header.Values(ClientHeader); len(v) != 1 || !clientName.MatchString(v[0]) {
		return kelso.New(problem.Unauthenticated, "the "+ClientHeader+" header is required")
	}
	return nil
}

// RequireClientHeader is CheckClientHeader as middleware for the API routes; refuse writes the error (the HTTP layer's
// problem writer) and next is not called.
func RequireClientHeader(next http.Handler, refuse func(http.ResponseWriter, *http.Request, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := CheckClientHeader(r); err != nil {
			refuse(w, r, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SessionCookie is the web session cookie for a sign-in: __Host- prefixed, Secure, HttpOnly, SameSite=Strict,
// Path=/, no Domain, expiring with the session's absolute lifetime (22 Authentication to the API).
func SessionCookie(s core.SignedIn) *http.Cookie {
	return &http.Cookie{Name: core.WebSessionCookie, Value: s.Cookie, Path: "/", Expires: s.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

// ClearSessionCookie removes the web session cookie (sign-out).
func ClearSessionCookie() *http.Cookie {
	return &http.Cookie{Name: core.WebSessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}
