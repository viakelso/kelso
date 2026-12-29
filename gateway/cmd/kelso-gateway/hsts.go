package main

import (
	"net/http"
	"net/url"
)

// hstsValue is the Strict-Transport-Security header of a gateway that terminates TLS itself: one year, this host only
// (the origin may share a parent domain with sites kelso doesn't control).
const hstsValue = "max-age=31536000"

// withHSTS adds Strict-Transport-Security to every answer the gateway sends over its own TLS listener, unless the
// origin's host is a loopback name or address: browsers apply HSTS to a host on every port, so pinning localhost to
// HTTPS would break other local development servers. Behind a TLS-terminating proxy (plain HTTP on loopback) the
// proxy sets the header.
func withHSTS(origin string, next http.Handler) http.Handler {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || isLoopback(u.Hostname()) {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", hstsValue)
		}
		next.ServeHTTP(w, r)
	})
}
