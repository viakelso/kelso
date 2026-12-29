// Package webadmin serves the web admin's production build, embedded in the gateway binary, with the admin's
// security headers (22 Web admin): a CSP with Trusted Types and frame-ancestors 'none', COOP, CORP, no referrer,
// nosniff and a Permissions-Policy. The headers are web/apps/admin/security-headers.json, copied here by
// `make generate`; the build goes into static/ (`make webadmin`).
package webadmin

import (
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed security-headers.json
var headersJSON []byte

//go:embed all:static
var static embed.FS

// Headers returns the security headers every admin response carries.
func Headers() (map[string]string, error) {
	var h map[string]string
	if err := json.Unmarshal(headersJSON, &h); err != nil {
		return nil, err
	}
	delete(h, "//")
	if h["Content-Security-Policy"] == "" {
		return nil, errors.New("webadmin: security-headers.json has no Content-Security-Policy")
	}
	return h, nil
}

// Handler serves the embedded build.
func Handler() (http.Handler, error) {
	files, err := fs.Sub(static, "static")
	if err != nil {
		return nil, err
	}
	return New(files)
}

// New serves the admin build in files (index.html at its root).
//
//   - Every response carries the security headers.
//   - Only GET and HEAD; anything else is 405.
//   - A path naming a file of the build serves it: hashed assets under /assets/ are immutable, others revalidate.
//   - Any other path is a client-side route: index.html, never cached, so a new build is picked up at once.
//   - Dotfiles and the placeholder README.md are not served.
func New(files fs.FS) (http.Handler, error) {
	headers, err := Headers()
	if err != nil {
		return nil, err
	}
	index, err := fs.ReadFile(files, "index.html")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if index == nil {
			http.Error(w, "the web admin is not in this build", http.StatusNotFound)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if servable(name) {
			if fi, err := fs.Stat(files, name); err == nil && !fi.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				http.ServeFileFS(w, r, files, name) //nolint:gosec // name is cleaned and files is the embedded build: fs.FS rejects ".." paths
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(index)
		}
	}), nil
}

// servable reports a build file name that may be served as a file: not the root, not index.html (always served as
// the route fallback, uncached), no dotfile segment, not the placeholder.
func servable(name string) bool {
	if name == "" || name == "." || name == "index.html" || name == "README.md" {
		return false
	}
	for seg := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}
