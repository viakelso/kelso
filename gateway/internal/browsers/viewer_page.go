package browsers

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

const ViewerPagePath = "/browser-view/{viewer}"

// The template drops comments from a script, and the policy names the hash of this source, so viewer.js has none. How it
// handles keys is in docs/design/38-browser-sessions.md, "A person signs in through kelso's worker".
//
//go:embed viewer.js
var viewerCode string

//go:embed viewer.css
var viewerStyle string

//go:embed viewer.html
var viewerShell string

var viewerDocument = strings.NewReplacer("{{STYLE}}", viewerStyle, "{{SCRIPT}}", viewerCode).Replace(viewerShell)

var viewerTemplate, viewerTemplateError = template.New("viewer").Parse(viewerDocument)

func (s *Service) ViewerPageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("viewer")
		s.viewerHeaders(w, id)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ids.Check(ids.PrefixBrowserViewer, id) != nil {
			http.NotFound(w, r)
			return
		}
		if viewerTemplateError != nil {
			http.Error(w, "viewer unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = viewerTemplate.Execute(w, struct{ Socket string }{Socket: s.viewerSocketURL(id)})
	})
}

// ProtectViewer sets the sandbox before request guards or the router can reject a viewer-path request.
func (s *Service) ProtectViewer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/browser-view/"); ok {
			s.viewerHeaders(w, id)
		} else if path, ok := strings.CutPrefix(r.URL.Path, "/v1/browser-viewers/"); ok {
			id, _, _ := strings.Cut(path, "/")
			s.viewerHeaders(w, id)
		}
		next.ServeHTTP(w, r)
	})
}

// The sandbox must be a header even for an error response. An opaque document sends Origin null on its socket.
func (s *Service) viewerHeaders(w http.ResponseWriter, id string) string {
	if ids.Check(ids.PrefixBrowserViewer, id) != nil {
		id = "invalid"
	}
	script := viewerCode
	hash := func(source string) string {
		sum := sha256.Sum256([]byte(source))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts; default-src 'none'; script-src 'sha256-"+hash(script)+"'; style-src 'sha256-"+hash(viewerStyle)+"'; connect-src "+s.viewerSocketURL(id)+"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	return script
}
