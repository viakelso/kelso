package browsers

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// The response-header sandbox and CSP protect both the image client and every error on its path.
func TestViewerPageHasAnOpaqueHeaderSandboxIncludingErrors(t *testing.T) {
	s := &Service{cfg: Config{Origin: origin}}
	for _, id := range []string{ids.New(ids.PrefixBrowserViewer), "invalid"} {
		r := httptest.NewRequest(http.MethodGet, "/browser-view/"+id, nil)
		r.SetPathValue("viewer", id)
		w := httptest.NewRecorder()
		s.ViewerPageHandler().ServeHTTP(w, r)
		csp := w.Header().Get("Content-Security-Policy")
		for _, required := range []string{"sandbox allow-scripts;", "default-src 'none';", "frame-ancestors 'none';", "form-action 'none'", "connect-src " + s.viewerSocketURL(id)} {
			if !strings.Contains(csp, required) {
				t.Errorf("missing %s: %s", required, csp)
			}
		}
		for _, forbidden := range []string{"allow-same-origin", "allow-forms", "allow-popups", "allow-top-navigation", "unsafe-inline", "unsafe-eval"} {
			if strings.Contains(csp, forbidden) {
				t.Errorf("CSP admits %s", forbidden)
			}
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("viewer state can leak through caching or referrers")
		}
		if id == "invalid" {
			if w.Code != http.StatusNotFound {
				t.Fatal(w.Code)
			}
			continue
		}
		script := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(w.Body.String())
		if len(script) != 2 {
			t.Fatal("no bounded image client")
		}
		hash := sha256.Sum256([]byte(script[1]))
		if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
			t.Fatal("CSP does not match the served script")
		}
		for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie", "innerHTML"} {
			if strings.Contains(script[1], forbidden) {
				t.Errorf("viewer uses %s", forbidden)
			}
		}
		if !strings.Contains(script[1], "createImageBitmap") || !strings.Contains(script[1], "image.close()") {
			t.Fatal("picture decoding bypasses the browser's image path")
		}
	}
}

// A refusal before the viewer handler (body limit, method or route) still carries the opaque sandbox.
func TestViewerSandboxPrecedesRequestAndRouterErrors(t *testing.T) {
	s := &Service{cfg: Config{Origin: origin}}
	refusal := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "refused", http.StatusRequestEntityTooLarge)
	})
	for _, path := range []string{"/browser-view/invalid", "/v1/browser-viewers/invalid/socket"} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		w := httptest.NewRecorder()
		s.ProtectViewer(refusal).ServeHTTP(w, r)
		if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox allow-scripts;") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unprotected early refusal: %v", w.Result().Header)
		}
	}
}
