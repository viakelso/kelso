package fake

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// A person can press the page's button in a browser, which names the origin with a form only as far as the page's referrer policy
// lets it.
func TestTheConnectPagesButtonWorksInABrowser(t *testing.T) {
	g, err := New(Options{Origin: "https://fake.test"})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{ID: "cse_a", Connector: "github", Phase: "created", Link: "l", Deadline: time.Now().Add(time.Hour)}
	g.s.Workspaces = append(g.s.Workspaces, &workspace{State: "active", Sessions: []*session{s}})
	page := httptest.NewRecorder()
	g.connect(page, httptest.NewRequest(http.MethodGet, "/connect/l", nil), nil)
	press := httptest.NewRequest(http.MethodPost, "/connect/l", nil)
	press.Header.Set("Origin", "https://fake.test")
	if page.Header().Get("Referrer-Policy") == "no-referrer" {
		press.Header.Set("Origin", "null")
	}
	w := httptest.NewRecorder()
	g.connect(w, press, url.Values{"do": {"start"}})
	if page.Code != http.StatusOK || w.Code != http.StatusSeeOther {
		t.Errorf("the page %d, its button %d", page.Code, w.Code)
	}
}
