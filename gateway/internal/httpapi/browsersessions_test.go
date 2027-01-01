package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// sessions has one browser session, of whoever asks first.
type sessions struct {
	owner       core.FamilyID
	asked       browsers.OpenRequest
	address     string
	closed      bool
	conditional bool
}

func (s *sessions) of(p core.Principal, id string) error {
	if id != "brs_one" || p.Family != s.owner {
		return kelso.New(problem.NotFound, "browser session")
	}
	return nil
}

func (s *sessions) Request(_ context.Context, p core.Principal, r browsers.OpenRequest) (browsers.Opened, error) {
	s.owner, s.asked = p.Family, r
	return browsers.Opened{Session: "brs_one", Approval: &core.Approval{ID: "apr_one"}}, nil
}

func (s *sessions) Get(_ context.Context, p core.Principal, id string) (browsers.Session, error) {
	return browsers.Session{ID: id, State: "asked", Profile: "shop", Approval: "apr_one", Length: s.asked.Length}, s.of(p, id)
}

func (s *sessions) Connect(_ context.Context, p core.Principal, id string) (string, error) {
	return s.address, s.of(p, id)
}

func (s *sessions) Close(_ context.Context, p core.Principal, id string, onlyWithoutPerson ...bool) error {
	s.closed = true
	s.conditional = len(onlyWithoutPerson) > 0 && onlyWithoutPerson[0]
	return s.of(p, id)
}

// An agent opens a browser, sees what it waits for and gets the address by a request of its own, which nothing on the way may keep.
func TestBrowserSessions(t *testing.T) {
	b := &sessions{address: "wss://kelso.example/" + canary.New("address")}
	w := newWorld(t, func(c *httpapi.Config) { c.Browsers = b })
	agent := w.principal(core.ScopeOpsWrite)
	agent.Family = core.FamilyID(ids.New(ids.PrefixFamily))
	r := w.send(agent, "POST", "/v1/browser-sessions", map[string]string{"purpose": "order paper"})
	var got struct {
		ID, Profile, State, Approval string
		LengthS                      int `json:"length_s"`
	}
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	r.json(&got)
	if got.ID != "brs_one" || got.Profile != "shop" || got.State != "asked" || got.Approval != "apr_one" || got.LengthS != 1800 {
		t.Errorf("%s", r.body)
	}
	if b.asked != (browsers.OpenRequest{Purpose: "order paper", Length: 30 * time.Minute}) {
		t.Errorf("asked for %+v", b.asked)
	}
	all := map[string]string{"profile": "shop", "purpose": "order paper", "start_url": "https://shop.example/", "length": "1h"}
	if r := w.send(agent, "POST", "/v1/browser-sessions", all); r.code != http.StatusOK ||
		b.asked != (browsers.OpenRequest{Profile: "shop", Purpose: "order paper", StartURL: "https://shop.example/", Length: time.Hour}) {
		t.Errorf("%d, asked for %+v", r.code, b.asked)
	}
	if r := w.send(agent, "POST", "/v1/browser-sessions", map[string]string{"purpose": "x", "length": "long"}); r.code != http.StatusBadRequest {
		t.Errorf("no length: %d %s", r.code, r.body)
	}
	if r := w.send(agent, "GET", "/v1/browser-sessions/brs_one", nil); r.code != http.StatusOK || strings.Contains(string(r.body), b.address) {
		t.Errorf("%d %s", r.code, r.body)
	}
	if r := w.send(agent, "POST", "/v1/browser-sessions/brs_one/address", nil); r.code != http.StatusOK ||
		!strings.Contains(string(r.body), b.address) || r.h.Get("Cache-Control") != "no-store" {
		t.Errorf("the address: %d, Cache-Control %q", r.code, r.h.Get("Cache-Control"))
	}

	reader, other := agent, agent
	reader.Scopes = []string{core.ScopeOpsRead}
	other.Family = core.FamilyID(ids.New(ids.PrefixFamily)) // another access of the same person
	for _, c := range []struct {
		who          core.Principal
		method, path string
		want         int
	}{
		{reader, "POST", "/v1/browser-sessions", http.StatusForbidden},
		{reader, "POST", "/v1/browser-sessions/brs_one/address", http.StatusForbidden},
		{other, "GET", "/v1/browser-sessions/brs_one", http.StatusNotFound},
		{other, "POST", "/v1/browser-sessions/brs_one/address", http.StatusNotFound},
		{other, "POST", "/v1/browser-sessions/brs_one/close", http.StatusNotFound},
	} {
		var body any
		if c.path == "/v1/browser-sessions" {
			body = all
		}
		if r := w.send(c.who, c.method, c.path, body); r.code != c.want || strings.Contains(string(r.body), b.address) {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, r.code, c.want)
		}
	}
	b.closed = false
	if r := w.send(agent, "POST", "/v1/browser-sessions/brs_one/close", nil); r.code != http.StatusNoContent || !b.closed {
		t.Errorf("close: %d %s", r.code, r.body)
	}
}

// The close condition must cross the HTTP boundary; checking it only in the CLI leaves a takeover race.
func TestBrowserCloseForwardsNoPersonCondition(t *testing.T) {
	b := &sessions{}
	w := newWorld(t, func(c *httpapi.Config) { c.Browsers = b })
	p := w.principal(core.ScopeOpsWrite)
	p.Family = core.FamilyID(ids.New(ids.PrefixFamily))
	b.owner = p.Family
	for _, conditional := range []bool{true, false} {
		path := "/v1/browser-sessions/brs_one/close"
		if conditional {
			path += "?only_without_person=true"
		}
		r := w.send(p, "POST", path, nil)
		if r.code != http.StatusNoContent || b.conditional != conditional {
			t.Fatalf("close: %d %s, conditional %v", r.code, r.body, b.conditional)
		}
	}
}
