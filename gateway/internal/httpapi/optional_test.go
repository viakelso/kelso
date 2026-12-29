package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// The health routes answer without authentication and carry a status only.
func TestHealthAndReadiness(t *testing.T) {
	w := newWorld(t)
	r := w.do(http.MethodGet, "/healthz", nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"status":"ok"`) {
		t.Fatalf("healthz: %d %s", r.code, r.body)
	}
	r = w.do(http.MethodGet, "/readyz", nil)
	if r.code != http.StatusOK {
		t.Fatalf("readyz without checks: %d %s", r.code, r.body)
	}
	w = newWorld(t, func(c *httpapi.Config) {
		c.Ready = func(context.Context) map[string]error {
			return map[string]error{"database": errors.New("dial tcp 10.0.0.1:5432: secret detail"), "keys": nil}
		}
	})
	r = w.do(http.MethodGet, "/readyz", nil)
	if r.code != http.StatusServiceUnavailable || strings.Contains(string(r.body), "secret") ||
		!strings.Contains(string(r.body), `"database":"failing"`) || !strings.Contains(string(r.body), `"keys":"ok"`) {
		t.Fatalf("readyz failing: %d %s", r.code, r.body)
	}
	// An advisory check shows failing but leaves the gateway ready.
	w = newWorld(t, func(c *httpapi.Config) {
		c.Ready = func(context.Context) map[string]error {
			return map[string]error{"database": nil, "audit_outbox": errors.New("1 stuck")}
		}
		c.AdvisoryChecks = map[string]bool{"audit_outbox": true}
	})
	r = w.do(http.MethodGet, "/readyz", nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"audit_outbox":"failing"`) {
		t.Fatalf("readyz advisory: %d %s", r.code, r.body)
	}
}

// Without their services wired, the optional routes answer internal without detail, behind authentication like every
// route.
func TestUnwiredRoutesAnswerInternal(t *testing.T) {
	w := newWorld(t)
	for _, path := range []string{"/v1/watches", "/v1/subscriptions", "/v1/admin/apps", "/v1/me/apps"} {
		if r := w.do(http.MethodGet, path, nil, "X-Fake-Unauthenticated", "1"); r.code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d", path, r.code)
		}
		r := w.send(w.principal("events:read", "admin:apps"), http.MethodGet, path, nil)
		if r.code != http.StatusInternalServerError || r.problem()["code"] != "internal" {
			t.Errorf("%s: %d %s", path, r.code, r.body)
		}
	}
}

// The consent page shows an app's connections and the decision carries the ones left ticked.
func TestConsentConnections(t *testing.T) {
	w := newWorld(t)
	w.authz.Connections = []core.ConsentConnection{{ID: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Service: "github",
		Label: "work\u202e", Selected: true}}
	params := map[string]any{"response_type": "code", "client_id": "app_x", "redirect_uri": "https://app.example/cb",
		"code_challenge": strings.Repeat("a", 43), "code_challenge_method": "S256", "state": "s1",
		"resource": "https://gw.test/v1"}
	user := w.principal()
	user.WebSession = "wss_x"
	r := w.send(user, http.MethodPost, "/v1/auth/authorize/describe", params)
	var c struct {
		Connections []map[string]any `json:"connections"`
	}
	if err := json.Unmarshal(r.body, &c); r.code != http.StatusOK || err != nil || len(c.Connections) != 1 ||
		c.Connections[0]["selected"] != true || strings.ContainsRune(c.Connections[0]["label"].(string), '\u202e') {
		t.Fatalf("describe: %d %s", r.code, r.body)
	}
	decide := func(conns any) resp {
		b := map[string]any{"verdict": "deny", "connections": conns}
		for k, v := range params {
			b[k] = v
		}
		return w.send(user, http.MethodPost, "/v1/auth/authorize/decision", b)
	}
	if r := decide([]string{}); r.code != http.StatusOK || w.authz.Decided == nil || len(w.authz.Decided) != 0 {
		t.Fatalf("none ticked: %d %s %v", r.code, r.body, w.authz.Decided)
	}
	if r := decide([]string{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}); r.code != http.StatusOK || len(w.authz.Decided) != 1 {
		t.Fatalf("one ticked: %d %s", r.code, r.body)
	}
	// The grant rules travel the same way: shown as they are, and a decision without them says nothing about them.
	if w.authz.DecidedRules != nil {
		t.Fatalf("rules the page never sent: %v", w.authz.DecidedRules)
	}
	w.authz.Rules = []string{"github"}
	if r := w.send(user, http.MethodPost, "/v1/auth/authorize/describe", params); !strings.Contains(string(r.body), `"rules":["github"]`) {
		t.Fatalf("describe with a rule: %d %s", r.code, r.body)
	}
	b := map[string]any{"verdict": "deny", "connections": []string{}, "rules": []string{}}
	for k, v := range params {
		b[k] = v
	}
	if r := w.send(user, http.MethodPost, "/v1/auth/authorize/decision", b); r.code != http.StatusOK || w.authz.DecidedRules == nil {
		t.Fatalf("no rules: %d %s %v", r.code, r.body, w.authz.DecidedRules)
	}
	if r := decide([]string{"usr_x"}); r.code != http.StatusBadRequest {
		t.Fatalf("malformed id: %d %s", r.code, r.body)
	}

	// A registered app's consent for a user with no connections keeps the empty list, so the page sends [] (a
	// first-party client's consent has none: the field stays absent).
	w.authz.Connections = []core.ConsentConnection{}
	r = w.send(user, http.MethodPost, "/v1/auth/authorize/describe", params)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"connections":[]`) {
		t.Fatalf("describe with none offered: %d %s", r.code, r.body)
	}
	w.authz.Connections = nil
	r = w.send(user, http.MethodPost, "/v1/auth/authorize/describe", params)
	if r.code != http.StatusOK || strings.Contains(string(r.body), `"connections"`) {
		t.Fatalf("describe for a first-party client: %d %s", r.code, r.body)
	}
}
