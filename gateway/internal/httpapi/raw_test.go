package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
)

func okIssue(req core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}},
		Body: []byte(`{"number":1}`)}, nil
}

func TestRawHTTPRoute(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okIssue
	p := w.principal(core.ScopeOpsWrite, core.ScopeHTTPRaw)
	r := w.send(p, http.MethodPost, "/v1/connections/work-github/http",
		map[string]any{"method": "GET", "path": "/repos/acme/api/issues/1", "query": map[string]any{"a": []string{"1"}}})
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var out struct {
		Status string `json:"status"`
		Output struct {
			Status int            `json:"status"`
			Body   map[string]any `json:"body"`
		} `json:"data"`
		Account *struct{ Label string } `json:"account"`
	}
	r.json(&out)
	if out.Status != "ok" || out.Output.Status != 200 || out.Output.Body["number"] != float64(1) {
		t.Fatalf("%s", r.body)
	}
	if u := w.router.Requests[0].Exec.GetHttp().GetUrl(); u != "https://api.github.com/repos/acme/api/issues/1?a=1" {
		t.Fatalf("url %s", u)
	}
	// A write is held.
	r = w.send(p, http.MethodPost, "/v1/connections/work-github/http",
		map[string]any{"method": "POST", "path": "/repos/acme/api/issues", "body": map[string]any{"title": "x"}})
	if r.code != http.StatusAccepted {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// A body that isn't text, as body_base64: held like any write; with body too, or not base64, refused.
	r = w.send(p, http.MethodPost, "/v1/connections/github@work-github/http",
		map[string]any{"method": "POST", "path": "/repos/acme/api/issues", "body_base64": "iVBORw0KGgr/", "content_type": "image/png"})
	if r.code != http.StatusAccepted {
		t.Fatalf("binary body: %d %s", r.code, r.body)
	}
	for _, bad := range []map[string]any{
		{"method": "POST", "path": "/repos/acme/api/issues", "body_base64": "iVBORw0KGgr/", "body": "x"},
		{"method": "POST", "path": "/repos/acme/api/issues", "body_base64": "not base64!"},
	} {
		if r = w.send(p, http.MethodPost, "/v1/connections/work-github/http", bad); r.code != http.StatusBadRequest {
			t.Fatalf("%v: %d %s", bad, r.code, r.body)
		}
	}
	// connector@label names the connection; another connector's prefix doesn't.
	if r = w.send(p, http.MethodPost, "/v1/connections/slack@work-github/http", map[string]any{"method": "GET", "path": "/user"}); r.code != http.StatusNotFound {
		t.Fatalf("slack@work-github: %d %s", r.code, r.body)
	}
	// A request no rule reads: an absolute URL.
	r = w.send(p, http.MethodPost, "/v1/connections/work-github/http", map[string]any{"method": "GET", "path": "/https:/evil"})
	if r.code != http.StatusBadRequest || r.problem()["code"] != "invalid_input" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// A login without ops:write only reads: the refusal names the right, and who can give it.
	r = w.send(w.principal(core.ScopeOpsRead, core.ScopeHTTPRaw), http.MethodPost, "/v1/connections/work-github/http",
		map[string]any{"method": "POST", "path": "/repos/acme/api/issues", "body": map[string]any{"title": "x"}})
	if d, _ := r.problem()["detail"].(string); r.code != http.StatusForbidden || r.problem()["code"] != "insufficient_scope" ||
		!strings.HasPrefix(d, "ops:write: ") || !strings.Contains(d, "whoever gave the login") {
		t.Fatalf("a write without ops:write: %d %s", r.code, r.body)
	}
	// The tier's scope.
	r = w.send(w.principal(core.ScopeOpsRead, core.ScopeOpsWrite), http.MethodPost, "/v1/connections/work-github/http",
		map[string]any{"method": "GET", "path": "/user"})
	if r.code != http.StatusForbidden {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestRawGraphQLRoute(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okIssue
	p := w.principal(core.ScopeGraphQLRaw)
	r := w.send(p, http.MethodPost, "/v1/connections/work-github/graphql",
		map[string]any{"query": "query Viewer { viewer { login } }"})
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	r = w.send(p, http.MethodPost, "/v1/connections/work-github/graphql", map[string]any{"query": "subscription { x }"})
	if r.code != http.StatusBadRequest {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

// Request bodies keep their numbers as written: a raw JSON body goes on with an integer beyond 2^53 exactly, and a
// GraphQL variable that the descriptor hash can't hold exactly is refused with what to do instead, never rounded.
func TestRawBodiesKeepNumbersExact(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okIssue
	p := w.principal(core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw)
	r := w.send(p, http.MethodPost, "/v1/connections/work-github/http",
		map[string]any{"method": "POST", "path": "/repos/acme/api/issues", "body": map[string]any{"id": json.Number("9007199254740993")}})
	if r.code != http.StatusAccepted {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var held struct {
		Approval struct {
			ID core.ApprovalID `json:"id"`
		} `json:"approval"`
	}
	r.json(&held)
	a, err := w.approvals.Get(context.Background(), w.wsp, held.Approval.ID)
	if err != nil || !strings.Contains(a.Preview.Text, "9007199254740993") {
		t.Fatalf("held body %q %v", a.Preview.Text, err)
	}
	r = w.send(p, http.MethodPost, "/v1/connections/work-github/graphql",
		map[string]any{"query": "query Q($id: ID) { node(id: $id) { id } }", "variables": map[string]any{"id": json.Number("9007199254740993")}})
	if r.code != http.StatusBadRequest || !strings.Contains(string(r.body), "send it as a string") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if len(w.router.Requests) != 0 {
		t.Fatalf("sent %d requests", len(w.router.Requests))
	}
}
