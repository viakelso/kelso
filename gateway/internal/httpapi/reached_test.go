package httpapi_test

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
)

// A caller that reads silence as "it may have happened" would look for a change after every expired token. A refusal
// before the call began says that nothing was sent, on each way to call a service.
func TestCallRefusedBeforeItBeganSentNothing(t *testing.T) {
	w := newWorld(t)
	me := w.principal()
	const con = "/v1/connections/work-github"
	calls := []string{con + "/ops/github.issue.comment.create", con + "/http", con + "/graphql", con + "/mcp",
		"/v1/ops/github.issue.comment.create"}
	refused := []string{"Authorization", "Bearer nobody-issued-it"}
	for _, path := range calls {
		if p := w.do(http.MethodPost, path, map[string]any{}, refused...).problem(); p["code"] != string(problem.Unauthenticated) || p["reached_service"] != "no" {
			t.Errorf("%s with a refused token: %v", path, p)
		}
		if p := w.send(me, http.MethodPost, path, "text").problem(); p["code"] != string(problem.InvalidInput) || p["reached_service"] != "no" {
			t.Errorf("%s with a body it doesn't take: %v", path, p)
		}
		// An earlier request with the key may have been sent.
		if p := w.do(http.MethodPost, path, map[string]any{}, append(refused, "Idempotency-Key", "k")...).problem(); p["code"] != string(problem.Unauthenticated) ||
			p["reached_service"] != nil {
			t.Errorf("%s with a key nobody looked at: %v", path, p)
		}
	}
	w.addConnection("oss", "")
	if p := w.send(me, http.MethodPost, "/v1/ops/github.repo.get", callAny(repoInput, "")).problem(); p["code"] != string(problem.AccountAmbiguous) ||
		p["reached_service"] != "no" {
		t.Errorf("no account chosen: %v", p)
	}
	if n := len(w.router.Requests); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}
	for _, path := range []string{"/v1/catalog", con + "/mcp/tools"} {
		if p := w.do(http.MethodGet, path, nil, refused...).problem(); p["code"] != string(problem.Unauthenticated) || p["reached_service"] != nil {
			t.Errorf("%s is no call: %v", path, p)
		}
	}
}
