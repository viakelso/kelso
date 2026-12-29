package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// releases is a ContentReleases that holds an approval for one known id and records who asked.
type releases struct {
	asked []core.Principal
}

func (r *releases) Request(_ context.Context, p core.Principal, id core.WithheldID) (core.Approval, error) {
	r.asked = append(r.asked, p)
	switch id {
	case "w_abcdefghijklmnop":
		return core.Approval{ID: "apr_abcdefghijklmnopqrstuvwxyz", Call: "call_abcdefghijklmnopqrstuvwxyz",
			Summary:   "Release a value withheld (bodies) from work-github to the agent that asked",
			ExpiresAt: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), Status: core.ApprovalPending}, nil
	case "w_expiredexpiredex":
		return core.Approval{}, kelso.New(problem.WithheldExpired, "")
	}
	return core.Approval{}, kelso.New(problem.NotFound, "withheld value")
}

// POST /v1/content/releases holds an approval: 202 with the wait URL in the body and in Location; refusals keep their
// codes; it needs content:release; without a release service it answers not_found.
func TestContentRelease(t *testing.T) {
	rel := &releases{}
	w := newWorld(t, func(c *httpapi.Config) { c.Content = rel })
	agent := w.principal(core.ScopeContentRelease, core.ScopeApprovalsWait)
	r := w.send(agent, "POST", "/v1/content/releases", map[string]string{"withheld_id": "w_abcdefghijklmnop"})
	if r.code != http.StatusAccepted {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var out struct {
		Status   string
		Call     string
		Approval struct{ ID, Summary, WaitURL string } `json:"approval"`
	}
	r.json(&out)
	if out.Status != "approval_required" || out.Approval.ID != "apr_abcdefghijklmnopqrstuvwxyz" ||
		r.h.Get("Location") == "" || len(rel.asked) != 1 || rel.asked[0].ID != agent.ID {
		t.Fatalf("%s (Location %q)", r.body, r.h.Get("Location"))
	}
	for id, want := range map[string]int{"w_expiredexpiredex": http.StatusGone, "w_unknownunknownu": http.StatusNotFound} {
		r := w.send(agent, "POST", "/v1/content/releases", map[string]string{"withheld_id": id})
		if p, _ := problem.Lookup(problem.Code(r.problem()["code"].(string))); r.code != p.Status || r.code != want {
			t.Errorf("%s: %d %s", id, r.code, r.body)
		}
	}
	if r := w.send(agent, "POST", "/v1/content/releases", map[string]string{}); r.code != http.StatusBadRequest {
		t.Errorf("no id: %d %s", r.code, r.body)
	}
	if r := w.send(w.principal(core.ScopeOpsRead), "POST", "/v1/content/releases",
		map[string]string{"withheld_id": "w_abcdefghijklmnop"}); r.code != http.StatusForbidden {
		t.Errorf("without content:release: %d %s", r.code, r.body)
	}

	r1 := newWorld(t)
	if r := r1.send(r1.principal(core.ScopeContentRelease), "POST", "/v1/content/releases", map[string]string{"withheld_id": "w_abcdefghijklmnop"}); r.code != http.StatusNotFound {
		t.Errorf("without a release service: %d %s", r.code, r.body)
	}
}
