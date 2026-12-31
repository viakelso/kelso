package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// What a client polls with nothing behind it, and what is refused, is no use of its access; what kelso did or handed out is.
// Else an app that is only left running would never end, or one that shows approvals to a person would.
func TestWhichRequestsAreUse(t *testing.T) {
	var used []core.Principal
	w := newWorld(t, func(c *httpapi.Config) {
		c.Used = func(_ context.Context, p core.Principal) { used = append(used, p) }
	})
	p := w.principal()
	p.CountsFor = "fam_a"
	ask := func(what string, by core.Principal, method, path string, body any, code, uses int) resp {
		t.Helper()
		used = nil
		r := w.send(by, method, path, body)
		if r.code != code || len(used) != uses {
			t.Errorf("%s: %d with %d uses, want %d with %d: %s", what, r.code, len(used), code, uses, r.body)
		}
		for _, u := range used {
			if u.CountsFor != p.CountsFor {
				t.Errorf("%s: counted for %q", what, u.CountsFor)
			}
		}
		return r
	}
	ask("who am I", p, http.MethodGet, "/v1/me", nil, 200, 0)
	ask("the catalog", p, http.MethodGet, "/v1/catalog", nil, 200, 0)
	ask("no approvals", p, http.MethodGet, "/v1/approvals", nil, 200, 0)
	ask("an unknown approval", p, http.MethodGet, "/v1/approvals/apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil, 404, 0)
	ask("a session", p, http.MethodPost, "/v1/sessions", map[string]any{}, 201, 1)

	var held gen.ApprovalRequired
	ask("a call that waits for a person", p, http.MethodPost, commentPath, comment("LGTM"), 202, 0).json(&held)
	ask("an approval", p, http.MethodGet, "/v1/approvals/"+held.Approval.Id, nil, 200, 1)
	ask("the approvals", p, http.MethodGet, "/v1/approvals", nil, 200, 1)
	ask("waiting for it", p, http.MethodGet, "/v1/approvals/"+held.Approval.Id+"/wait?timeout=0", nil, 200, 0)
	ask("taking it back", p, http.MethodPost, "/v1/approvals/"+held.Approval.Id+"/cancel", nil, 200, 1)
	ask("taking it back again", p, http.MethodPost, "/v1/approvals/"+held.Approval.Id+"/cancel", nil, 409, 0)

	narrow := p
	narrow.Scopes = []string{core.ScopeOpsRead}
	ask("a policy without the scope", narrow, http.MethodPost, "/v1/admin/policies", map[string]any{}, 403, 0)
}

// The result of an earlier call is use when it is handed out again. The call itself counts where its request leaves.
func TestAnEarlierResultIsUse(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	for i, want := range []int32{0, 1} {
		w.uses.Store(0)
		if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1"); r.code != http.StatusOK || w.uses.Load() != want {
			t.Errorf("request %d: %d with %d uses: %s", i, r.code, w.uses.Load(), r.body)
		}
	}
	w.uses.Store(0)
	if r := w.send(me, http.MethodGet, "/v1/idempotency-key", nil, "Idempotency-Key", "k1"); r.code != http.StatusOK || w.uses.Load() != 1 {
		t.Errorf("asked by the key: %d with %d uses: %s", r.code, w.uses.Load(), r.body)
	}
}
