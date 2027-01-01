package httpapi_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// returns accepts one URL for any approval and counts its calls.
type returns struct {
	ok    string
	calls *int
}

func (r returns) ReturnTo(_ context.Context, _ core.WorkspaceID, _ core.ApprovalID, to string) (apps.ApprovalReturn, error) {
	if r.calls != nil {
		*r.calls++
	}
	if to != r.ok {
		return apps.ApprovalReturn{}, kelso.New(problem.InvalidInput, "to: not on a registered origin")
	}
	return apps.ApprovalReturn{URL: to, Origin: "https://board.test", App: "app_board", AppName: "Board"}, nil
}

func (r returns) ReturnToApp(_ context.Context, p core.Principal, app core.AppID, to string) (apps.ApprovalReturn, error) {
	if app != "app_board" {
		return apps.ApprovalReturn{}, kelso.New(problem.NotFound, "")
	}
	return r.ReturnTo(context.Background(), p.Workspace, "", to)
}

// TestCheckApprovalReturn: an approval the caller may view gets the check's answer; one it may not view is not_found
// whatever the URL; without the port the route answers internal.
func TestCheckApprovalReturn(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) { c.ReturnTo = returns{ok: "https://board.test/items/7"} })
	p := w.principal()
	a, err := w.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(), Descriptor: core.Descriptor{Workspace: w.wsp,
		Principal: p, Op: &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write"}}})
	if err != nil {
		t.Fatal(err)
	}
	path := func(id core.ApprovalID, to string) string {
		return "/v1/approvals/" + string(id) + "/return?to=" + url.QueryEscape(to)
	}
	r := w.send(p, http.MethodGet, path(a.ID, "https://board.test/items/7"), nil)
	var got struct {
		URL     string `json:"url"`
		Origin  string `json:"origin"`
		App     string `json:"app"`
		AppName string `json:"app_name"`
	}
	if r.code != http.StatusOK {
		t.Fatalf("accepted: %d %s", r.code, r.body)
	}
	r.json(&got)
	if got.URL != "https://board.test/items/7" || got.Origin != "https://board.test" || got.App != "app_board" || got.AppName != "Board" {
		t.Fatalf("body %s", r.body)
	}
	if r := w.send(p, http.MethodGet, path(a.ID, "https://evil.test/"), nil); r.code != http.StatusBadRequest ||
		r.problem()["code"] != "invalid_input" {
		t.Fatalf("refused: %d %s", r.code, r.body)
	}
	other := core.ApprovalID(ids.New(ids.PrefixApproval))
	if r := w.send(p, http.MethodGet, path(other, "https://board.test/items/7"), nil); r.code != http.StatusNotFound {
		t.Fatalf("an unknown approval: %d %s", r.code, r.body)
	}
	if r := w.do(http.MethodGet, path(a.ID, "https://board.test/items/7"), nil, "X-Fake-Unauthenticated", "1"); r.code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", r.code)
	}

	bare := newWorld(t)
	b, err := bare.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(), Descriptor: core.Descriptor{Workspace: bare.wsp,
		Principal: bare.principal(), Op: &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r := bare.send(bare.principal(), http.MethodGet, path(b.ID, "https://board.test/items/7"), nil); r.code != http.StatusInternalServerError {
		t.Fatalf("without the port: %d %s", r.code, r.body)
	}
}

// ownApprovals is the fake approval service with the real one's visibility: only the requester's chain sees an
// approval.
type ownApprovals struct{ approvals }

func (a ownApprovals) View(ctx context.Context, p core.Principal, id core.ApprovalID) (core.ApprovalView, error) {
	v, err := a.approvals.View(ctx, p, id)
	if err == nil && !v.Approval.Requester.Contains(p.ID) {
		return core.ApprovalView{}, kelso.New(problem.NotFound, "approval")
	}
	return v, err
}

// TestCheckApprovalReturnOthers: an approval that exists but that the caller may not view is not_found, even with a URL
// the app check would accept, and the app check never runs for it.
func TestCheckApprovalReturnOthers(t *testing.T) {
	calls := 0
	w := newWorld(t, func(c *httpapi.Config) {
		c.ReturnTo = returns{ok: "https://board.test/items/7", calls: &calls}
		c.Approvals = ownApprovals{c.Approvals.(approvals)}
	})
	owner := w.principal()
	a, err := w.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(), Descriptor: core.Descriptor{Workspace: w.wsp,
		Principal: owner, Op: &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write"}}})
	if err != nil {
		t.Fatal(err)
	}
	other := owner
	other.ID = core.PrincipalID(ids.New(ids.PrefixUser))
	other.Chain = core.Chain{IDs: []core.PrincipalID{other.ID}}
	path := "/v1/approvals/" + string(a.ID) + "/return?to=" + url.QueryEscape("https://board.test/items/7")
	if r := w.send(other, http.MethodGet, path, nil); r.code != http.StatusNotFound || r.problem()["code"] != "not_found" {
		t.Fatalf("another user's approval: %d %s", r.code, r.body)
	}
	if calls != 0 {
		t.Fatalf("the app check ran %d times for an approval the caller can't view", calls)
	}
	if r := w.send(owner, http.MethodGet, path, nil); r.code != http.StatusOK || calls != 1 {
		t.Fatalf("the requester: %d %s (calls %d)", r.code, r.body, calls)
	}
}

// TestCheckAppReturn (27 The add-account link): the check's answer for an app the caller connected; without the port
// the route answers internal.
func TestCheckAppReturn(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) { c.ReturnTo = returns{ok: "https://board.test/accounts"} })
	get := func(w *world, app, to string) resp {
		return w.send(w.principal(), http.MethodGet, "/v1/me/apps/"+app+"/return?to="+url.QueryEscape(to), nil)
	}
	r := get(w, "app_board", "https://board.test/accounts")
	var got map[string]string
	if r.code != http.StatusOK {
		t.Fatalf("accepted: %d %s", r.code, r.body)
	}
	r.json(&got)
	if got["url"] != "https://board.test/accounts" || got["origin"] != "https://board.test" || got["app_name"] != "Board" {
		t.Fatalf("body %s", r.body)
	}
	if r := get(w, "app_board", "https://evil.test/"); r.code != http.StatusBadRequest {
		t.Fatalf("another origin: %d %s", r.code, r.body)
	}
	if r := get(w, "app_other", "https://board.test/accounts"); r.code != http.StatusNotFound {
		t.Fatalf("an app not connected: %d %s", r.code, r.body)
	}
	if r := get(newWorld(t), "app_board", "https://board.test/accounts"); r.code != http.StatusInternalServerError {
		t.Fatalf("no port: %d %s", r.code, r.body)
	}
}
