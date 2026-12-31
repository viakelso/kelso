package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// recordingApps records the step-up and the patch the handlers pass to the registry.
type recordingApps struct {
	*fakes.Apps
	stepUp *core.StepUp
	// shownErr is core.ShownMatches of the change's context against the line the fake step-up shows.
	shownErr error
	patch    core.AppPatch
	ifMatch  string
}

func (r *recordingApps) Register(ctx context.Context, p core.Principal, reg core.AppRegistration, su *core.StepUp) (core.App, error) {
	r.stepUp = su
	return r.Apps.Register(ctx, p, reg, su)
}

func (r *recordingApps) Change(ctx context.Context, p core.Principal, id core.AppID, patch core.AppPatch, ifMatch string, su *core.StepUp) (core.App, error) {
	r.stepUp, r.patch, r.ifMatch = su, patch, ifMatch
	// What the verified step-up showed reaches the registry, which compares it under its lock.
	r.shownErr = core.ShownMatches(ctx, []string{"shown"})
	if su != nil && r.shownErr == nil && core.ShownMatches(ctx, nil) == nil {
		r.shownErr = errors.New("the context holds no verified statement")
	}
	return r.Apps.Change(ctx, p, id, patch, ifMatch, su)
}

func appsWorld(t *testing.T, mod ...option) (*world, *recordingApps) {
	reg := &recordingApps{Apps: &fakes.Apps{}}
	w := newWorld(t, append(mod, func(c *httpapi.Config) { c.Apps = reg })...)
	w.authn.Shown = func([32]byte) []string { return []string{"shown"} }
	w.authn.StepUp = func(_ core.Principal, _ [32]byte, a core.StepUpAssertion) error {
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	return w, reg
}

func stepUpHeader() string {
	return authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: ids.New(ids.PrefixConfirmChallenge), CredentialID: []byte{1},
		AuthenticatorData: []byte{2}, ClientDataJSON: []byte{3}, Signature: []byte{4}})
}

func TestAppRoutes(t *testing.T) {
	w, reg := appsWorld(t)
	admin := w.principal(core.ScopeAdminApps)
	body := map[string]any{"name": "Board\u202e", "redirect_uris": []string{"https://board.test/cb"},
		"grants": []string{"authorization_code"}, "scopes": []string{"ops:read"}, "automation": "interactive",
		"jwks": map[string]any{"keys": []any{}}}

	// Registration needs admin:apps and a step-up bound to the request.
	if r := w.send(w.principal(core.ScopeEventsRead), http.MethodPost, "/v1/admin/apps", body); r.code != http.StatusForbidden {
		t.Fatalf("without admin:apps: %d %s", r.code, r.body)
	}
	if r := w.send(admin, http.MethodPost, "/v1/admin/apps", body); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.StepUpRequired) {
		t.Fatalf("without step-up: %d %s", r.code, r.body)
	}
	noAuto := map[string]any{}
	for k, v := range body {
		noAuto[k] = v
	}
	delete(noAuto, "automation")
	if r := w.send(admin, http.MethodPost, "/v1/admin/apps", noAuto, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusBadRequest {
		t.Fatalf("without automation: %d %s", r.code, r.body)
	}
	r := w.send(admin, http.MethodPost, "/v1/admin/apps", body, "Kelso-Step-Up", stepUpHeader())
	var app map[string]any
	if err := json.Unmarshal(r.body, &app); r.code != http.StatusCreated || err != nil || reg.stepUp == nil {
		t.Fatalf("register: %d %s", r.code, r.body)
	}
	if name := app["name"].(string); strings.ContainsRune(name, '\u202e') || app["automation"] != "interactive" {
		t.Fatalf("app %v", app)
	}
	id := app["id"].(string)

	// Get carries the ETag; a change without step-up passes none and the If-Match through.
	r = w.send(admin, http.MethodGet, "/v1/admin/apps/"+id, nil)
	if r.code != http.StatusOK || r.h.Get("ETag") == "" {
		t.Fatalf("get: %d %s %v", r.code, r.body, r.h)
	}
	r = w.send(admin, http.MethodPatch, "/v1/admin/apps/"+id, map[string]any{"mint_taint_floor": "high", "status": "active"},
		"If-Match", `"1"`)
	if r.code != http.StatusOK || reg.stepUp != nil || reg.ifMatch != `"1"` || reg.patch.MintTaintFloor == nil ||
		*reg.patch.MintTaintFloor != core.TaintHigh || reg.patch.Status == nil {
		t.Fatalf("narrowing change: %d %s %+v", r.code, r.body, reg.patch)
	}
	r = w.send(admin, http.MethodPatch, "/v1/admin/apps/"+id, map[string]any{"automation": "automated"},
		"Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK || reg.stepUp == nil || reg.shownErr != nil {
		t.Fatalf("change with step-up: %d %s %v", r.code, r.body, reg.shownErr)
	}
	if r := w.send(admin, http.MethodPatch, "/v1/admin/apps/"+id, map[string]any{"automation": "automated"},
		"Kelso-Step-Up", "!"); r.code == http.StatusOK {
		t.Fatalf("a malformed step-up passed: %d", r.code)
	}

	r = w.send(admin, http.MethodGet, "/v1/admin/apps", nil)
	var page struct {
		Items    []map[string]any `json:"items"`
		Complete bool             `json:"complete"`
	}
	if err := json.Unmarshal(r.body, &page); r.code != http.StatusOK || err != nil || len(page.Items) != 1 || !page.Complete {
		t.Fatalf("list: %d %s", r.code, r.body)
	}

	// The user's own list and revocation.
	user := w.principal(core.ScopeEventsRead)
	if err := reg.Consent(context.Background(), nil, w.wsp, core.UserID(w.user), core.AppID(id), core.ConsentChoice{
		Scopes: []string{"ops:read"}, Connections: []core.ConnectionID{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
	r = w.send(user, http.MethodGet, "/v1/me/apps", nil)
	var mine struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.body, &mine); r.code != http.StatusOK || err != nil || len(mine.Items) != 1 ||
		strings.ContainsRune(mine.Items[0]["name"].(string), '\u202e') {
		t.Fatalf("my apps: %d %s", r.code, r.body)
	}
	// One more connection or a rule widens the consent and takes a step-up; removing takes none.
	for _, path := range []string{"/connections/con_bbbbbbbbbbbbbbbbbbbbbbbbbb", "/rules/github"} {
		path = "/v1/me/apps/" + id + path
		if r := w.send(user, http.MethodPut, path, nil); r.code != http.StatusUnauthorized ||
			r.problem()["code"] != string(problem.StepUpRequired) {
			t.Fatalf("PUT %s without a step-up: %d %s", path, r.code, r.body)
		}
		r := w.send(user, http.MethodPut, path, nil, "Kelso-Step-Up", stepUpHeader())
		var got struct{ Connections, Rules []string }
		if err := json.Unmarshal(r.body, &got); r.code != http.StatusOK || err != nil || len(got.Connections)+len(got.Rules) != 2 {
			t.Fatalf("PUT %s: %d %s", path, r.code, r.body)
		}
		r = w.send(user, http.MethodDelete, path, nil)
		if err := json.Unmarshal(r.body, &got); r.code != http.StatusOK || err != nil || len(got.Connections)+len(got.Rules) != 1 {
			t.Fatalf("DELETE %s: %d %s", path, r.code, r.body)
		}
	}
	if r := w.send(user, http.MethodDelete, "/v1/me/apps/"+id, nil); r.code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	if r := w.send(admin, http.MethodDelete, "/v1/admin/apps/"+id, nil); r.code != http.StatusNoContent {
		t.Fatalf("disable: %d %s", r.code, r.body)
	}
	if r := w.send(admin, http.MethodGet, "/v1/admin/apps/app_x", nil); r.code != http.StatusBadRequest && r.code != http.StatusNotFound {
		t.Fatalf("malformed id: %d %s", r.code, r.body)
	}
}
