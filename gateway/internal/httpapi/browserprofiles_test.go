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

type profileAdmin struct {
	httpapi.BrowserProfiles
	v       browsers.ProfileView
	made    browsers.Profile
	changes int
	ended   bool  // the person's last session, otherwise it runs
	clean   *bool // what the last start said
	freed   string
}

func (b *profileAdmin) Profiles(context.Context, core.Principal) ([]browsers.ProfileView, error) {
	return []browsers.ProfileView{b.v}, nil
}
func (b *profileAdmin) ProfileWorkers(context.Context, core.Principal) ([]browsers.ProfileWorker, error) {
	return []browsers.ProfileWorker{{ID: "brh_one", Name: "home", Scope: "personal"}}, nil
}
func (b *profileAdmin) GetProfile(_ context.Context, _ core.Principal, ref string) (browsers.ProfileView, error) {
	if ref != b.v.ID && ref != b.v.Label {
		return browsers.ProfileView{}, kelso.New(problem.NotFound, "profile")
	}
	return b.v, nil
}
func (b *profileAdmin) MakeProfile(_ context.Context, _ core.Principal, in browsers.Profile) (core.ConnectionID, error) {
	b.made = in
	b.changes++
	return core.ConnectionID(b.v.ID), nil
}
func (b *profileAdmin) UpdateProfile(ctx context.Context, _ core.Principal, ref string, in browsers.ProfileSettings) error {
	if in.Paused != nil && !*in.Paused && !core.SteppedUp(ctx) {
		return kelso.New(problem.StepUpRequired, "")
	}
	if ref != b.v.ID {
		return kelso.New(problem.NotFound, "profile")
	}
	if in.Label != nil {
		b.v.Label = *in.Label
	}
	b.changes++
	return nil
}
func (b *profileAdmin) DeleteProfile(context.Context, core.Principal, string) error {
	b.changes++
	return nil
}
func (b *profileAdmin) Uncertain(context.Context, core.Principal, string) ([]browsers.Uncertain, error) {
	return b.v.Uncertain, nil
}
func (b *profileAdmin) Free(_ context.Context, _ core.Principal, _ string, run string) error {
	b.changes++
	b.freed = run
	return nil
}

// Profile metadata is available to a person without a touch; agents cannot use the management routes even with admin scopes.
func TestBrowserProfileRoutesRequireAPerson(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "shop", Scope: "personal", CanManage: true, Hosts: []string{"*"}, Uncertain: []browsers.Uncertain{}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	person := w.principal(core.ScopeOpsRead)
	if r := w.send(person, "GET", "/v1/browser-profiles", nil); r.code != http.StatusOK {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	if r := w.send(person, "GET", "/v1/browser-profiles/shop", nil); r.code != http.StatusOK {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	agent := person
	agent.ID = core.PrincipalID(ids.New(ids.PrefixAgent))
	agent.Kind = ids.KindAgent
	agent.Chain = core.Chain{IDs: []core.PrincipalID{person.ID, agent.ID}}
	agent.Scopes = []string{core.ScopeAdminConnections, core.ScopeAdminPersonalConnections}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/v1/browser-profiles", nil}, {"GET", "/v1/browser-profiles/shop", nil},
		{"GET", "/v1/browser-profiles/shop/uncertain", nil},
		{"GET", "/v1/browser-profiles/shop/sign-in", nil},
		{"POST", "/v1/browser-profiles/shop/sign-in", map[string]any{}},
		{"POST", "/v1/browser-profiles/shop/sign-in/viewer", nil},
		{"POST", "/v1/browser-profiles/shop/sign-in/end", nil},
		{"POST", "/v1/browser-profiles", map[string]any{"label": "shop"}},
		{"POST", "/v1/browser-profiles/shop/settings", map[string]any{"paused": true}},
		{"DELETE", "/v1/browser-profiles/shop", nil},
		{"POST", "/v1/browser-profiles/shop/release", map[string]any{"run": "run_one", "accept_risk": true}},
	} {
		if r := w.send(agent, tc.method, tc.path, tc.body); r.code != http.StatusForbidden {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, r.code, r.body)
		}
	}
	if b.changes != 0 {
		t.Fatal("an agent changed a profile")
	}
}

// Creation and loosening use ordinary connection-management scopes and a touch; pausing needs none.
func TestBrowserProfileChangesUseConnectionScopeAndTouch(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "shop", Scope: "personal", CanManage: true, Hosts: []string{"*"}, Uncertain: []browsers.Uncertain{}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	p := w.principal(core.ScopeAdminPersonalConnections)
	if r := w.send(p, "POST", "/v1/browser-profiles", map[string]any{"label": "shop"}); r.code != http.StatusUnauthorized || b.changes != 0 {
		t.Fatalf("without touch: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", "/v1/browser-profiles", map[string]any{"label": "shop"}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusCreated || b.made.Label != "shop" || !b.made.Personal || b.made.Host != "" || b.made.Hosts != nil {
		t.Fatalf("defaults: %d %s, %+v", r.code, r.body, b.made)
	}
	if r := w.send(p, "POST", "/v1/browser-profiles/shop/settings", map[string]any{"paused": true}); r.code != http.StatusOK {
		t.Fatalf("pause: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", "/v1/browser-profiles/shop/settings", map[string]any{"paused": false}); r.code != http.StatusUnauthorized {
		t.Fatalf("resume without touch: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", "/v1/browser-profiles/shop/settings", map[string]any{"paused": false}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("resume: %d %s", r.code, r.body)
	}
	before := b.changes
	b.v.Scope = "shared"
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/browser-profiles", map[string]any{"label": "shared", "shared": true}},
		{"POST", "/v1/browser-profiles/shop/settings", map[string]any{"paused": true}},
		{"DELETE", "/v1/browser-profiles/shop", nil},
		{"POST", "/v1/browser-profiles/shop/release", map[string]any{"run": "run_one", "accept_risk": true}},
	} {
		if r := w.send(p, tc.method, tc.path, tc.body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || r.problem()["code"] != string(problem.InsufficientScope) {
			t.Errorf("shared with own-only scope: %d %s", r.code, r.body)
		}
	}
	if b.changes != before {
		t.Fatal("personal scope changed a shared profile")
	}
}

// A rename addressed by the old label must return the renamed resource, rather than committing and answering not found.
func TestBrowserProfileRenameReturnsTheSameProfile(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "shop", Scope: "personal", Hosts: []string{"*"}, Uncertain: []browsers.Uncertain{}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	r := w.send(w.principal(core.ScopeAdminPersonalConnections), "POST", "/v1/browser-profiles/shop/settings", map[string]any{"label": "store"})
	if r.code != http.StatusOK || b.v.Label != "store" {
		t.Fatalf("rename: %d %s", r.code, r.body)
	}
}

// Exceptional release review returns run information without turning it into ordinary private profile metadata.
func TestBrowserProfileReleaseReviewHasNoPersonalSettings(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "private-health", Scope: "personal", Hosts: []string{"private.example"}, Uncertain: []browsers.Uncertain{{Run: "run_one", Reason: "provider did not answer"}}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	p := w.principal(core.ScopeAdminConnections)
	for _, path := range []string{"/v1/browser-profiles/con_one/uncertain", "/v1/browser-profiles/con_one/release"} {
		method := "GET"
		var body any
		if strings.HasSuffix(path, "/release") {
			method = "POST"
			body = map[string]any{"run": "run_one", "accept_risk": true}
		}
		r := w.send(p, method, path, body, "Kelso-Step-Up", stepUpHeader())
		if r.code != http.StatusOK || strings.Contains(string(r.body), "private.example") || strings.Contains(string(r.body), "private-health") {
			t.Fatalf("review: %d %s", r.code, r.body)
		}
		if !strings.Contains(string(r.body), "run_one") {
			t.Fatal("review omitted the run")
		}
	}
}

func (b *profileAdmin) BeginSignIn(ctx context.Context, _ core.Principal, ref string, length time.Duration, clean *bool) (browsers.PersonSession, error) {
	if !core.SteppedUp(ctx) {
		return browsers.PersonSession{}, kelso.New(problem.StepUpRequired, "")
	}
	if b.clean = clean; ref != b.v.ID || b.ended && clean == nil || length != 20*time.Minute {
		return browsers.PersonSession{}, kelso.New(problem.InvalidInput, "session")
	}
	b.changes++
	return browsers.PersonSession{Profile: ref, Session: "brs_person", State: "waiting"}, nil
}
func (b *profileAdmin) SignInSession(context.Context, core.Principal, string) (browsers.PersonSession, error) {
	if b.ended {
		return browsers.PersonSession{Profile: b.v.ID, Session: "brs_person", State: "ended", Used: true}, nil
	}
	return browsers.PersonSession{Profile: b.v.ID, Session: "brs_person", State: "person", Used: true}, nil
}
func (b *profileAdmin) EndSignIn(context.Context, core.Principal, string) (browsers.PersonSession, error) {
	b.changes++
	return browsers.PersonSession{Profile: b.v.ID, Session: "brs_person", State: "ending"}, nil
}
func (b *profileAdmin) OpenSignInViewer(context.Context, core.Principal, string) (browsers.ViewerGrant, error) {
	b.changes++
	return browsers.ViewerGrant{Viewer: "brv_person", Address: "https://gateway.example/browser-view/brv_person#" + canary.New("viewer"), ExpiresAt: time.Now().Add(time.Minute)}, nil
}

// Only the destructive start needs a bound passkey; status, reopening and ending neither ask again nor claim a saved profile early.
func TestBrowserProfileSignInRoutesBindTheStartAndKeepSaveUnconfirmed(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "shop", Scope: "personal", CanManage: true}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	p := w.principal(core.ScopeAdminPersonalConnections)
	path := "/v1/browser-profiles/shop/sign-in"
	body := map[string]any{"length_s": 1200}
	if r := w.send(p, "POST", path, body); r.code != http.StatusUnauthorized || b.changes != 0 {
		t.Fatalf("start without touch: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", path, body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || b.changes != 1 {
		t.Fatalf("start: %d %s", r.code, r.body)
	}
	for _, tc := range []struct{ method, suffix string }{{"GET", ""}, {"POST", "/viewer"}, {"POST", "/end"}} {
		r := w.send(p, tc.method, path+tc.suffix, nil)
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.suffix, r.code, r.body)
		}
		if tc.suffix == "/end" && !strings.Contains(string(r.body), `"saved":false`) {
			t.Fatalf("unconfirmed save: %s", r.body)
		}
	}
}

// Whether a start says what happens to the sign-ins reaches the service as it is, which alone decides what silence means.
func TestBrowserProfileSignInOnAUsedProfileNeedsTheChoice(t *testing.T) {
	b := &profileAdmin{v: browsers.ProfileView{ID: "con_one", Label: "shop", Scope: "personal", WorkerStatus: "paused", CanManage: true}, ended: true}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Profiles = b })
	p := w.principal(core.ScopeAdminPersonalConnections)
	path := "/v1/browser-profiles/shop/sign-in"
	if r := w.send(p, "POST", path, map[string]any{"length_s": 1200}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusBadRequest || b.changes != 0 || b.clean != nil {
		t.Fatalf("without the choice: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", path, map[string]any{"length_s": 1200, "clean": true}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || b.changes != 1 || b.clean == nil || !*b.clean {
		t.Fatalf("with it: %d %s", r.code, r.body)
	}
	if r := w.send(p, "POST", path, map[string]any{"length_s": 1200, "clean": false}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || b.clean == nil || *b.clean {
		t.Fatalf("keeping: %d %s", r.code, r.body)
	}
	if r := w.send(p, "GET", path, nil); !strings.Contains(string(r.body), `"used":true`) {
		t.Fatalf("status: %s", r.body)
	}
	if r := w.send(p, "GET", "/v1/browser-profiles/shop", nil); !strings.Contains(string(r.body), `"worker_status":"paused"`) {
		t.Fatalf("profile: %s", r.body)
	}
}
