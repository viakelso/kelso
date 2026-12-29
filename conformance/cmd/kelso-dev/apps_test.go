//go:build kelso_e2e

package main

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// TestDevStackAppSettings: an app of the apps file registers with signed approval decisions, its decision age and
// the scopes they open, as the admin API registers one, and the user's consent grants those scopes. The registry
// checks every setting as it checks the admin API's: what it refuses there it refuses here, with its own words.
func TestDevStackAppSettings(t *testing.T) {
	app, err := appclient.New("https://placeholder", redirectURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"ops:read", "approvals:read", "approvals:decide", "approvals:read_all"}
	s := startStack(t, []stack.AppSpec{{Name: "Approver (test)", RedirectURIs: []string{redirectURI}, JWKS: app.JWKS(),
		Scopes: scopes, Grants: []string{"authorization_code", "refresh_token"}, Level: "standard", Automation: "interactive",
		SignedApprovalDecisions: true, ApprovalMaxAge: 120}})

	var info stack.Info
	if ctl(t, s, "GET", "/status", nil, &info) != http.StatusOK {
		t.Fatal("status")
	}
	if len(info.Apps) != 1 || !info.Apps[0].SignedApprovalDecisions || info.Apps[0].ApprovalMaxAge != 120 {
		t.Fatalf("info apps %+v", info.Apps)
	}
	r, err := s.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/admin/apps/{app}",
		Params: map[string]string{"app": info.Apps[0].ClientID}})
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		Scopes                  []string `json:"scopes"`
		Grants                  []string `json:"grants"`
		SignedApprovalDecisions bool     `json:"signed_approval_decisions"`
		ApprovalMaxAge          int      `json:"approval_max_age"`
	}
	if err := r.Decode(&reg); err != nil {
		t.Fatal(err)
	}
	if !reg.SignedApprovalDecisions || reg.ApprovalMaxAge != 120 || !slices.Contains(reg.Scopes, "approvals:read_all") ||
		!slices.Equal(reg.Grants, []string{"authorization_code", "refresh_token"}) {
		t.Fatalf("registered %s", r.Body)
	}

	app.Issuer, app.ClientID = s.Origin, info.Apps[0].ClientID
	app.HTTP = stack.NewHTTPClient(s.CA.Pool, nil, nil)
	f := app.Authorize(strings.Join(scopes, " "))
	var consent struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if ctl(t, s, "POST", "/consent", map[string]any{"authorize_url": f.URL}, &consent) != http.StatusOK {
		t.Fatal("consent")
	}
	cb, err := url.Parse(consent.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Exchange(context.Background(), f, cb.Query()); err != nil {
		t.Fatalf("exchange with approvals:decide and approvals:read_all: %v", err)
	}

	// The registry's own refusals.
	base := stack.AppSpec{Name: "Refused (test)", RedirectURIs: []string{redirectURI}, JWKS: app.JWKS(),
		Scopes: []string{"ops:read"}, Automation: "interactive"}
	for _, c := range []struct {
		edit func(*stack.AppSpec)
		want string
	}{
		{func(a *stack.AppSpec) { a.Scopes = []string{"approvals:decide"} }, "approvals:decide needs signed_approval_decisions on"},
		{func(a *stack.AppSpec) { a.SignedApprovalDecisions, a.Scopes = true, []string{"approvals:read_all"} }, "approvals:read_all needs"},
		{func(a *stack.AppSpec) { a.SignedApprovalDecisions, a.ApprovalMaxAge = true, -5 }, "approval_max_age"},
		{func(a *stack.AppSpec) { a.Level = "elevated" }, "level: an app's ceiling is standard"},
		{func(a *stack.AppSpec) { a.JWKSURL = "https://localhost:4901/jwks.json" }, "exactly one of jwks and jwks_url"},
		{func(a *stack.AppSpec) { a.JWKS, a.JWKSURL = nil, "https://localhost:4901/jwks.json" }, "jwks_url: no usable key set"},
		{func(a *stack.AppSpec) { a.Name = "" }, "name: 1–64 printable characters"},
	} {
		a := base
		c.edit(&a)
		if _, err := s.RegisterApp(context.Background(), a); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", a, err, c.want)
		}
	}
}
