package app

import (
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Without a gateway, the steps print with a placeholder for its address: the same three steps as the admin's
// wizard, the service's pages, the commands, and what each error means.
func TestOAuthAppSetupPrintsTheWizardSteps(t *testing.T) {
	h := newHarness(t)
	h.tty = true
	r := h.run("oauth-app", "setup", "github")
	if r.code != 0 {
		t.Fatalf("setup: %d %s", r.code, r.err)
	}
	for _, want := range []string{
		"Set up sign-in with GitHub",
		"Step 1 of 3: Create the app at GitHub",
		"Step 2 of 3: Give the broker its client ID and secret",
		"Step 3 of 3: Sign in to test it",
		"Open: https://github.com/settings/applications/new",
		"https://GATEWAY/oauth/callback",
		"kelso-broker credential set --connection CONNECTION_ID --slot app --kind app --client-id CLIENT_ID",
		"kelso connections credential CONNECTION_ID --slot app --client-id CLIENT_ID",
		"kelso-broker oauth start --connection CONNECTION_ID --variant oauth_app",
		"kelso connections oauth CONNECTION_ID --variant oauth_app",
		"If something goes wrong:",
		"The redirect URL doesn't match (redirect_uri_mismatch; fix in step 1)",
		"The client ID or secret is wrong (oauth_client_rejected; fix in step 2)",
		"When it worked:",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	if strings.Index(r.out, "/oauth/callback") > strings.Index(r.out, "Step 2 of 3") {
		t.Errorf("the callback URL must come in step 1, before the app is created:\n%s", r.out)
	}
	if !strings.Contains(r.err, "not signed in") {
		t.Errorf("stderr lacks the placeholder note: %s", r.err)
	}
}

// Signed in, the callback URL is the gateway's configured origin (discovery's issuer), and a connection's id goes in
// the commands.
func TestOAuthAppSetupUsesTheGatewayAndTheConnection(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Issuer = "https://kelso.example.org"
	app := "Iv1.cli"
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "github", ConnectorMajor: 1, Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthUnknown, BrokerGroup: "default", AppClientId: &app}}
	r := h.run("oauth-app", "setup", "github", "--connection", "work", "--json")
	m := r.json(t)
	if r.code != 0 || m["callback_url"] != "https://kelso.example.org/oauth/callback" || m["connection"] != conID || m["app_client_id"] != app || m["variant"] != "oauth_app" {
		t.Fatalf("setup --connection: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.out, "kelso-broker credential set --connection "+conID+" --slot app") || strings.Contains(r.out, "CONNECTION_ID") {
		t.Errorf("the commands must name the connection:\n%s", r.out)
	}
	phases, _ := m["phases"].([]any)
	if len(phases) != 3 {
		t.Fatalf("phases: %v", m["phases"])
	}
	for i, want := range []string{"create", "app", "sign_in"} {
		if p, _ := phases[i].(map[string]any); p["phase"] != want {
			t.Errorf("phase %d is %v, want %s", i, p["phase"], want)
		}
	}

	// A gateway at a custom origin with a port: the callback keeps the port, exactly as Google must register it.
	h.g.Issuer = "https://kelso.example.org:8443"
	h.tty = true
	if r := h.run("oauth-app", "setup", "google"); r.code != 0 || !strings.Contains(r.out, "https://kelso.example.org:8443/oauth/callback\n") {
		t.Errorf("callback with a port:\n%s", r.out)
	}
	h.tty = false
	if m := h.run("oauth-app", "setup", "google", "--json").json(t); m["callback_url"] != "https://kelso.example.org:8443/oauth/callback" {
		t.Errorf("callback with a port: %v", m["callback_url"])
	}

	// Without an issuer, the gateway the CLI signed in to.
	h.g.Issuer = ""
	if m := h.run("oauth-app", "setup", "github", "--json").json(t); m["callback_url"] != h.g.URL()+"/oauth/callback" {
		t.Errorf("callback without an issuer: %v", m["callback_url"])
	}
	// A connection of another connector, or another major, is a usage error.
	if r := h.run("oauth-app", "setup", "slack", "--connection", "work"); r.code != 2 || !strings.Contains(r.err, "github connection") {
		t.Errorf("connector mismatch: %d %s", r.code, r.err)
	}
	if r := h.run("oauth-app", "setup", "github", "--connection", "work", "--major", "2"); r.code != 2 {
		t.Errorf("major mismatch: %d %s", r.code, r.err)
	}
}

// A service with several kinds of OAuth sign-in prints one, names the others; a connector without OAuth says so.
// A connection id the gateway answered goes into shell commands only in the gateway's id format.
func TestOAuthAppSetupRefusesAMalformedConnectionID(t *testing.T) {
	for _, id := range []string{"con_aaaa; rm -rf ~", "con_$(id)aaaaaaaaaaaaaaaaaaaa", "con_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		"con_aaaaaaaaaaaaaaaaaaaaaaaaa", "key_aaaaaaaaaaaaaaaaaaaaaaaaaa", ""} {
		h := newHarness(t)
		h.loginAdmin()
		h.g.Connections = []gen.Connection{{Id: id, Label: "work", Connector: "github", ConnectorMajor: 1, Status: gen.ConnectionStatusActive,
			Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthUnknown, BrokerGroup: "default"}}
		r := h.run("oauth-app", "setup", "github", "--connection", "work")
		if r.code == 0 || !strings.Contains(r.err, "malformed connection id") || (id != "" && strings.Contains(r.out, id)) {
			t.Errorf("%q: %d %s %s", id, r.code, r.out, r.err)
		}
	}
	if !connectionIDOK(conID) {
		t.Fatalf("%s is a connection id", conID)
	}
}

func TestOAuthAppSetupVariants(t *testing.T) {
	h := newHarness(t)
	m := h.run("oauth-app", "setup", "slack", "--json").json(t)
	if m["variant"] != "oauth_app" {
		t.Fatalf("default variant: %v", m["variant"])
	}
	others, _ := m["other_variants"].([]any)
	if len(others) != 2 {
		t.Fatalf("other variants: %v", m["other_variants"])
	}
	r := h.run("oauth-app", "setup", "slack", "--variant", "oauth_user_read", "--json")
	if m := r.json(t); r.code != 0 || m["variant"] != "oauth_user_read" || !strings.Contains(r.out, "User Token Scopes") {
		t.Fatalf("--variant: %d %s", r.code, r.out)
	}
	if r := h.run("oauth-app", "setup", "slack", "--variant", "token"); r.code != 2 || !strings.Contains(r.err, "oauth_app, oauth_user_read, oauth_user") {
		t.Errorf("a token variant: %d %s", r.code, r.err)
	}
	if r := h.run("oauth-app", "setup", "telegram"); r.code != 2 || !strings.Contains(r.err, "no OAuth sign-in") {
		t.Errorf("telegram: %d %s", r.code, r.err)
	}
	if r := h.run("oauth-app", "setup", "nosuch"); r.code != 2 {
		t.Errorf("unknown connector: %d %s", r.code, r.err)
	}
}

// Every OAuth variant of every connector prints every step of its guide, in order, and every troubleshooting entry.
func TestOAuthAppSetupCoversEveryGuide(t *testing.T) {
	h := newHarness(t)
	seen := map[string]bool{}
	for _, mf := range manifests.All() {
		if seen[mf.ID] {
			continue
		}
		seen[mf.ID] = true
		setups, err := manifests.OAuthSetups(mf.ID, mf.Major)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range setups {
			m := h.run("oauth-app", "setup", mf.ID, "--major", strconv.Itoa(mf.Major), "--variant", s.Guide.Variant, "--json").json(t)
			var n int
			for _, p := range m["phases"].([]any) {
				for _, st := range p.(map[string]any)["steps"].([]any) {
					if int(st.(map[string]any)["n"].(float64)) <= len(s.Guide.Steps) {
						n++
					}
				}
			}
			if n != len(s.Guide.Steps) {
				t.Errorf("%s %s: %d of %d steps printed", mf.ID, s.Guide.Variant, n, len(s.Guide.Steps))
			}
			if got := len(m["troubleshooting"].([]any)); got != len(s.Guide.Troubleshooting) || got == 0 {
				t.Errorf("%s %s: %d troubleshooting entries, guide has %d", mf.ID, s.Guide.Variant, got, len(s.Guide.Troubleshooting))
			}
		}
	}
}
