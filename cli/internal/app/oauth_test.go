package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

func oauthHarness(t *testing.T) *harness {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "slack", ConnectorMajor: 1, Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthUnknown, BrokerGroup: "default"}}
	return h
}

// connect plays the broker storing the account: the connection shows it, checked now.
func connect(g *fakegw.Gateway) {
	acct, now := "T0123 U0456", time.Now()
	g.Connections[0].AccountId, g.Connections[0].AccountLabel, g.Connections[0].HealthCheckedAt = &acct, &acct, &now
}

// The CLI starts the sign-in with a step-up, prints the service's address (the browser may be on another device: the
// answer goes to the gateway), and waits for the flow's outcome; fewer scopes than asked for is a warning.
func TestConnectionsOAuthWaitsForTheGatewaysAnswer(t *testing.T) {
	h := oauthHarness(t)
	h.g.OAuthPoll = func(n int) (string, string, string) {
		if n < 3 {
			return "", "", ""
		}
		connect(h.g)
		return "done", "connected", "scopes_missing"
	}
	r := h.run("connections", "oauth", "work", "--variant", "oauth_user_read", "--scopes", "channels:history,im:history")
	m := r.json(t)
	if r.code != 0 || m["result"] != "connected" || m["reason"] != "scopes_missing" || m["warning"] != true || m["account_label"] != "T0123 U0456" ||
		m["connection"] != conID || m["flow"] != "oaf_AAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("oauth: %d %s %s", r.code, r.out, r.err)
	}
	if len(h.g.OAuthBegins) != 1 || *h.g.OAuthBegins[0].Variant != "oauth_user_read" || strings.Join(*h.g.OAuthBegins[0].Scopes, " ") != "channels:history im:history" {
		t.Fatalf("begin: %+v", h.g.OAuthBegins)
	}
	for _, want := range []string{h.g.URL() + "/step-up/cch_", "Sign in at slack.com to connect work", "https://slack.com/oauth/v2/authorize?", "warning: Account connected, with fewer permissions than needed"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.err)
		}
	}
	for _, u := range r.opened {
		if strings.HasPrefix(u, "https://slack.com/") {
			t.Errorf("opened a browser without a terminal: %s", u)
		}
	}

	// On a terminal it opens the system browser, unless --no-browser.
	h.tty = true
	h.g.Connections[0].AccountId, h.g.Connections[0].HealthCheckedAt = nil, nil
	h.g.OAuthPoll = func(int) (string, string, string) { connect(h.g); return "done", "connected", "" }
	r = h.run("connections", "oauth", "work")
	if r.code != 0 || !containsPrefix(r.opened, "https://slack.com/oauth/v2/authorize?") {
		t.Fatalf("tty: %d %v %s", r.code, r.opened, r.err)
	}
	if strings.Contains(r.err, "warning:") {
		t.Errorf("a full grant warned: %s", r.err)
	}
	r = h.run("connections", "oauth", "work", "--no-browser")
	if r.code != 0 || containsPrefix(r.opened, "https://slack.com/") {
		t.Fatalf("--no-browser: %d %v", r.code, r.opened)
	}
	if h.g.OAuthBegins[1].Variant != nil || h.g.OAuthBegins[1].Scopes != nil {
		t.Errorf("no flags, no fields: %+v", h.g.OAuthBegins[1])
	}
}

// Before the address, the CLI says what the sign-in asks for and that kelso goes on limiting the connection: a sign-in
// asks for every right of its kind, on a read-only connection too.
func TestConnectionsOAuthSaysWhatItAsksFor(t *testing.T) {
	h := oauthHarness(t)
	h.g.OAuthPoll = func(int) (string, string, string) { connect(h.g); return "done", "connected", "" }
	limited := "kelso still limits this connection to its ceiling and your permission settings."
	for _, tc := range []struct {
		access      gen.CeilingAccess
		slot, query string
		want        string
	}{
		{"read_write", "", "scope=chat%3Awrite+im%3Ahistory", "The sign-in asks for: chat:write, im:history. Whatever it grants, " + limited},
		{"read", "", "user_scope=read%2Cwrite", "The sign-in asks for: read, write. Whatever it grants, kelso lets this connection only read"},
		{"read", "mcp", "scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive", "The sign-in asks for: drive. Whatever it grants, " + limited},
		{"", "", "scope=a%1B%5B2Jb", "The sign-in asks for: ab. Whatever it grants, " + limited},
		{"", "", "", "The sign-in names no permissions: the service decides what it grants. Whatever it grants, " + limited},
	} {
		h.g.Connections[0].StoredCeiling = nil
		if tc.access != "" {
			h.g.Connections[0].StoredCeiling = &gen.Ceiling{Access: tc.access, Ops: []string{"*"}, Raw: "deny", Mcp: "deny"}
		}
		h.g.AuthorizeURL = "https://slack.com/oauth/v2/authorize?" + tc.query
		args := []string{"connections", "oauth", "work"}
		if tc.slot != "" {
			args = append(args, "--slot", tc.slot)
		}
		r := h.run(args...)
		says, address := strings.Index(r.err, tc.want), strings.Index(r.err, "Sign in at slack.com")
		if r.code != 0 || says < 0 || address < says {
			t.Errorf("%s %s: %d, want %q before the address:\n%s", tc.access, tc.query, r.code, tc.want, r.err)
		}
	}
}

// --scopes read,write is Linear's one scope entry with a comma in it, however it is typed. What means no entry goes to
// the broker as typed, since its manifest can be newer, and its refusal then says what --scopes can be.
func TestConnectionsOAuthScopesWithAComma(t *testing.T) {
	h := oauthHarness(t)
	h.g.Connections[0].Connector = "linear"
	h.g.AuthorizeURL = "https://linear.app/oauth/authorize?scope=read%2Cwrite"
	h.g.OAuthPoll = func(int) (string, string, string) { connect(h.g); return "done", "connected", "" }
	for typed, want := range map[string]string{"read,write": "read,write", "write read": "read,write", "read": "read"} {
		h.g.OAuthBegins = nil
		r := h.run("connections", "oauth", "work", "--scopes", typed)
		if r.code != 0 || len(h.g.OAuthBegins) != 1 || !slices.Equal(*h.g.OAuthBegins[0].Scopes, []string{want}) {
			t.Errorf("%s: %d %+v %s", typed, r.code, h.g.OAuthBegins, r.err)
		}
	}

	h.g.OAuthRefusal = "request_mismatch"
	for _, tc := range []struct{ variant, typed, says, not string }{
		{"oauth_app", "write", "oauth_app: read or read,write", "oauth_app_read:"},
		{"oauth_app_read", "read,write", "oauth_app_read: only read", "oauth_app:"},
	} {
		h.g.OAuthBegins = nil
		r := h.run("connections", "oauth", "work", "--variant", tc.variant, "--scopes", tc.typed)
		if r.code != 2 || !strings.Contains(r.err, "exactly these scopes: "+tc.typed) || !strings.Contains(r.err, tc.says) || strings.Contains(r.err, tc.not) {
			t.Errorf("%s %s: %d %s", tc.variant, tc.typed, r.code, r.err)
		}
		if len(h.g.OAuthBegins) != 1 || strings.Join(*h.g.OAuthBegins[0].Scopes, ",") != tc.typed {
			t.Errorf("%s: the broker wasn't asked as typed: %+v", tc.typed, h.g.OAuthBegins)
		}
	}
	// The connector's MCP server has scopes of its own, which no manifest lists: its refusal isn't blamed on them.
	h.g.Connections[0].Connector = "notion"
	if r := h.run("connections", "oauth", "work", "--slot", "mcp", "--scopes", "write"); r.code != 4 || strings.Contains(r.err, "exactly these scopes") {
		t.Errorf("the MCP server's slot: %d %s", r.code, r.err)
	}
	h.g.Connections[0].Connector = "linear"
	// Another refusal, or one of scopes this CLI knows, isn't blamed on them.
	r := h.run("connections", "oauth", "work", "--scopes", "read,write")
	if r.code != 4 || strings.Contains(r.err, "exactly these scopes") {
		t.Errorf("known scopes: %d %s", r.code, r.err)
	}
	h.g.OAuthRefusal = "change_required"
	r = h.run("connections", "oauth", "work", "--scopes", "write")
	if r.code != 4 || strings.Contains(r.err, "exactly these scopes") {
		t.Errorf("another refusal: %d %s", r.code, r.err)
	}
}

// Before the address the CLI says which kind of sign-in runs and how it relates to the present one. Without --variant the
// broker decides, unless it doesn't know the present kind: then the CLI asks, or names the option without a terminal, and
// starts nothing before there is an answer.
func TestConnectionsOAuthKind(t *testing.T) {
	h := oauthHarness(t)
	h.g.Connections[0].Connector, h.g.AuthorizeURL = "linear", "https://linear.app/oauth/authorize?scope=read"
	h.g.Connections[0].Setup = &gen.ConnectorSetup{Variants: []gen.ConnectorSetupVariant{
		{Variant: "oauth_app", Kind: "oauth2", Title: "Read and write"}, {Variant: "oauth_app_read", Kind: "oauth2", Title: "Read only"},
		{Variant: "api_key", Kind: "header", Title: "A key"}}}
	h.g.OAuthPoll = func(int) (string, string, string) { connect(h.g); return "done", "connected", "" }
	slots := func(kind string, variant *string) *[]gen.CredentialSlotState {
		return &[]gen.CredentialSlotState{{Slot: "app", Kind: "app"}, {Slot: "default", Kind: kind, Variant: variant}}
	}
	read := "oauth_app_read"
	for _, tc := range []struct {
		name  string
		creds *[]gen.CredentialSlotState
		runs  string
		args  []string
		says  string
	}{
		{"first", nil, "oauth_app", nil, "Kind of sign-in: Read and write (oauth_app). Others, with --variant: oauth_app_read"},
		{"instead of a token", slots("token", nil), "oauth_app", nil, "Others, with --variant: oauth_app_read"},
		{"again", slots("oauth2", &read), read, nil, "Kind of sign-in: Read only (oauth_app_read), the one this connection has now"},
		{"another", slots("oauth2", &read), read, []string{"--variant", "oauth_app"}, "Kind of sign-in: Read and write (oauth_app). This changes the kind: until now it is Read only (oauth_app_read)"},
		{"asks for more", slots("oauth2", &read), "", nil, "It asks for more than was granted last time.\n"},
		{"not known, named", slots("oauth2", nil), "", []string{"--variant", "oauth_app"}, "Kind of sign-in: Read and write (oauth_app)\n"},
	} {
		h.g.Connections[0].Credentials, h.g.OAuthRuns, h.g.OAuthBegins = tc.creds, tc.runs, nil
		h.g.OAuthMore = tc.name == "asks for more"
		r := h.run(append([]string{"connections", "oauth", "work"}, tc.args...)...)
		says, address := strings.Index(r.err, tc.says), strings.Index(r.err, "Sign in at linear.app")
		if r.code != 0 || says < 0 || address < says {
			t.Errorf("%s: %d, want %q before the address:\n%s", tc.name, r.code, tc.says, r.err)
		}
		if strings.Contains(r.err, "more than was granted") != h.g.OAuthMore {
			t.Errorf("%s: what it asks for, compared with last time:\n%s", tc.name, r.err)
		}
		if len(h.g.OAuthBegins) != 1 || (h.g.OAuthBegins[0].Variant != nil) != (len(tc.args) > 0) {
			t.Errorf("%s: began %+v", tc.name, h.g.OAuthBegins)
		}
	}

	h.g.Connections[0].Credentials, h.g.OAuthRuns, h.g.OAuthBegins = slots("oauth2", nil), "", nil
	r := h.run("connections", "oauth", "work")
	if r.code != 2 || len(h.g.OAuthBegins) != 0 || !strings.Contains(r.err, "doesn't know which kind of sign-in work has now") ||
		!strings.Contains(r.err, "--variant oauth_app: ") || !strings.Contains(r.err, "--variant oauth_app_read: ") || strings.Contains(r.err, "api_key") {
		t.Fatalf("no terminal: %d %+v %s", r.code, h.g.OAuthBegins, r.err)
	}
	// The first kind may be the one with the most rights: Enter alone chooses nothing.
	if r = h.runTTYIn("\n\n", "connections", "oauth", "work"); r.code == 0 || len(h.g.OAuthBegins) != 0 ||
		strings.Count(r.err, "Which one do you want?") != 3 || strings.Contains(r.err, "enter: 1") {
		t.Fatalf("Enter alone: %d %+v %s", r.code, h.g.OAuthBegins, r.err)
	}
	r = h.runTTYIn("\n2\n", "connections", "oauth", "work")
	if r.code != 0 || len(h.g.OAuthBegins) != 1 || deref(h.g.OAuthBegins[0].Variant) != read {
		t.Fatalf("chosen: %d %+v %s", r.code, h.g.OAuthBegins, r.err)
	}
	h.g.OAuthBegins = nil
	if r = h.runTTYIn("", "connections", "oauth", "work"); r.code == 0 || len(h.g.OAuthBegins) != 0 {
		t.Fatalf("no answer: %d %+v", r.code, h.g.OAuthBegins)
	}
}

func containsPrefix(list []string, p string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// A sign-in that failed says why with the result page's text and code, and points at the guide that fixes it.
func TestConnectionsOAuthExplainsFailures(t *testing.T) {
	for _, tc := range []struct {
		result, reason string
		exit           int
		code, text     string
		hint           string
	}{
		{"denied", "redirect_uri_mismatch", 4, "redirect_uri_mismatch", "this gateway's callback URL is not one of the OAuth app's redirect URLs", "kelso oauth-app setup <connector> explains redirect_uri_mismatch"},
		{"denied", "", 4, "oauth_denied", "Sign-in not allowed", "run the command again"},
		{"refused", "oauth_client_rejected", 4, "oauth_client_rejected", "refused the OAuth app's client ID or secret", "kelso oauth-app setup"},
		{"refused", "account_pinned_elsewhere", 4, "account_pinned_elsewhere", "already connected on another connection", "kelso-broker connection set " + conID + " --allow-shared-account=true"},
		{"error", "broker_unavailable", 1, "broker_unavailable", "The broker that holds this connection is offline", "run the command again"},
		{"error", "<b>", 1, "<b>", "The gateway could not finish the sign-in.", "run the command again"},
	} {
		h := oauthHarness(t)
		h.g.OAuthPoll = func(int) (string, string, string) { return "done", tc.result, tc.reason }
		r := h.run("connections", "oauth", "work")
		e := r.errJSON(t)
		if r.code != tc.exit || e["code"] != tc.code || !strings.Contains(e["message"].(string), tc.text) || !strings.Contains(e["hint"].(string), tc.hint) {
			t.Errorf("%s %s: %d %v", tc.result, tc.reason, r.code, e)
		}
		if tc.result == "refused" && e["refusal"] != tc.reason {
			t.Errorf("refusal: %v", e)
		}
	}
}

// A broker that couldn't reach the service names the server from the flow's record, and points at its log without one.
func TestConnectionsOAuthUnreachableService(t *testing.T) {
	for detail, want := range map[string]string{
		"https://auth.fakes.test: connection refused": "could not reach https://auth.fakes.test: connection refused. ",
		"": "could not reach the service; its log names the server. ",
	} {
		h := oauthHarness(t)
		h.g.OAuthDetail = detail
		h.g.OAuthPoll = func(int) (string, string, string) { return "done", "refused", "endpoint_unreachable" }
		r := h.run("connections", "oauth", "work")
		if msg := r.errJSON(t)["message"].(string); r.code != 4 || !strings.Contains(msg, want) || strings.Contains(msg, "refused the account") {
			t.Errorf("%q: %d %s", detail, r.code, msg)
		}
	}
}

// In a workspace that an app manages nobody can enter the OAuth app, so the CLI points at the pool's host and at no setup.
func TestConnectionsOAuthWithoutTheHostsApp(t *testing.T) {
	h := oauthHarness(t)
	h.g.OAuthPoll = func(int) (string, string, string) { return "done", "refused", "host_oauth_app" }
	r := h.run("connections", "oauth", "work")
	if msg := r.errJSON(t)["message"].(string); r.code != 4 || !strings.Contains(msg, "Only the host can change that") ||
		strings.Contains(r.err, "oauth-app setup") || !strings.Contains(r.err, "tell the host of the broker pool that it is about slack;") {
		t.Errorf("%d %s", r.code, r.err)
	}
}

// When the flow's outcome isn't at the instance the CLI asks (the answer reached another one, or it restarted), the
// connection tells: a check newer than the one before the sign-in, with an account. An unanswered sign-in expires.
func TestConnectionsOAuthFallsBackToTheConnection(t *testing.T) {
	h := oauthHarness(t)
	h.g.OAuthPoll = func(int) (string, string, string) {
		connect(h.g) // the flow is asked once: after its not_found, only the connection
		return "not_found", "", ""
	}
	r := h.run("connections", "oauth", "work")
	if m := r.json(t); r.code != 0 || m["result"] != "connected" || m["account_label"] != "T0123 U0456" {
		t.Fatalf("fallback: %d %s %s", r.code, r.out, r.err)
	}

	if m := r.json(t); m["best_effort"] != true || !strings.Contains(r.err, "had no record of this sign-in") {
		t.Errorf("the fallback doesn't say it is one: %v %s", m, r.err)
	}

	// While the gateway answers for the flow, only the flow decides: a connected account checked meanwhile (Check now,
	// another sign-in) is not this sign-in's outcome.
	h = oauthHarness(t)
	connect(h.g)
	h.g.OAuthPoll = func(n int) (string, string, string) {
		if n == 1 {
			later := time.Now().Add(time.Second)
			h.g.Connections[0].HealthCheckedAt = &later // Check now
		}
		if n < 5 {
			return "", "", ""
		}
		return "done", "denied", "access_denied"
	}
	if r := h.run("connections", "oauth", "work"); r.code != 4 || r.errJSON(t)["code"] != "access_denied" {
		t.Fatalf("a check during a pending flow: %d %s %s", r.code, r.out, r.err)
	}

	// Without the flow, the same account only counts with a check newer than the sign-in's start.
	h = oauthHarness(t)
	connect(h.g)
	old := time.Now().Add(-time.Hour)
	h.g.Connections[0].HealthCheckedAt = &old
	h.g.OAuthPoll = func(n int) (string, string, string) {
		if n == 1 {
			now := time.Now().Add(time.Second)
			h.g.Connections[0].HealthCheckedAt = &now
		}
		return "not_found", "", ""
	}
	if m := h.run("connections", "oauth", "work").json(t); m["result"] != "connected" || m["best_effort"] != true {
		t.Fatalf("same account, newer check: %v", m)
	}

	h = oauthHarness(t)
	h.g.OAuthPoll = func(int) (string, string, string) { return "expired", "", "" }
	r = h.run("connections", "oauth", "work")
	if e := r.errJSON(t); r.code != 1 || e["code"] != "oauth_state_unknown" || !strings.Contains(e["message"].(string), "expired") {
		t.Fatalf("expired: %d %v", r.code, e)
	}
}

// The fallback compares the gateway's checks with the sign-in's start on this host's clock: with the gateway's clock
// ahead, the check from before the sign-in is later than the start, and only a newer check than that one counts.
func TestSignedInSinceGatewayClockAhead(t *testing.T) {
	acct, other := "T0123 U0456", "T0123 U0789"
	begun := time.Now()
	checked := begun.Add(time.Hour) // the gateway's clock runs an hour ahead
	before := &api.Connection{AccountId: &acct, HealthCheckedAt: &checked}
	at := func(id *string, ts *time.Time) *api.Connection {
		return &api.Connection{AccountId: id, HealthCheckedAt: ts}
	}
	newer := checked.Add(time.Second)
	for _, tc := range []struct {
		name string
		c    *api.Connection
		want bool
	}{
		{"the check from before, unchanged", at(&acct, &checked), false},
		{"a newer check", at(&acct, &newer), true},
		{"another account", at(&other, &checked), true},
		{"no account", at(nil, &newer), false},
	} {
		if got := signedInSince(before, tc.c, begun); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// Without a check before, the sign-in's start is the bound.
	early, late := begun.Add(-time.Second), begun.Add(time.Second)
	if signedInSince(at(&acct, nil), at(&acct, &early), begun) || !signedInSince(at(&acct, nil), at(&acct, &late), begun) {
		t.Error("without a check before, the bound is the sign-in's start")
	}
}

// The sign-in widens access, so it needs the top level and a step-up; an address that isn't https is never opened.
func TestConnectionsOAuthRules(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.g.Connections = oauthHarness(t).g.Connections
	r := h.run("connections", "oauth", conID)
	if r.code != 4 || r.errJSON(t)["code"] != "insufficient_scope" || len(h.g.OAuthBegins) != 0 {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}

	h = oauthHarness(t)
	h.tty = true
	h.g.AuthorizeURL = "http://auth.fakes.test/authorize?state=x"
	r = h.run("connections", "oauth", "work")
	if r.code != 6 || containsPrefix(r.opened, "http://auth.fakes.test") {
		t.Fatalf("http address: %d %v %s", r.code, r.opened, r.err)
	}
	begun := len(h.g.OAuthBegins)
	if r := h.run("connections", "oauth", "con_x;rm"); r.code != 4 || len(h.g.OAuthBegins) != begun {
		t.Fatalf("malformed id: %d %s", r.code, r.err)
	}
	// A sign-in page on another host than the connector's manifest names is refused: a compromised gateway's phishing.
	h.g.AuthorizeURL = "https://slack.com.evil.example/oauth/v2/authorize?state=x"
	r = h.run("connections", "oauth", "work")
	if r.code != 4 || !strings.Contains(r.err, "is on slack.com.evil.example, not the slack sign-in page") || containsPrefix(r.opened, "https://slack.com.evil") || strings.Contains(r.err, "state=x") {
		t.Fatalf("another host: %d %v %s", r.code, r.opened, r.err)
	}
	// A connector this CLI doesn't know: printed with a warning, never opened by itself.
	h.g.AuthorizeURL = "https://auth.newservice.example/authorize?state=x"
	h.g.Connections[0].Connector = "newservice"
	h.g.OAuthPoll = func(int) (string, string, string) { return "done", "connected", "" }
	r = h.run("connections", "oauth", "work")
	if r.code != 0 || containsPrefix(r.opened, "https://auth.newservice.example") || !strings.Contains(r.err, "can't check that auth.newservice.example") {
		t.Fatalf("unknown connector: %d %v %s", r.code, r.opened, r.err)
	}
	if r := h.run("connections", "oauth"); r.code != 2 {
		t.Fatalf("no connection: %d", r.code)
	}
}

// The wait outlives a gateway restart or a busy gateway; an answer that ends the session or refuses ends it.
func TestOAuthWaitRetriesOnlyTransientErrors(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{dial, true},
		{fmt.Errorf("get flow: %w", dial), true},
		{io.ErrUnexpectedEOF, true},
		{&kelso.Problem{Status: 503, Code: "transient"}, true},
		{&kelso.Problem{Status: 502, Code: "upstream_error"}, true},
		{&kelso.Problem{Status: 429, Code: "rate_limited"}, true},
		{&kelso.Problem{Status: 401, Code: "unauthenticated"}, false},
		{&kelso.Problem{Status: 403, Code: "insufficient_scope"}, false},
		{errors.New("invalid_grant"), false},
		{&kelso.Problem{Status: 500, Code: "internal"}, false},
		// The HTTP client wraps every transport failure in a *url.Error (itself a net.Error): only a network cause
		// is retried, not a revoked session, an untrusted certificate or a key store that can't sign.
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: dial}, true},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: io.EOF}, true},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: context.DeadlineExceeded}, true},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: kelso.ErrSignedOut}, false},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: &kelso.OAuthError{Code: "invalid_grant"}}, false},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: x509.UnknownAuthorityError{}}, false},
		{&url.Error{Op: "Get", URL: "https://gw.example/v1/x", Err: errors.New("keychain: item not found")}, false},
		{context.Canceled, false},
	} {
		if got := transient(tc.err); got != tc.want {
			t.Errorf("transient(%v) = %v", tc.err, got)
		}
	}
}

// --slot signs in to a vendor MCP server's own slot. The sign-in page is checked against the hosts the
// manifest gives that server (its URL and the slot's fence): one there opens the browser; another is only warned
// about, since the server names its authorization server itself.
func TestConnectionsOAuthMCPSlot(t *testing.T) {
	h := oauthHarness(t)
	h.g.Connections[0].Connector, h.g.Connections[0].Label = "notion", "notion"
	h.g.OAuthPoll = func(int) (string, string, string) { connect(h.g); return "done", "connected", "" }
	h.tty = true
	h.g.AuthorizeURL = "https://mcp.notion.com/authorize?client_id=c1&state=s"
	r := h.run("connections", "oauth", "notion", "--slot", "mcp")
	if r.code != 0 || len(h.g.OAuthBegins) != 1 || h.g.OAuthBegins[0].Slot == nil || *h.g.OAuthBegins[0].Slot != "mcp" {
		t.Fatalf("mcp sign-in: %d %+v %s", r.code, h.g.OAuthBegins, r.err)
	}
	if !containsPrefix(r.opened, "https://mcp.notion.com/authorize?") || strings.Contains(r.err, "warning:") {
		t.Fatalf("opened %v: %s", r.opened, r.err)
	}
	h.g.Connections[0].AccountId, h.g.Connections[0].HealthCheckedAt = nil, nil
	h.g.AuthorizeURL = "https://login.example.org/authorize?client_id=c1&state=s"
	r = h.run("connections", "oauth", "notion", "--slot", "mcp")
	if r.code != 0 || containsPrefix(r.opened, "https://login.example.org/") ||
		!strings.Contains(r.err, "warning: the MCP server's sign-in page is on login.example.org") {
		t.Fatalf("unlisted host: %d %v %s", r.code, r.opened, r.err)
	}
}

// A slot other than the connector's MCP server's own signs in with the connector's own variants, so the sign-in page
// is checked against their authorize hosts as for the default slot: another host is refused, not waved through.
func TestConnectionsOAuthOtherSlotChecksTheHost(t *testing.T) {
	h := oauthHarness(t)
	h.tty = true
	h.g.AuthorizeURL = "https://slack.example.org/oauth/v2/authorize?client_id=c1&state=s"
	r := h.run("connections", "oauth", "work", "--slot", "other")
	if r.code == 0 || !strings.Contains(r.err, "not the slack sign-in page") || containsPrefix(r.opened, "https://slack.example.org/") {
		t.Fatalf("other slot, other host: %d %v %s", r.code, r.opened, r.err)
	}
}

// An MCP server on the connection's own credential with a sign-in slot of its own (Jira
// 1.9.0's mcp fence) signs in like a server whose slot is its own: the page on the host its fence names opens.
func TestConnectionsOAuthMCPSignInSlot(t *testing.T) {
	hosts, known, mcp := authorizeHosts("atlassian", 1, "mcp")
	if !known || !mcp || !slices.Contains(hosts, "auth.atlassian.com") || !slices.Contains(hosts, "mcp.atlassian.com") {
		t.Fatalf("atlassian's mcp slot: %v %v %v", hosts, known, mcp)
	}
	if _, _, mcp := authorizeHosts("github", 1, "mcp"); mcp {
		t.Fatal("github has no MCP sign-in slot")
	}
	// The slot is the manifest's (manifest.MCPSignInSlot), whatever it is called: Notion's server has its own.
	if hosts, _, mcp := authorizeHosts("notion", 1, "mcp"); !mcp || !slices.Contains(hosts, "mcp.notion.com") {
		t.Fatalf("notion's own slot: %v %v", hosts, mcp)
	}
	for _, s := range []string{"", "default", "oauth"} {
		if _, _, mcp := authorizeHosts("jira", 1, s); mcp {
			t.Fatalf("jira slot %q read as the MCP server's sign-in", s)
		}
	}
}

// The server of the account is printed too when the service gave the account no name.
func TestConnectionsOAuthNamesTheServerWithoutALabel(t *testing.T) {
	h := oauthHarness(t)
	h.g.OAuthPoll = func(int) (string, string, string) {
		connect(h.g)
		server := "git.example.org"
		h.g.Connections[0].AccountLabel, h.g.Connections[0].AccountHost = nil, &server
		return "done", "connected", ""
	}
	r := h.run("connections", "oauth", "work")
	if m := r.json(t); r.code != 0 || m["result"] != "connected" || m["account_host"] != "git.example.org" || m["account_label"] != nil {
		t.Fatalf("%d %s%s", r.code, r.out, r.err)
	}
}
