package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// healthGateway answers the health view's two operations from a fixed list; every other operation is the fake
// gateway's own.
type healthGateway struct {
	gen.StrictServerInterface
	items []gen.ConnectionHealthReport
}

func (g healthGateway) ListConnectionHealth(context.Context, gen.ListConnectionHealthRequestObject) (gen.ListConnectionHealthResponseObject, error) {
	return gen.ListConnectionHealth200JSONResponse{Items: g.items, GeneratedAt: time.Now()}, nil
}

func (g healthGateway) GetConnectionHealth(_ context.Context, req gen.GetConnectionHealthRequestObject) (gen.GetConnectionHealthResponseObject, error) {
	for _, h := range g.items {
		if h.Connection == req.Connection || h.Label == req.Connection {
			return gen.GetConnectionHealth200JSONResponse(h), nil
		}
	}
	return gen.GetConnectionHealthdefaultApplicationProblemPlusJSONResponse{StatusCode: 404,
		Body: gen.Problem{Type: "https://viakelso.com/errors/not_found", Title: "Not found", Status: 404, Code: "not_found"}}, nil
}

// TestConnectionsStatus: the list shows each connection's state and its most urgent fix; one connection shows
// every part of its report and each issue with the command that fixes it; --json is the report itself; an escape
// sequence in a label never reaches the terminal.
func TestConnectionsStatus(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	at := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	cmd, detail, op := "kelso connections credential work --rotate", "auth_invalid", "github.issue.get@1"
	acct := "octo\x1b[31mcat"
	mine, all := 39, 79
	failing := gen.ConnectionHealthReport{Connection: conID, Label: "work", Connector: "github", Status: gen.ConnectionStatusActive,
		State: gen.ConnectionHealthReportStateFailing,
		Probe: gen.ConnectionHealthProbe{Health: gen.ConnectionHealthProbeHealthOk, CheckedAt: &at},
		Credential: gen.ConnectionHealthCredential{State: gen.ConnectionHealthCredentialStateRejected,
			Source: gen.ConnectionHealthCredentialSourcePasted, AccountLabel: &acct},
		Broker: gen.ConnectionHealthBroker{Online: true},
		Calls: gen.ConnectionHealthCalls{LastOkAt: &at, LastError: &gen.ConnectionCallError{At: at.Add(time.Hour),
			Code: "upstream_error", Detail: &detail, Op: &op}},
		Issues: []gen.ConnectionHealthIssue{{Code: gen.ConnectionHealthIssueCodeCredentialRejected, Severity: gen.Error,
			Summary: "The service refused the credential.",
			Fix:     gen.ConnectionHealthFix{Action: gen.ConnectionHealthFixActionRepaste, Label: "Paste a new credential", Command: &cmd}}}}
	ok := gen.ConnectionHealthReport{Connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", Label: "chat", Connector: "slack",
		Status: gen.ConnectionStatusActive, State: gen.ConnectionHealthReportStateOk,
		Probe:      gen.ConnectionHealthProbe{Health: gen.ConnectionHealthProbeHealthOk},
		Credential: gen.ConnectionHealthCredential{State: gen.ConnectionHealthCredentialStateOk, Source: gen.ConnectionHealthCredentialSourceOauth},
		Broker:     gen.ConnectionHealthBroker{Online: true}, Issues: []gen.ConnectionHealthIssue{},
		Usage: &[]gen.ConnectionHealthUsage{{Server: "docs", Limit: 100, Used: &mine, UsedByAll: &all, ResetsAt: at,
			Callers: []gen.ConnectionHealthCaller{{Consumer: "programs", Used: 39}}}, {Server: "files", Limit: 50, ResetsAt: at}}}
	why := "this kelso-broker is too old\x1b[2J"
	refused := gen.ConnectionHealthReport{Connection: "con_dddddddddddddddddddddddddd", Label: "wiki", Connector: "notion",
		Status: gen.ConnectionStatusActive, State: gen.ConnectionHealthReportStateFailing,
		Probe:      gen.ConnectionHealthProbe{Health: gen.ConnectionHealthProbeHealthOk},
		Credential: gen.ConnectionHealthCredential{State: gen.ConnectionHealthCredentialStateOk, Source: gen.ConnectionHealthCredentialSourceOauth},
		Broker:     gen.ConnectionHealthBroker{Refused: &why}, Issues: []gen.ConnectionHealthIssue{}}
	reauth, help := "kelso connections oauth mail", "While the app's publishing status is Testing, Google ends every sign-in 7 days after it began.\x1b[2J"
	expired := gen.ConnectionHealthReport{Connection: "con_cccccccccccccccccccccccccc", Label: "mail", Connector: "google",
		Status: gen.ConnectionStatusActive, State: gen.ConnectionHealthReportStateFailing,
		Probe:      gen.ConnectionHealthProbe{Health: gen.ConnectionHealthProbeHealthFailing, CheckedAt: &at},
		Credential: gen.ConnectionHealthCredential{State: gen.ConnectionHealthCredentialStateRejected, Source: gen.ConnectionHealthCredentialSourceOauth},
		Broker:     gen.ConnectionHealthBroker{Online: true},
		Issues: []gen.ConnectionHealthIssue{{Code: gen.ConnectionHealthIssueCodeSignInExpired, Severity: gen.Error,
			Summary: "The service no longer renews this connection's sign-in.", Help: &help,
			Fix: gen.ConnectionHealthFix{Action: gen.ConnectionHealthFixActionReauth, Label: "Sign in to the service again", Command: &reauth}}}}
	h.g.StrictServerInterface = healthGateway{items: []gen.ConnectionHealthReport{failing, ok, expired, refused}}

	h.tty = true
	r := h.run("connections", "status")
	if r.code != 0 {
		t.Fatalf("list: %d %s", r.code, r.err)
	}
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if len(lines) != 5 || !strings.Contains(lines[1], "work") || !strings.Contains(lines[1], "failing") ||
		!strings.Contains(lines[1], cmd) || !strings.Contains(lines[2], "chat") || !strings.Contains(lines[2], "ok") {
		t.Fatalf("list:\n%s", r.out)
	}

	r = h.run("connections", "status", "work")
	for _, want := range []string{"work (github, " + conID + "): failing", "credential   rejected, set by pasted",
		"last error", "auth_invalid · github.issue.get@1", "[error] credential_rejected", "run: " + cmd} {
		if r.code != 0 || !strings.Contains(r.out, want) {
			t.Fatalf("show lacks %q: %d\n%s%s", want, r.code, r.out, r.err)
		}
	}
	if strings.Contains(r.out, "\x1b") {
		t.Fatalf("an escape reached the terminal:\n%q", r.out)
	}
	// A Google sign-in that is no longer renewed says why, from the setup guide, and how to sign in again.
	r = h.run("connections", "status", "mail")
	for _, want := range []string{"[error] sign_in_expired", "why: While the app's publishing status is Testing", "run: " + reauth} {
		if r.code != 0 || !strings.Contains(r.out, want) {
			t.Fatalf("show lacks %q: %d\n%s%s", want, r.code, r.out, r.err)
		}
	}
	if strings.Contains(r.out, "\x1b") {
		t.Fatalf("an escape in the help reached the terminal:\n%q", r.out)
	}
	// A broker the gateway refuses says why.
	r = h.run("connections", "status", "wiki")
	if r.code != 0 || !strings.Contains(r.out, "refused: this kelso-broker is too old") || strings.Contains(r.out, "\x1b") {
		t.Fatalf("show: %d\n%q%s", r.code, r.out, r.err)
	}
	r = h.run("connections", "status", "chat")
	if !strings.Contains(r.out, "docs: about 39 calls today by this connection, about 79 by all to this service; the limit is 100 until") ||
		!strings.Contains(r.out, "files: kelso has counted no calls today by this connection; the limit is 50") || !strings.Contains(r.out, "programs 39") {
		t.Fatalf("no daily limit:\n%s", r.out)
	}
	h.tty = false

	r = h.run("connections", "status", "chat")
	if m := r.json(t); r.code != 0 || m["state"] != "ok" || m["label"] != "chat" {
		t.Fatalf("--json: %d %s", r.code, r.out)
	}
	if r := h.run("connections", "status", "nope"); r.code != 3 {
		t.Fatalf("unknown connection: exit %d %s", r.code, r.err)
	}
}
