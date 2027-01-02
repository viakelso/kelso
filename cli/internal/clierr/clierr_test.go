package clierr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	kelso "viakelso.com/kelso/sdk/go"
)

// Exit codes per 13 Errors.
func TestExitCodesFollowTheRegistry(t *testing.T) {
	for code, exit := range map[string]int{
		"invalid_input": 2, "cursor_invalid": 2,
		"not_found":       3,
		"unauthenticated": 4, "invalid_dpop": 4, "insufficient_scope": 4, "policy_denied": 4, "floor_denied": 4,
		"broker_refused": 4, "step_up_required": 4,
		"unknown_outcome": 6,
		"rate_limited":    7, "broker_unavailable": 7, "transient": 7, "too_many_pending": 7,
		"conflict": 1, "upstream_error": 1, "internal": 1, "not_a_registered_code": 1,
	} {
		if got := From(&kelso.Problem{Code: code}).Exit; got != exit {
			t.Errorf("%s: exit %d, want %d", code, got, exit)
		}
	}
	for _, c := range problem.Codes() {
		info, _ := problem.Lookup(c)
		if From(&kelso.Problem{Code: string(c)}).Exit != info.ExitCode {
			t.Errorf("%s drifted from the registry", c)
		}
	}
	if ExitApprovalPending != 5 {
		t.Fatal("approval pending must be 5")
	}
}

func TestLocalErrors(t *testing.T) {
	for err, want := range map[error]string{
		&argv.UsageError{Msg: "x"}:                             "usage",
		fmt.Errorf("w: %w", kelso.ErrSignedOut):                "unauthenticated",
		fmt.Errorf("w: %w", kelso.ErrSessionEnded):             "session_ended",
		kelso.ErrDeviceDenied:                                  "access_denied",
		&kelso.OAuthError{Code: "invalid_grant"}:               "invalid_grant",
		context.DeadlineExceeded:                               "timeout",
		errors.New("boom"):                                     "internal",
		fmt.Errorf("x: %w", &kelso.Problem{Code: "not_found"}): "not_found",
	} {
		if got := From(err).Code; got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

func TestMask(t *testing.T) {
	in := "token kelso_rt_abc_DEF123 and eyJhbGciOi.eyJzdWIiOi.c2ln and at-secret-value"
	out := Mask(in, "at-secret-value")
	if strings.Contains(out, "DEF123") || strings.Contains(out, "eyJzdWIiOi") || strings.Contains(out, "at-secret-value") || strings.Count(out, "***") != 3 {
		t.Fatalf("%s", out)
	}
}

func TestScopeHints(t *testing.T) {
	for scope, want := range map[string]string{
		"admin:audit": "kelso login --admin --audit", "admin:policy": "kelso login --admin", "approvals:decide": "kelso login --admin",
		"ops:write": "",
	} {
		e := FromProblem(&kelso.Problem{Code: "insufficient_scope", Detail: scope, Status: 403})
		if (want == "" && e.Hint != "") || !strings.Contains(e.Hint, want) {
			t.Errorf("%s: hint %q", scope, e.Hint)
		}
	}
}

// A poll budget refusal names the looser latency that fits (fit_cap_s) and, for a shared budget, where the other
// watches are.
func TestPollBudgetHints(t *testing.T) {
	fit := 71
	e := FromProblem(&kelso.Problem{Code: "limit_exceeded", Detail: "poll_budget_shared", Status: 409, FitCapS: &fit})
	if !strings.Contains(e.Hint, "--max-latency 71") || !strings.Contains(e.Hint, "share one poll budget") ||
		e.FitCapS == nil || *e.FitCapS != 71 {
		t.Errorf("shared: %+v", e)
	}
	e = FromProblem(&kelso.Problem{Code: "limit_exceeded", Detail: "poll_budget", Status: 409})
	if strings.Contains(e.Hint, "--max-latency") || !strings.Contains(e.Hint, "the connection's watches") {
		t.Errorf("own, nothing fits: %q", e.Hint)
	}
	if e := FromProblem(&kelso.Problem{Code: "limit_exceeded", Detail: "sources", Status: 409}); strings.Contains(e.Hint, "latency") {
		t.Errorf("another limit: %q", e.Hint)
	}
}

// A refusal at a limit a workspace setting holds names the setting, its value and the command that raises it.
func TestLimitSettingHint(t *testing.T) {
	n := 500
	e := FromProblem(&kelso.Problem{Code: "limit_exceeded", Detail: "watches", Status: 429, Setting: "watches_per_principal", Limit: &n})
	if !strings.Contains(e.Hint, "watches_per_principal (now 500)") || !strings.Contains(e.Hint, "kelso workspace set --watches-per-principal") ||
		e.Setting != "watches_per_principal" || e.Limit == nil || *e.Limit != 500 {
		t.Errorf("setting: %+v", e)
	}
	n = 20
	e = FromProblem(&kelso.Problem{Code: "too_many_pending", Status: 429, Setting: "pending_approvals_per_principal", Limit: &n})
	if !strings.Contains(e.Hint, "pending_approvals_per_principal (now 20)") || !strings.Contains(e.Hint, "decided or cancelled") ||
		!strings.Contains(e.Hint, "kelso workspace set --pending-approvals-per-principal") {
		t.Errorf("too_many_pending: %+v", e)
	}
}

// The hint says whose limit it was: the policy's explanation helps only where a policy decided, and a layer this CLI
// doesn't know keeps the code's own hint.
func TestLimitHint(t *testing.T) {
	for layer, want := range map[string]string{
		"kelso": "no setting changes it", "service": "the service refused it", "broker": "`kelso-broker ceiling apply`",
		"operator": "the gateway's operator", "authorization": "whoever gave it", "workspace": "kelso policy explain",
		"protection": "kelso policy explain", "connection": "the connection's owner set this", "later": "kelso policy explain", "": "kelso policy explain",
	} {
		p := &kelso.Problem{Code: "policy_denied", Detail: "d", Status: 403, DecidedBy: &kelso.DecidedBy{Layer: layer}}
		if layer == "" {
			p.DecidedBy = nil
		}
		e := FromProblem(p)
		if !strings.Contains(e.Hint, want) || strings.Contains(want, "explain") != strings.Contains(e.Hint, "explain") || e.DecidedBy != p.DecidedBy {
			t.Errorf("%q: %+v", layer, e)
		}
	}
}

// Three refusals have a nearer way on than asking somebody.
func TestLimitHintSaysTheNextStep(t *testing.T) {
	for want, p := range map[string]*kelso.Problem{
		"you set this yourself":  {Code: "policy_denied", DecidedBy: &kelso.DecidedBy{Layer: "connection", Caller: true}},
		"a new work session":     {Code: "taint_denied", DecidedBy: &kelso.DecidedBy{Layer: "protection", Rule: "taint.opaque_write"}},
		"write the path without": {Code: "policy_denied", Detail: "hard.http_path"},
	} {
		if e := FromProblem(p); !strings.Contains(e.Hint, want) {
			t.Errorf("%q, want %q", e.Hint, want)
		}
	}
}

// The hint doesn't invite a retry of a write the service may have received.
func TestReachedServiceHint(t *testing.T) {
	for _, code := range problem.Codes() {
		e := FromProblem(&kelso.Problem{Code: string(code), Detail: "d", ReachedService: "unknown"})
		if code == problem.UnknownOutcome {
			if !strings.Contains(e.Hint, "check the service before retrying") {
				t.Errorf("%s: %+v", code, e)
			}
			continue
		}
		if e.ReachedService != "unknown" || !strings.HasPrefix(e.Hint, "the service may have received the request; if it was a write, check there before retrying") ||
			strings.Contains(e.Hint, "retry later") {
			t.Errorf("%s: %+v", code, e)
		}
	}
	if e := FromProblem(&kelso.Problem{Code: "policy_denied", ReachedService: "unknown"}); !strings.Contains(e.Hint, "kelso policy explain") {
		t.Errorf("the code's own hint is gone: %+v", e)
	}
	for _, code := range []problem.Code{problem.BrokerUnavailable, problem.UnknownOutcome} {
		if e := FromProblem(&kelso.Problem{Code: string(code), Detail: "No response to the service's question was sent.", ReachedService: "unknown", Unanswered: true}); e.Hint != "" {
			t.Errorf("the detail says what became of the call: %+v", e)
		}
	}
	if e := FromProblem(&kelso.Problem{Code: "transient", ReachedService: "no"}); e.ReachedService != "no" || e.Hint != "retry later" {
		t.Errorf("not reached: %+v", e)
	}
}

// A TLS handshake that fails on the gateway's certificate says so, with the flag a local-CA gateway needs, instead
// of "cannot reach the gateway".
func TestUntrustedCertificateIsNotUnreachable(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://gw.example:8443/.well-known/kelso",
		Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}
	e := From(err)
	if e.Code != "tls_untrusted" || !strings.Contains(e.Hint, "--tls-binding-only") {
		t.Fatalf("got %+v", e)
	}
	// Another name or an expired certificate is named as such, without the local-CA flag, which wouldn't fix it.
	for err, want := range map[error]string{
		x509.HostnameError{Certificate: &x509.Certificate{}, Host: "gw.example"}:                  "for another name",
		x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.Expired}:             "expired",
		x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.NotAuthorizedToSign}: "not valid for this use",
	} {
		e := From(&url.Error{Op: "Get", URL: "https://gw.example", Err: &tls.CertificateVerificationError{Err: err}})
		if e.Code != "tls_untrusted" || !strings.Contains(e.Message, want) || strings.Contains(e.Hint, "--tls-binding-only") {
			t.Errorf("%T: %+v", err, e)
		}
	}
	if e := From(&url.Error{Op: "Get", URL: "https://gw.example", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}); e.Code != "unavailable" {
		t.Fatalf("a refused connection: %+v", e)
	}
}

// A write whose answer was lost may have been carried out: only a connection that was never made, or a read, may be
// answered with advice to try again.
func TestLostAnswerDoesNotSuggestARetry(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	reset := &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}
	req := func(op string, err error) error { return &url.Error{Op: op, URL: "https://gw.example/v1/x", Err: err} }
	for _, c := range []struct {
		name          string
		err           error
		code, message string
		check         bool
	}{
		{"write timed out", req("Post", context.DeadlineExceeded), "timeout", "timed out", true},
		{"change timed out", req("Patch", context.DeadlineExceeded), "timeout", "timed out", true},
		{"read timed out", req("Get", context.DeadlineExceeded), "timeout", "timed out", false},
		{"method unknown", context.DeadlineExceeded, "timeout", "timed out", true},
		{"write reset", req("Post", reset), "unavailable", "no answer from the gateway", true},
		{"write cut", req("Post", io.EOF), "unavailable", "no answer from the gateway", true},
		{"wrapped", fmt.Errorf("call: %w", req("Delete", io.EOF)), "unavailable", "no answer from the gateway", true},
		{"bare reset", reset, "unavailable", "no answer from the gateway", true},
		{"read cut", req("Get", io.EOF), "unavailable", "no answer from the gateway", false},
		{"write never sent", req("Post", refused), "unavailable", "cannot reach the gateway", false},
		{"proxy refused", req("Post", &net.OpError{Op: "proxyconnect", Err: refused}), "unavailable", "cannot reach the gateway", false},
		{"dial timed out", req("Post", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}), "timeout", "timed out", false},
	} {
		e := From(c.err)
		if e.Code != c.code || e.Message != c.message || e.Exit != ExitRetry {
			t.Errorf("%s: %+v", c.name, e)
		}
		if got := e.Hint == CheckChange; got != c.check {
			t.Errorf("%s: hint %q", c.name, e.Hint)
		}
	}
}

func TestShellQuote(t *testing.T) {
	got := ShellQuote([]string{"kelso", "github@work", "issue", "get", "body=it's done", "labels=a b", "", "x=$HOME", "~/src"})
	want := `kelso github@work issue get 'body=it'\''s done' 'labels=a b' '' 'x=$HOME' '~/src'`
	if got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
}

// A rate-limited token request (kelso.OAuthError rate_limited) keeps its retry_after in the CLI's JSON error and
// exits as the gateway's rate_limited does (7, retry), with the retry hint.
func TestRateLimitedOAuthError(t *testing.T) {
	wait := 12
	e := From(fmt.Errorf("refresh: %w", &kelso.OAuthError{Status: 429, Code: "rate_limited", RetryAfter: &wait}))
	if e.Code != "rate_limited" || e.Exit != 7 || e.RetryAfter == nil || *e.RetryAfter != 12 || e.Hint != "retry later" {
		t.Fatalf("%+v", e)
	}
	b, err := json.Marshal(e)
	if err != nil || !strings.Contains(string(b), `"retry_after":12`) || !strings.Contains(string(b), `"code":"rate_limited"`) {
		t.Fatalf("%s %v", b, err)
	}
	if e := From(&kelso.OAuthError{Code: "invalid_grant"}); e.Exit != ExitDenied || e.RetryAfter != nil {
		t.Fatalf("invalid_grant: %+v", e)
	}
	// A cause with a code of its own is the error, not the standard code that covers it.
	if e := From(&kelso.OAuthError{Status: 400, Code: "unauthorized_client", Cause: "user_disabled"}); e.Code != "user_disabled" ||
		e.Exit != ExitDenied || !strings.Contains(e.Hint, "once they enable it") {
		t.Fatalf("user_disabled: %+v", e)
	}
}

// Too many unfinished sign-ins: whoever reads it learns what is wrong and when it works again, and a script may repeat it.
func TestTooManySignIns(t *testing.T) {
	e := From(&kelso.OAuthError{Status: 400, Code: "slow_down", Description: "too many sign-ins were started here and not finished", RetryAfter: new(570)})
	if e.Code != "slow_down" || e.Exit != ExitRetry || e.Message != "too many sign-ins were started here and not finished" ||
		e.Hint != "it works again in 9m30s" || e.RetryAfter == nil {
		t.Errorf("%+v", e)
	}
}
