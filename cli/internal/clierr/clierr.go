// Package clierr turns every failure into a stable error code and exit code (13 Errors: 2 invalid input, 3 not
// found, 4 denied, 5 approval pending, 6 unknown outcome, 7 retry later, 1 other). Gateway problems take their exit
// code from the api/problem registry, so the CLI and the gateway can't drift apart. Agents branch on the code or
// the exit code, never on the message.
package clierr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/pkg/oauthscope"
	kelso "viakelso.com/kelso/sdk/go"
)

// Exit codes.
const (
	ExitOK              = 0
	ExitOther           = 1
	ExitUsage           = 2
	ExitNotFound        = 3
	ExitDenied          = 4
	ExitApprovalPending = problem.ExitApprovalPending
	ExitUnknownOutcome  = 6
	ExitRetry           = 7
)

// Error is a CLI failure as printed on stderr.
type Error struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	Status   int    `json:"status,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Approval string `json:"approval,omitempty"`
	Refusal  string `json:"refusal,omitempty"`
	Reason   string `json:"reason,omitempty"` // the problem's reason
	// DecidedBy is the problem's decided_by.
	DecidedBy *kelso.DecidedBy `json:"decided_by,omitempty"`
	// ReachedService is the problem's reached_service: "no", "unknown", or "" when the gateway didn't say.
	ReachedService string               `json:"reached_service,omitempty"`
	RetryAfter     *int                 `json:"retry_after,omitempty"`
	FitCapS        *int                 `json:"fit_cap_s,omitempty"`
	Setting        string               `json:"setting,omitempty"`
	Limit          *int                 `json:"limit,omitempty"`
	Errors         []kelso.ProblemError `json:"errors,omitempty"`
	// Choices are the candidates of an ambiguity or of an unusable choice (accounts, profiles).
	Choices []kelso.Choice `json:"choices,omitempty"`
	// Next are the commands that would fix or continue the call, as argv arrays (24 Output): built only from
	// the caller's own arguments and kelso's own references, never from service text, never naming a wider
	// profile than the one in use.
	Next [][]string `json:"next,omitempty"`
	Exit int        `json:"exit"`
}

func (e *Error) Error() string { return e.Message }

// New returns a local error.
func New(code string, exit int, msg, hint string) *Error {
	return &Error{Code: code, Exit: exit, Message: msg, Hint: hint}
}

// Usage returns a usage error (exit 2).
func Usage(msg string) *Error {
	return New("usage", ExitUsage, msg, "kelso <command> --help shows the accepted flags")
}

// From maps any error to an *Error.
func From(err error) *Error {
	return from(err, "")
}

// from is From for an error of a request with this HTTP method ("" when it isn't known).
func from(err error, method string) *Error {
	var e *Error
	var p *kelso.Problem
	var oe *kelso.OAuthError
	var ue *argv.UsageError
	var re *resolve.Error
	var ne net.Error
	var urlErr *url.Error
	switch {
	case errors.As(err, &e):
		return e
	case errors.As(err, &ue):
		return Usage(ue.Msg)
	case errors.As(err, &p):
		return FromProblem(p)
	case errors.As(err, &re):
		e := FromProblem(&kelso.Problem{Code: string(re.Code), Title: re.Message, Choices: re.Choices, Next: re.Next})
		if info, ok := problem.Lookup(re.Code); ok {
			e.Status = info.Status
		}
		return e
	case errors.Is(err, kelso.ErrSessionEnded): // before ErrSignedOut, which it is too
		return New(string(problem.SessionEnded), ExitDenied, "the work session of this login has ended", hintFor(string(problem.SessionEnded)))
	case errors.Is(err, kelso.ErrSignedOut):
		return New("unauthenticated", ExitDenied, "not signed in", "run `kelso login`")
	case errors.Is(err, kelso.ErrDeviceDenied):
		return New("access_denied", ExitDenied, "the sign-in request was denied", "")
	case errors.Is(err, kelso.ErrDeviceExpired):
		return New("expired_token", ExitDenied, "the sign-in code expired", "run `kelso login` again")
	case errors.As(err, &oe):
		if info, ok := problem.Lookup(problem.Code(oe.Cause)); ok {
			return FromProblem(&kelso.Problem{Code: oe.Cause, Title: info.Title, Status: oe.Status})
		}
		exit := ExitOther
		if info, ok := problem.Lookup(problem.Code(oe.Code)); ok { // a gateway code (rate_limited) keeps its exit
			exit = info.ExitCode
		}
		if oe.Code == "invalid_grant" || oe.Code == "invalid_client" || oe.Code == "access_denied" {
			exit = ExitDenied
		}
		e := New(oe.Code, exit, "authorization server: "+oe.Code, hintFor(oe.Code))
		if oe.Code == "slow_down" { // about starting a sign-in: while one waits, the client slows down by itself
			e.Exit = ExitRetry
			if oe.Description != "" {
				e.Message = oe.Description
			}
			if oe.RetryAfter != nil {
				e.Hint = "it works again in " + (time.Duration(*oe.RetryAfter) * time.Second).String()
			}
		}
		e.RetryAfter = oe.RetryAfter
		return e
	case errors.Is(err, context.Canceled):
		return New("cancelled", ExitOther, "cancelled", "")
	case untrustedCert(err):
		why, hint := certProblem(err)
		return New("tls_untrusted", ExitOther, "the gateway's TLS certificate is not trusted on this machine: "+why+" ("+err.Error()+")", hint)
	case errors.As(err, &urlErr) && urlErr.Err != nil && method == "":
		// The HTTP client wraps everything the transport returns (token refresh, key store, TLS); classify the cause.
		if inner := from(urlErr.Err, strings.ToUpper(urlErr.Op)); inner.Code != "internal" {
			return inner
		}
		return unanswered(err, strings.ToUpper(urlErr.Op))
	case errors.Is(err, context.DeadlineExceeded):
		if mayRepeat(err, method) {
			return New("timeout", ExitRetry, "timed out", "retry later")
		}
		return New("timeout", ExitRetry, "timed out", CheckChange)
	case errors.As(err, &ne):
		return unanswered(err, method)
	}
	return New("internal", ExitOther, err.Error(), "")
}

// CheckChange is the hint for a request whose answer never came.
const CheckChange = "the gateway may have received the request; if it was a write, check whether it took effect before retrying"

// MaybeSent reports whether a request that ended with err may have reached the gateway. Only a connection that was
// never made proves that it did not.
func MaybeSent(err error) bool {
	var op *net.OpError
	return !errors.As(err, &op) || op.Op != "dial" && op.Op != "proxyconnect"
}

// mayRepeat reports whether repeating the request can't make a change twice.
func mayRepeat(err error, method string) bool {
	return method == http.MethodGet || method == http.MethodHead || !MaybeSent(err)
}

// unanswered is the error of a request the network failed.
func unanswered(err error, method string) *Error {
	const network = "check the gateway URL (`kelso config show`) and the network"
	switch {
	case !MaybeSent(err):
		return New("unavailable", ExitRetry, "cannot reach the gateway", network)
	case mayRepeat(err, method):
		return New("unavailable", ExitRetry, "no answer from the gateway", network)
	}
	return New("unavailable", ExitRetry, "no answer from the gateway", CheckChange)
}

// CheckFirst is the hint for a refused call that may have reached the service.
const CheckFirst = "the service may have received the request; if it was a write, check there before retrying"

// FromProblem maps a gateway problem with the registry's exit code.
func FromProblem(p *kelso.Problem) *Error {
	exit := ExitOther
	if info, ok := problem.Lookup(problem.Code(p.Code)); ok {
		exit = info.ExitCode
	}
	msg := p.Title
	if msg == "" {
		msg = p.Code
	}
	hint := hintFor(p.Code)
	if h := limitHint(p); h != "" {
		hint = h
	}
	switch {
	case p.Code == "insufficient_scope":
		hint = scopeHint(p.Detail)
	case p.Code == "limit_exceeded" && (p.Detail == "poll_budget" || p.Detail == "poll_budget_shared"):
		hint = pollBudgetHint(p.Detail, p.FitCapS)
	case p.Code == "limit_exceeded" && p.Setting != "":
		hint = settingHint(p.Setting, p.Limit, "remove some")
	case p.Code == "too_many_pending" && p.Setting != "":
		hint = settingHint(p.Setting, p.Limit, "wait until some are decided or cancelled (`kelso approvals list`)")
	}
	if p.Unanswered { // the detail says what became of the call
		hint = ""
	} else if p.ReachedService == "unknown" && p.Code != "unknown_outcome" { // its own hint says so
		if hint == "" || hint == "retry later" {
			hint = CheckFirst
		} else {
			hint = CheckFirst + "; " + hint
		}
	}
	return &Error{
		Code: p.Code, Exit: exit, Message: msg, Hint: hint, Status: p.Status, Detail: p.Detail,
		Approval: p.Approval, Refusal: p.Refusal, Reason: p.Reason, DecidedBy: p.DecidedBy, ReachedService: p.ReachedService, RetryAfter: p.RetryAfter, FitCapS: p.FitCapS, Setting: p.Setting, Limit: p.Limit, Errors: p.Errors,
		Choices: p.Choices, Next: p.Next,
	}
}

// ShellQuote renders an argv array as one POSIX sh command line: words of safe characters as they are, everything
// else in single quotes.
func ShellQuote(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = quoteWord(a)
	}
	return strings.Join(out, " ")
}

func quoteWord(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		word := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r)
		if !word {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// pollBudgetHint says how a watch the poll budget refused can fit: at the looser latency the gateway offers
// (--max-latency), or with fewer watches on the connection, or on every connection of the account or app when they
// share one budget.
func pollBudgetHint(detail string, fit *int) string {
	where := "the connection's watches"
	if detail == "poll_budget_shared" {
		where = "the watches of the connections of the same account or app, which share one poll budget (`kelso connections status`)"
	}
	if fit != nil && *fit > 0 {
		return fmt.Sprintf("it fits with `--max-latency %d` (events up to %d s late), or after removing some of %s",
			*fit, *fit, where)
	}
	return "no latency fits what is left; remove or loosen some of " + where
}

// settingHint names the workspace setting that holds a limit, what frees room under it, and how an admin raises it.
func settingHint(setting string, limit *int, free string) string {
	at := ""
	if limit != nil && *limit > 0 {
		at = fmt.Sprintf(" (now %d)", *limit)
	}
	return fmt.Sprintf("the workspace setting %s%s holds this limit; %s, or an admin raises it: "+
		"`kelso workspace set --%s <n>`", setting, at, free, strings.ReplaceAll(setting, "_", "-"))
}

// scopeHint says how to get a missing scope: the session-only ones (oauthscope.SessionOnly) come only with the top
// level, admin:audit only when asked for; admin:propose comes with a manage permission.
func scopeHint(scope string) string {
	switch {
	case scope == "admin:propose":
		return "an admin gives the agent a manage permission; then `kelso --propose ...` records changes to propose"
	case scope == "admin:audit":
		return "sign in at the top level with it: `kelso login --admin --audit`"
	case oauthscope.SessionOnly(scope):
		return "sign in at the top level: `kelso login --admin`"
	}
	return ""
}

// limitHint says whose limit refused a call and who can change it, "" for a problem that doesn't name one.
func limitHint(p *kelso.Problem) string {
	if p.DecidedBy == nil {
		if strings.HasPrefix(p.Detail, "hard.http_path") {
			return "write the path without empty, . or .. segments, backslashes or encoded separators"
		}
		return ""
	}
	switch p.DecidedBy.Layer {
	case "kelso":
		return "this is a fixed rule of kelso; no setting changes it"
	case "service":
		return "the service refused it; the connected account needs the permission there"
	case "broker":
		return "the connection's ceiling at the broker doesn't allow it; the broker's operator can widen it on its host: `kelso-broker ceiling apply`"
	case "operator":
		return "only the gateway's operator can change this"
	case "authorization":
		return "the access this token was given doesn't include it; whoever gave it can change that"
	case "workspace":
		return "the workspace's permissions refuse it, and an admin can change them; `kelso policy explain` shows which rule decided"
	case "connection":
		if p.DecidedBy.Caller {
			return "you set this yourself, on the connection, and can change it there"
		}
		return "the connection's owner set this for it and can change it there"
	case "protection":
		if strings.HasPrefix(p.DecidedBy.Rule, "taint.") {
			return "one of kelso's protections refused it; start the task in a new work session, or see with `kelso policy explain` which rule decided"
		}
		return "one of kelso's protections refused it; `kelso policy explain` shows which rule decided"
	}
	return ""
}

func hintFor(code string) string {
	switch code {
	case "unauthenticated", "invalid_dpop":
		return "run `kelso login`"
	case "session_ended":
		return "only a person can start another one; ask whoever set this up for a new login"
	case "not_found":
		return "`kelso connections list` and `kelso ops list` show what this token can see"
	case "step_up_required":
		return "this change needs a passkey confirmation"
	case "user_disabled":
		return "an admin disabled this user; the sign-in works again once they enable it"
	case "policy_denied", "floor_denied", "taint_denied":
		return "`kelso policy explain` shows which rule decided"
	case "unknown_outcome":
		return "the write may have happened; check the service before retrying"
	case "rate_limited", "broker_unavailable", "broker_store_unavailable", "transient", "too_many_pending":
		return "retry later"
	case "connection_pending":
		return "adopt it with `kelso connections adopt`"
	}
	return ""
}

var secretPatterns = regexp.MustCompile(`kelso_(rt|pat|join)_[A-Za-z0-9_-]+|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// Mask replaces the given secrets and anything shaped like a kelso secret or a JWT with ***.
func Mask(s string, secrets ...string) string {
	for _, sec := range secrets {
		if len(sec) >= 8 {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return secretPatterns.ReplaceAllString(s, "***")
}

// untrustedCert reports a TLS handshake that failed on the gateway's certificate (unknown authority, wrong name,
// invalid), which "cannot reach the gateway" would misdescribe.
func untrustedCert(err error) bool {
	var cv *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	return errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci)
}

// bindingOnlyHint is for a gateway whose certificate no CA this machine trusts signed: the installer's local CA, or a
// self-signed one. --tls-binding-only trusts it by the gateway identity, which the operator gives out of band.
const bindingOnlyHint = "for a gateway with a self-signed or private-CA certificate (the installer's local CA), sign in with " +
	"`kelso login --gateway URL --gateway-identity kelso-gw:… --tls-binding-only`"

// certProblem names why the gateway's certificate was refused, and the fix that goes with that reason: only an
// unknown authority calls for --tls-binding-only; a certificate for another name or an expired one needs fixing.
func certProblem(err error) (why, hint string) {
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ua):
		return "no certificate authority this machine trusts signed it", bindingOnlyHint
	case errors.As(err, &hn):
		return "it is for another name than the gateway URL's host",
			"check the gateway URL's host name (`kelso config show`): use the name the gateway's certificate is for"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return "it has expired or is not valid yet",
			"check this machine's clock; if it is right, the gateway's operator must renew the certificate"
	case errors.As(err, &ci):
		return "it is not valid for this use", "the gateway's operator must replace the certificate"
	}
	return "it does not verify", bindingOnlyHint
}
