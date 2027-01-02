package httpapi_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/downloads"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

const client = "Kelso-Client"

func TestUnauthenticatedIsAProblem(t *testing.T) {
	w := newWorld(t)
	r := w.do(http.MethodGet, "/v1/me", nil, "X-Fake-Unauthenticated", "1")
	if r.code != http.StatusUnauthorized || r.h.Get("Content-Type") != "application/problem+json" ||
		r.h.Get("WWW-Authenticate") == "" {
		t.Fatalf("%d %v %s", r.code, r.h, r.body)
	}
	p := r.problem()
	if p["code"] != "unauthenticated" || p["type"] != httpapi.ProblemType+"unauthenticated" {
		t.Fatalf("problem %v", p)
	}
	if strings.Contains(r.h.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("challenge without a token: %s", r.h.Get("WWW-Authenticate"))
	}
}

// Only a 401 about the token says invalid_token: a client renews its token on it and sends the request again.
func TestOnlyARefusedTokenIsCalledInvalid(t *testing.T) {
	bad := kelso.New(problem.Unauthenticated, "approval evidence")
	refusing := func(err error) option {
		return func(cfg *httpapi.Config) { cfg.Approvals = refusingWait{cfg.Approvals, err} }
	}
	access := func(err error) option {
		return func(cfg *httpapi.Config) {
			cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) { return p, err }
		}
	}
	const wait = "/v1/approvals/apr_x/wait"
	for name, c := range map[string]struct {
		opts    []option
		foreign bool   // a token of another workspace
		method  string // GET wait unless set
		path    string
		body    any
		auth    []string // instead of a good token
		want    bool
	}{
		"another reason":               {opts: []option{refusing(bad), access(nil)}},
		"another reason, no check":     {opts: []option{refusing(bad)}},
		"another reason, check failed": {opts: []option{refusing(bad), access(kelso.New(problem.Transient, ""))}},
		"ended while the request ran":  {opts: []option{refusing(bad), access(kelso.New(problem.Unauthenticated, "expired"))}, want: true},
		"another workspace's":          {opts: []option{access(nil)}, foreign: true, path: "/v1/me/passkeys", want: true},
		"unknown":                      {auth: []string{"Authorization", "Bearer " + canary.New("token")}, want: true},
		"no scheme":                    {auth: []string{"Authorization", canary.New("token")}, want: true},
		"another scheme":               {auth: []string{"Authorization", "Basic " + canary.New("token")}, want: true},
		// Nothing looks at the token there.
		"a route without sign-in": {opts: []option{access(kelso.New(problem.Unauthenticated, ""))}, method: http.MethodPost,
			path: "/v1/auth/enrol/options", body: map[string]any{"code": "wrong"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, c.opts...)
			p := w.principal()
			if c.foreign {
				p.Workspace = "wsp_other"
			}
			auth := c.auth
			if auth == nil {
				auth = []string{"Authorization", "Bearer " + w.token(p)}
			}
			r := w.do(cmp.Or(c.method, http.MethodGet), cmp.Or(c.path, wait), c.body, append(auth, client, "test")...)
			h := r.h.Get("WWW-Authenticate")
			if r.code != http.StatusUnauthorized || !strings.HasPrefix(h, "DPoP ") || strings.Contains(h, "invalid_token") != c.want {
				t.Fatalf("%d %q %s, want invalid_token: %v", r.code, h, r.body, c.want)
			}
		})
	}
}

// refusingWait is an approval service whose wait is refused.
type refusingWait struct {
	core.ApprovalService
	err error
}

func (a refusingWait) Wait(context.Context, core.Principal, core.ApprovalID, time.Duration) (core.Approval, core.ApprovalAccess, error) {
	return core.Approval{}, core.ApprovalAccess{}, a.err
}

func TestBrowserWritesNeedTheClientHeader(t *testing.T) {
	w := newWorld(t)
	if r := w.do(http.MethodPost, "/v1/auth/sign-out", map[string]any{}); r.code != http.StatusUnauthorized {
		t.Fatalf("without %s: %d %s", client, r.code, r.body)
	}
	if r := w.do(http.MethodPost, "/v1/auth/sign-out", map[string]any{}, client, "web"); r.code != http.StatusNoContent ||
		!strings.Contains(r.h.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("with %s: %d %v %s", client, r.code, r.h, r.body)
	}
}

func TestTokenRequestsCarryTheClientAddress(t *testing.T) {
	cases := []struct {
		name    string
		trusted []netip.Prefix
		xff     string
		want    string
	}{
		{"no proxy ignores the header", nil, "203.0.113.9", "192.0.2.10"},
		{"trusted proxy", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, "203.0.113.9", "203.0.113.9"},
		{"right-most untrusted hop", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			"198.51.100.1, 203.0.113.9, 192.0.2.77", "203.0.113.9"},
		{"spoofed left hop", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			"10.0.0.1, 203.0.113.9", "203.0.113.9"},
		{"malformed hop", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, "junk", "192.0.2.10"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, func(cfg *httpapi.Config) { cfg.TrustedProxies = c.trusted })
			r := w.send(w.principal(), http.MethodGet, "/v1/me", nil, "X-Forwarded-For", c.xff)
			if r.code != http.StatusOK {
				t.Fatalf("%d %s", r.code, r.body)
			}
			got := w.tokens.last()
			if got.ClientAddr.String() != c.want || got.Resource != "/v1" || got.Scheme != "Bearer" ||
				got.URL != "https://gw.test/v1/me" || got.Method != http.MethodGet {
				t.Fatalf("access request %+v", got)
			}
		})
	}
}

func TestATokenOfAnotherWorkspaceIsRefused(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	p.Workspace = "wsp_other"
	if r := w.send(p, http.MethodGet, "/v1/me/passkeys", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestScopeIsChecked(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/audit/entries", nil)
	if r.code != http.StatusForbidden || r.problem()["code"] != string(problem.InsufficientScope) {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestReadCallReturnsTheResult(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	r := w.send(w.principal(), http.MethodPost, "/v1/connections/work-github/ops/github.repo.get",
		map[string]any{"owner": "acme", "name": "api"})
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var cr gen.CallResult
	r.json(&cr)
	if cr.Status != gen.CallResultStatusOk || cr.Call == "" || cr.Decision.Outcome != gen.CallDecisionOutcomeAllow ||
		cr.Decision.DescriptorHash == nil || !strings.Contains(string(r.body), `"full_name":"acme/api"`) {
		t.Fatalf("result %s", r.body)
	}
}

func TestRefusalIsATypedProblem(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(), http.MethodPost, "/v1/connections/nope/ops/github.repo.get",
		map[string]any{"owner": "acme", "name": "api"})
	if r.code != http.StatusNotFound || r.problem()["code"] != "not_found" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	r = w.send(w.principal(), http.MethodPost, "/v1/connections/work-github/ops/github.repo.get", `{"owner":`)
	if r.code != http.StatusBadRequest || r.problem()["code"] != "invalid_input" {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

// TestHeldWriteRunsAfterApproval walks a write from 202 to the approver's passkey touch and the requester's wait.
func TestHeldWriteRunsAfterApproval(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okComment
	me := w.principal()
	r := w.send(me, http.MethodPost, "/v1/connections/work-github/ops/github.issue.comment.create",
		map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	if r.code != http.StatusAccepted {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var ar gen.ApprovalRequired
	r.json(&ar)
	id := ar.Approval.Id
	if ar.Status != gen.ApprovalRequiredStatusApprovalRequired || ar.Approval.WaitUrl != "https://gw.test/v1/approvals/"+id+"/wait" ||
		r.h.Get("Location") != ar.Approval.WaitUrl || ar.Approval.PageUrl == nil || *ar.Approval.PageUrl != "https://gw.test/approve/"+id {
		t.Fatalf("%s %v", r.body, r.h)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a held write was sent")
	}
	// The approver builds the statement and signs its challenge.
	r = w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}})
	if r.code != http.StatusOK {
		t.Fatalf("statement: %d %s", r.code, r.body)
	}
	var st gen.ApprovalStatement
	r.json(&st)
	if st.Fields["aid"] != id || st.PublicKey["challenge"] == nil || st.PublicKey["rpId"] != "gw.test" {
		t.Fatalf("statement %s", r.body)
	}
	cred := assertionJSON()
	// Approving without the credential is refused before the service sees it.
	if r := w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve"}); r.code != http.StatusBadRequest {
		t.Fatalf("approve without credential: %d %s", r.code, r.body)
	}
	r = w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": cred})
	if r.code != http.StatusOK {
		t.Fatalf("decide: %d %s", r.code, r.body)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("approved call ran %d times", len(w.router.Requests))
	}
	// The write resolved repo_id at the call's Describe and again before the approved call ran.
	if n := w.repos.lookupCount(); n != 2 {
		t.Fatalf("%d repo_id lookups, want 2", n)
	}
	// The statement is spent with the decision.
	if r := w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": cred}); r.code != http.StatusConflict {
		t.Fatalf("reuse: %d %s", r.code, r.body)
	}
	r = w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=1", nil)
	if r.code != http.StatusOK {
		t.Fatalf("wait: %d %s", r.code, r.body)
	}
	var wt gen.ApprovalWait
	r.json(&wt)
	if wt.Approval.Status != gen.ApprovalStatusExecuted || wt.Result == nil || wt.Result.Status != gen.CallResultStatusOk {
		t.Fatalf("wait %s", r.body)
	}
}

func assertionJSON() map[string]any {
	b := base64.RawURLEncoding.EncodeToString
	return map[string]any{"id": b([]byte("cred-1")), "rawId": b([]byte("cred-1")), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b([]byte(`{"type":"webauthn.get"}`)),
			"authenticatorData": b(make([]byte, 37)), "signature": b([]byte("sig"))}}
}

func TestDeviceAuthorizationIsRateLimitedPerAddress(t *testing.T) {
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.DeviceLimit = &httpapi.RateLimit{Burst: 2, Every: 60e9} })
	send := func() resp {
		return w.do(http.MethodPost, "/oauth2/device_authorization", "client_id=kelso-cli&scope=ops%3Aread",
			"Content-Type", "application/x-www-form-urlencoded", client, "cli")
	}
	for i := range 2 {
		if r := send(); r.code != http.StatusOK || r.h.Get("Cache-Control") != "no-store" {
			t.Fatalf("request %d: %d %s", i, r.code, r.body)
		}
	}
	r := send()
	if r.code != http.StatusTooManyRequests || r.h.Get("Retry-After") != "60" {
		t.Fatalf("over the limit: %d %v %s", r.code, r.h, r.body)
	}
	w.clock.Advance(60e9)
	if r := send(); r.code != http.StatusOK {
		t.Fatalf("after refill: %d %s", r.code, r.body)
	}
}

// failingAS answers device authorization with a server_error carrying an internal cause.
type failingAS struct{ core.AuthorizationServer }

func (failingAS) DeviceAuthorization(context.Context, core.WorkspaceID, core.DeviceAuthorizationRequest) (core.DeviceAuthorizationGrant, error) {
	return core.DeviceAuthorizationGrant{}, &core.OAuthError{Code: "server_error", Status: http.StatusInternalServerError,
		Err: errors.New("db: secret-internal-cause")}
}

func TestOAuthServerErrorLogsItsCause(t *testing.T) {
	var logged syncBuf
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.AS = failingAS{cfg.AS}
		cfg.Log = slog.New(slog.NewTextHandler(&logged, nil))
	})
	r := w.do(http.MethodPost, "/oauth2/device_authorization", "client_id=kelso-cli",
		"Content-Type", "application/x-www-form-urlencoded", client, "cli")
	var oe gen.OAuthError
	if err := json.Unmarshal(r.body, &oe); err != nil || oe.Error != "server_error" || r.code != http.StatusInternalServerError {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), "secret-internal-cause") {
		t.Fatalf("the cause was sent: %s", r.body)
	}
	if l := logged.String(); !strings.Contains(l, "secret-internal-cause") || !strings.Contains(l, "/oauth2/device_authorization") {
		t.Fatalf("the cause was not logged: %q", l)
	}
}

// syncBuf is a log sink safe for concurrent writes.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// disabledAS refuses a token request as the token service does for a disabled user.
type disabledAS struct{ core.AuthorizationServer }

func (disabledAS) Token(context.Context, core.WorkspaceID, core.TokenRequest) (core.TokenResult, error) {
	can := true
	return core.TokenResult{}, &core.OAuthError{Code: "unauthorized_client", Status: http.StatusBadRequest,
		Problem: problem.UserDisabled, CanPass: &can}
}

// The cause of a token refusal stands beside the standard error, which a client that doesn't know it still reads.
func TestOAuthErrorNamesACauseThatCanPass(t *testing.T) {
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.AS = disabledAS{cfg.AS} })
	r := w.do(http.MethodPost, "/oauth2/token", "grant_type=refresh_token&refresh_token=x&client_id=kelso-cli",
		"Content-Type", "application/x-www-form-urlencoded", client, "cli")
	var got map[string]any
	if err := json.Unmarshal(r.body, &got); err != nil || r.code != http.StatusBadRequest || len(got) != 3 ||
		got["error"] != "unauthorized_client" || got["code"] != "user_disabled" || got["can_pass"] != true {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestOAuthErrorsAreRFC6749(t *testing.T) {
	w := newWorld(t)
	r := w.do(http.MethodPost, "/oauth2/token", "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=nope&client_id=kelso-cli",
		"Content-Type", "application/x-www-form-urlencoded", client, "cli")
	var oe gen.OAuthError
	if err := json.Unmarshal(r.body, &oe); err != nil || r.code != http.StatusBadRequest || oe.Error == "" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers %v", r.h)
	}
}

func TestStepUpRoutesNeedABoundStepUp(t *testing.T) {
	w := newWorld(t)
	var got [32]byte
	w.authn.StepUp = func(_ core.Principal, h [32]byte, a core.StepUpAssertion) error {
		got = h
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	body := map[string]any{"reason": "gdpr"}
	r := w.send(w.principal(), http.MethodPost, "/v1/audit/entries/3/erase", body)
	if r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) {
		t.Fatalf("without step-up: %d %s", r.code, r.body)
	}
	header := authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: ids.New(ids.PrefixConfirmChallenge), CredentialID: []byte{1},
		AuthenticatorData: []byte{2}, ClientDataJSON: []byte{3}, Signature: []byte{4}})
	r = w.send(w.principal(), http.MethodPost, "/v1/audit/entries/3/erase", body, "Kelso-Step-Up", header)
	// The fake log has no entry 3; what matters is that the step-up was verified for this exact request.
	if r.code == http.StatusUnauthorized {
		t.Fatalf("with step-up: %d %s", r.code, r.body)
	}
	raw, _ := json.Marshal(body)
	want, err := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w.wsp), Method: http.MethodPost, Route: "/v1/audit/entries/{seq}/erase",
		Params: map[string]string{"seq": "3"}, Body: raw})
	if err != nil || got != want {
		t.Fatalf("step-up bound to another request")
	}
}

func TestStepUpOptionsChecksTheRequestHash(t *testing.T) {
	w := newWorld(t)
	req := map[string]any{"workspace": string(w.wsp), "method": "POST", "route": "/v1/audit/entries/{seq}/erase", "params": map[string]string{"seq": "3"},
		"body": map[string]any{"reason": "gdpr"}, "expected_version": nil}
	r := w.send(w.principal(), http.MethodPost, "/v1/auth/step-up/options", map[string]any{"request": req,
		"request_hash": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "summary": "trust me"})
	if r.code != http.StatusBadRequest {
		t.Fatalf("wrong hash: %d %s", r.code, r.body)
	}
	raw, _ := json.Marshal(map[string]any{"reason": "gdpr"})
	h, _ := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: "/v1/audit/entries/{seq}/erase",
		Params: map[string]string{"seq": "3"}, Body: raw})
	r = w.send(w.principal(), http.MethodPost, "/v1/auth/step-up/options", map[string]any{"request": req,
		"request_hash": base64.RawURLEncoding.EncodeToString(h[:]), "summary": "trust me"})
	if r.code != http.StatusOK {
		t.Fatalf("right hash: %d %s", r.code, r.body)
	}
}

// A step-up's details come back with its options, in the page's language when the gateway translates them (a
// pseudo-locale here: kelso ships English only).
func TestStepUpOptionsCarryTheDetails(t *testing.T) {
	en := []string{"This loosens what agents may do:", "- permissions.write is looser"}
	w := newWorld(t, func(c *httpapi.Config) {
		c.LocaliseStepUpDetails = func(locale string, lines []string) []string {
			if locale != "xx" {
				return lines
			}
			return []string{"[xx] heading", "- [xx] write"}
		}
	})
	w.passkeys.Details = func(req core.StepUpRequest) []string {
		if req.Route == "/v1/admin/permissions" {
			return en
		}
		return nil
	}
	ask := func(route, query string) map[string]any {
		t.Helper()
		body := map[string]any{"shortcut": "full-access"}
		raw, _ := json.Marshal(body)
		h, _ := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w.wsp), Method: "PUT", Route: route, Params: map[string]string{}, Body: raw})
		req := map[string]any{"workspace": string(w.wsp), "method": "PUT", "route": route, "params": map[string]string{}, "body": body, "expected_version": nil}
		r := w.send(w.principal(), http.MethodPost, "/v1/auth/step-up/options"+query, map[string]any{"request": req,
			"request_hash": base64.RawURLEncoding.EncodeToString(h[:]), "summary": "s"})
		if r.code != http.StatusOK {
			t.Fatalf("%s%s: %d %s", route, query, r.code, r.body)
		}
		var out map[string]any
		_ = json.Unmarshal(r.body, &out)
		return out
	}
	lines := func(v any) []string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	if got := ask("/v1/admin/permissions", ""); !slices.Equal(lines(got["details"]), en) {
		t.Fatalf("en: %v", got)
	}
	if got := ask("/v1/admin/permissions", "?locale=xx"); !slices.Equal(lines(got["details"]), []string{"[xx] heading", "- [xx] write"}) {
		t.Fatalf("xx: %v", got)
	}
}

func TestInternalErrorsCarryNoDetail(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(), http.MethodGet, "/.well-known/kelso", nil) // no discovery source wired
	p := r.problem()
	if r.code != http.StatusInternalServerError || p["code"] != "internal" || p["detail"] != nil {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), "not available") {
		t.Fatal("internal cause leaked")
	}
}

func TestPolicyActivationFlow(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(), http.MethodPost, "/v1/admin/policies", map[string]any{"source": "version: 1\n"})
	if r.code != http.StatusCreated {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	var v gen.PolicyVersion
	r.json(&v)
	r = w.send(w.principal(), http.MethodPost, "/v1/admin/policies/1/activate", nil)
	if r.code != http.StatusOK {
		t.Fatalf("activate: %d %s", r.code, r.body)
	}
	r = w.send(w.principal(), http.MethodGet, "/v1/admin/policies/active", nil)
	if r.code != http.StatusOK || r.h.Get("ETag") == "" {
		t.Fatalf("active: %d %v %s", r.code, r.h, r.body)
	}
}

// The editor's routes: check returns the store's problem or lint findings, draft-rule passes the structured rule on
// and returns the new draft; both need admin:policy.
func TestPolicyCheckAndDraftRule(t *testing.T) {
	w := newWorld(t)
	w.pstore.CheckResult = core.PolicyCheck{Valid: true, Lint: []core.PolicyLint{{Code: "principal_app_name", Path: "rules[0].match.principal.app",
		Line: 4, Message: "m", Fix: &core.PolicyLintFix{Value: "bot", Replacement: "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}
	r := w.send(w.principal(), http.MethodPost, "/v1/admin/policies/check", map[string]any{"source": "version: 1\n"})
	var c gen.PolicyCheck
	r.json(&c)
	if r.code != http.StatusOK || !c.Valid || len(c.Lint) != 1 || c.Lint[0].Line == nil || *c.Lint[0].Line != 4 || c.Lint[0].Fix == nil {
		t.Fatalf("check: %d %s", r.code, r.body)
	}
	r = w.send(w.principal(), http.MethodPost, "/v1/admin/policies/draft-rule", map[string]any{"source": "version: 1\n",
		"connection": "github-org", "kind": "allow_op", "op": "github.search.code"})
	var d gen.PolicyDraft
	r.json(&d)
	if r.code != http.StatusOK || d.Rule != "allow_op-github.search.code" || !strings.Contains(d.Source, "github-org") || d.Lint == nil {
		t.Fatalf("draft: %d %s", r.code, r.body)
	}
	r = w.send(w.principal(), http.MethodPost, "/v1/admin/policies/draft-rule", map[string]any{"connection": "github-org", "kind": "allow_all"})
	if r.code != http.StatusBadRequest {
		t.Fatalf("draft with an unknown kind: %d %s", r.code, r.body)
	}
	for _, path := range []string{"/v1/admin/policies/check", "/v1/admin/policies/draft-rule"} {
		r = w.send(w.principal(core.ScopeOpsRead), http.MethodPost, path, map[string]any{"source": "version: 1\n", "connection": "c", "kind": "read_only"})
		if r.code != http.StatusForbidden {
			t.Fatalf("%s without admin:policy: %d %s", path, r.code, r.body)
		}
	}
}

func TestCatalogPreviewsOutcomes(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(), http.MethodGet, "/v1/catalog", nil)
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var c gen.Catalog
	r.json(&c)
	seen := map[string]gen.CatalogOpConnectionsOutcome{}
	for _, op := range c.Ops {
		if len(op.Connections) != 1 {
			t.Fatalf("op %s connections %+v", op.Id, op.Connections)
		}
		seen[op.Id] = op.Connections[0].Outcome
	}
	if seen["github.repo.get"] != gen.CatalogOpConnectionsOutcomeAllow || seen["github.issue.comment.create"] != gen.CatalogOpConnectionsOutcomeAsk {
		t.Fatalf("outcomes %v", seen)
	}
}

// The catalog carries an ETag; If-None-Match with it is a 304 without a body, any other tag a full catalog.
func TestCatalogETag(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	r := w.send(p, http.MethodGet, "/v1/catalog", nil)
	etag := r.h.Get("ETag")
	if r.code != http.StatusOK || !strings.HasPrefix(etag, `"`) {
		t.Fatalf("%d etag %q", r.code, etag)
	}
	if !slices.Contains(r.h.Values("Vary"), "Kelso-View") {
		t.Fatalf("Vary %q: the catalog depends on the view", r.h.Values("Vary"))
	}
	if again := w.send(p, http.MethodGet, "/v1/catalog", nil); again.h.Get("ETag") != etag {
		t.Fatalf("the same catalog has another ETag: %q %q", again.h.Get("ETag"), etag)
	}
	nm := w.send(p, http.MethodGet, "/v1/catalog", nil, "If-None-Match", etag)
	if nm.code != http.StatusNotModified || len(nm.body) != 0 || nm.h.Get("ETag") != etag || !slices.Contains(nm.h.Values("Vary"), "Kelso-View") {
		t.Fatalf("If-None-Match: %d %q %q", nm.code, nm.body, nm.h.Get("ETag"))
	}
	if other := w.send(p, http.MethodGet, "/v1/catalog", nil, "If-None-Match", `"stale"`); other.code != http.StatusOK || len(other.body) == 0 {
		t.Fatalf("a stale tag: %d", other.code)
	}
}

func TestAdminRoutesWithoutAdminAreUnavailable(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(core.ScopeAdminBrokers), http.MethodGet, "/v1/admin/brokers", nil)
	if r.code != http.StatusInternalServerError {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

// Navigational GETs (discovery, metadata, the authorization endpoint, the OAuth callback) can't carry the client
// header: a signed-in browser reaches them with its cookie only. Every other cookie request still needs it.
func TestNavigationalGetsSkipTheClientHeader(t *testing.T) {
	w := newWorld(t)
	cookie := "Cookie"
	session := core.WebSessionCookie + "=x"
	for _, path := range []string{
		"/.well-known/kelso", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/v1",
		"/oauth2/jwks", "/oauth/callback?state=a.b.c&code=x",
		"/oauth2/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&code_challenge=" +
			strings.Repeat("a", 43) + "&code_challenge_method=S256&resource=https%3A%2F%2Fgw.test%2Fv1",
	} {
		r := w.do(http.MethodGet, path, nil, cookie, session)
		if strings.Contains(string(r.body), client+" header is required") {
			t.Fatalf("%s: refused by the CSRF check: %d %s", path, r.code, r.body)
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v1/me"}, {http.MethodPost, "/oauth2/authorize"}, {http.MethodPost, "/.well-known/kelso"},
	} {
		r := w.do(c.method, c.path, nil, cookie, session)
		if r.code == http.StatusOK {
			t.Fatalf("%s %s with a cookie and no %s: %d", c.method, c.path, client, r.code)
		}
	}
	if r := w.do(http.MethodGet, "/v1/me", nil, cookie, session); !strings.Contains(string(r.body), client+" header is required") {
		t.Fatalf("/v1/me with a cookie only: %d %s", r.code, r.body)
	}
}

// The token and revocation endpoints are back-channel: a registered app's server posts to them without the
// Kelso-Client header (accepted and logged when present). With a cookie the header is still required.
func TestOAuthBackChannelSkipsTheClientHeader(t *testing.T) {
	w := newWorld(t)
	form := func(path string, hdr ...string) resp {
		return w.do(http.MethodPost, path, "grant_type=refresh_token&refresh_token=x&token=x",
			append([]string{"Content-Type", "application/x-www-form-urlencoded"}, hdr...)...)
	}
	for _, path := range []string{"/oauth2/token", "/oauth2/revoke"} {
		for _, hdr := range [][]string{nil, {client, "board"}} {
			r := form(path, hdr...)
			if strings.Contains(string(r.body), client+" header is required") {
				t.Fatalf("%s %v: refused by the CSRF check: %d %s", path, hdr, r.code, r.body)
			}
		}
		r := form(path, "Cookie", core.WebSessionCookie+"=x")
		if !strings.Contains(string(r.body), client+" header is required") {
			t.Fatalf("%s with a cookie and no %s: %d %s", path, client, r.code, r.body)
		}
	}
}

// An approved call's output goes to the principal that made the call only: with an asynchronous executor the
// requester's wait still finds it (it is stored before the approval turns executed), and another principal's wait on
// the same approval sees the status, never the result.
func TestApprovedResultsGoToTheRequesterOnly(t *testing.T) {
	var uses atomic.Int32
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.Executor = func(fn func()) { go fn() }
		cfg.Used = func(context.Context, core.Principal) { uses.Add(1) }
	})
	w.router.Func = okComment
	me := w.principal()
	r := w.send(me, http.MethodPost, "/v1/connections/work-github/ops/github.issue.comment.create",
		map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	var ar gen.ApprovalRequired
	r.json(&ar)
	id := ar.Approval.Id
	r = w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}})
	var st gen.ApprovalStatement
	r.json(&st)
	if r = w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": assertionJSON()}); r.code != http.StatusOK {
		t.Fatalf("decide: %d %s", r.code, r.body)
	}
	other := me
	other.ID = core.PrincipalID(ids.New(ids.PrefixUser))
	other.Chain = core.Chain{IDs: []core.PrincipalID{me.Chain.Root(), other.ID}}
	uses.Store(0)
	var wt gen.ApprovalWait
	if r = w.send(other, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil); r.code == http.StatusOK {
		r.json(&wt)
		if wt.Result != nil || wt.Problem != nil {
			t.Fatalf("another principal took the result: %s", r.body)
		}
	}
	if uses.Load() != 0 {
		t.Fatal("a wait that hands out a status is use")
	}
	r = w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil)
	wt = gen.ApprovalWait{}
	r.json(&wt)
	if r.code != http.StatusOK || wt.Approval.Status != gen.ApprovalStatusExecuted || wt.Result == nil {
		t.Fatalf("requester's wait: %d %s", r.code, r.body)
	}
	if n := uses.Load(); n != 1 { // what a client that only fetches results lives by
		t.Fatalf("handing out the result was %d uses", n)
	}
}

// An access that ends while a waited result is made ready gets the refusal. The result stays for a caller with access, also
// a value that is handed out once.
func TestAWaitedResultNeedsTheAccessToTheEnd(t *testing.T) {
	var results *pipeline.Results
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.Approvals, results = &endingAccess{ApprovalService: cfg.Approvals}, cfg.Results
	})
	const op, value = "kelso.content.release", "the value"
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: &fakes.Catalog{}, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: w.approvals, Filter: &fakes.ContentFilter{}, Audit: w.audit, Results: results,
		Tx: func(_ context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
		InternalOps: core.InternalOps{op + "@1": fakes.InternalOp(func(core.Approval) ([]byte, error) {
			return json.Marshal(value)
		})}})
	if err != nil {
		t.Fatal(err)
	}
	me := w.principal()
	a, err := w.approvals.Hold(t.Context(), core.HoldRequest{Origin: core.OfNoService(), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte{1},
		Descriptor: core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionRelease, Principal: me,
			Op: &core.OpRef{ID: op, Version: 1, Kind: "read"}}, Input: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	other := me
	other.ID, other.Chain = "usr_approver", core.Chain{IDs: []core.PrincipalID{"usr_approver"}}
	if _, err := w.approvals.Decide(t.Context(), other, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: "approve",
		Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pl.ExecuteApproved(t.Context(), w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	path := "/v1/approvals/" + string(a.ID) + "/wait?timeout=5"
	if r := w.send(me, http.MethodGet, path, nil); r.code != http.StatusUnauthorized || strings.Contains(string(r.body), value) {
		t.Fatalf("after the access ended: %d %s", r.code, r.body)
	}
	if r := w.send(me, http.MethodGet, path, nil); r.code != http.StatusOK || !strings.Contains(string(r.body), value) {
		t.Fatalf("with access: %d %s", r.code, r.body)
	}
	if r := w.send(me, http.MethodGet, path, nil); r.code != http.StatusOK || strings.Contains(string(r.body), value) {
		t.Fatalf("a second time: %d %s", r.code, r.body)
	}
}

// endingAccess is an approval service whose second Wait finds that the caller's access has ended.
type endingAccess struct {
	core.ApprovalService
	waits int
}

func (a *endingAccess) Wait(ctx context.Context, p core.Principal, id core.ApprovalID, d time.Duration) (core.Approval, core.ApprovalAccess, error) {
	if a.waits++; a.waits == 2 {
		return core.Approval{}, core.ApprovalAccess{}, kelso.New(problem.Unauthenticated, "")
	}
	return a.ApprovalService.Wait(ctx, p, id, d)
}

// The owner's web session, where they approve, shares the leaf of their own CLI's calls: its wait on the approval shows
// the status and leaves the result for the CLI that made the call.
func TestTheAdminsWaitLeavesTheResultToTheCLI(t *testing.T) {
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Executor = func(fn func()) { go fn() } })
	w.router.Func = okComment
	me := w.principal()
	r := w.send(me, http.MethodPost, "/v1/connections/work-github/ops/github.issue.comment.create",
		map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	var ar gen.ApprovalRequired
	r.json(&ar)
	id := ar.Approval.Id
	r = w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}})
	var st gen.ApprovalStatement
	r.json(&st)
	if r = w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": assertionJSON()}); r.code != http.StatusOK {
		t.Fatalf("decide: %d %s", r.code, r.body)
	}
	web := me
	web.WebSession = "wss_admin"
	var wt gen.ApprovalWait
	if r = w.send(web, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil); r.code == http.StatusOK {
		r.json(&wt)
		if wt.Result != nil || wt.Problem != nil {
			t.Fatalf("the admin's wait took the CLI's result: %s", r.body)
		}
	}
	r = w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil)
	wt = gen.ApprovalWait{}
	r.json(&wt)
	if r.code != http.StatusOK || wt.Approval.Status != gen.ApprovalStatusExecuted || wt.Result == nil {
		t.Fatalf("the CLI's wait: %d %s", r.code, r.body)
	}
}

// An app holding approvals:wait (and no other approvals scope) waits on its own held call and gets its result. Its
// user, whose leaf the app's token shares and on whose authority it acts, reads the result too, without using it up:
// the app's wait still gets it.
func TestAppWaitsOnItsOwnApproval(t *testing.T) {
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Executor = func(fn func()) { go fn() } })
	w.router.Func = okComment
	me := w.principal()
	app := me
	app.App, app.ClientID = "app_board00000000000000000000", "app_board00000000000000000000"
	app.Scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsWait}
	r := w.send(app, http.MethodPost, "/v1/connections/work-github/ops/github.issue.comment.create",
		map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	if r.code != http.StatusAccepted {
		t.Fatalf("the app's call: %d %s", r.code, r.body)
	}
	var ar gen.ApprovalRequired
	r.json(&ar)
	id := ar.Approval.Id
	r = w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}})
	var st gen.ApprovalStatement
	r.json(&st)
	if r = w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": assertionJSON()}); r.code != http.StatusOK {
		t.Fatalf("decide: %d %s", r.code, r.body)
	}
	var wt gen.ApprovalWait
	if r = w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil); r.code != http.StatusOK {
		t.Fatalf("the user's wait: %d %s", r.code, r.body)
	}
	if r.json(&wt); wt.Result == nil {
		t.Fatalf("the user's wait has no result: %s", r.body)
	}
	r = w.send(app, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil)
	wt = gen.ApprovalWait{}
	r.json(&wt)
	if r.code != http.StatusOK || wt.Approval.Status != gen.ApprovalStatusExecuted || wt.Result == nil {
		t.Fatalf("the app's wait: %d %s", r.code, r.body)
	}
}

type proofFunc func() (string, error)

func (f proofFunc) VerifyProof(context.Context, string, string, string) (string, error) { return f() }

// A web-session proof refused only for its server nonce is answered with use_dpop_nonce and a fresh DPoP-Nonce, so
// the browser retries; any other refusal is invalid_dpop_proof.
func TestSessionProofsWithoutTheNonceAskForIt(t *testing.T) {
	errNonce := errors.New("nonce")
	for _, c := range []struct {
		err   error
		nonce bool
	}{{errNonce, true}, {errors.New("bad proof"), false}} {
		w := newWorld(t)
		v := httpapi.NonceSignal(proofFunc(func() (string, error) { return "", c.err }),
			func(err error) bool { return errors.Is(err, errNonce) })
		w.authn.Func = func(r *http.Request) (core.Principal, error) {
			if _, err := v.VerifyProof(r.Context(), "proof", r.Method, "https://gw.test/v1/me"); err != nil {
				return core.Principal{}, kelso.New(problem.InvalidDPoP, "")
			}
			return w.principal(), nil
		}
		r := w.do(http.MethodGet, "/v1/me", nil, "Cookie", core.WebSessionCookie+"=x", client, "web")
		got := strings.Contains(r.h.Get("WWW-Authenticate"), "use_dpop_nonce")
		if r.code != http.StatusUnauthorized || got != c.nonce || (c.nonce && r.h.Get("DPoP-Nonce") == "") {
			t.Fatalf("%v: %d %v %s", c.err, r.code, r.h, r.body)
		}
	}
}

// The ceremonies that start a web session are limited per client address, IPv6 by /64: the passkey ones and the
// upstream sign-in's begin (each begin stores a request and seals a key, and may fetch the provider's discovery).
func TestSignInCeremoniesAreRateLimited(t *testing.T) {
	for _, path := range []string{"/v1/auth/sign-in/options", "/v1/auth/upstream/begin"} {
		w := newWorld(t, func(cfg *httpapi.Config) { cfg.CeremonyLimit = &httpapi.RateLimit{Burst: 2, Every: time.Hour} })
		for i := range 3 {
			r := w.do(http.MethodPost, path, map[string]any{}, client, "web")
			if limited := r.code == http.StatusTooManyRequests; limited != (i == 2) {
				t.Fatalf("%s request %d: %d %s", path, i, r.code, r.body)
			}
		}
	}
}

type recordingAudit struct {
	*fakes.AuditLog
	queries []core.AuditQuery
}

func (r *recordingAudit) List(ctx context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	r.queries = append(r.queries, q)
	return r.AuditLog.List(ctx, wsp, q)
}

// audit:read alone reads the caller's own chain; the whole log needs admin:audit. TestAuditRead (12 API): a person with
// audit:read reads the workspace log; an agent reads only its own entries and the approvals it may see, whatever its
// scopes.
func TestAuditRead(t *testing.T) {
	rec := &recordingAudit{AuditLog: &fakes.AuditLog{}}
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Audit = rec })
	last := func() core.PrincipalID { return rec.queries[len(rec.queries)-1].Principal }
	for _, kind := range []core.PrincipalKind{ids.KindUser, ids.KindDevice} {
		person := w.principal(core.ScopeAuditRead)
		person.Kind = kind
		if r := w.send(person, http.MethodGet, "/v1/audit/entries", nil); r.code != http.StatusOK || last() != "" {
			t.Fatalf("%s: %d %s (principal %q)", kind, r.code, r.body, last())
		}
		if r := w.send(person, http.MethodGet, "/v1/audit/entries?principal=usr_someoneelse0000000000", nil); r.code != http.StatusOK ||
			last() != "usr_someoneelse0000000000" {
			t.Fatalf("%s, another principal's entries: %d %s", kind, r.code, r.body)
		}
	}
	agent := w.principal(core.ScopeAuditRead, core.ScopeAdminAudit) // even admin:audit gives an agent nothing more
	agent.Kind, agent.ID = ids.KindAgent, "agt_reader000000000000000"
	agent.Chain = core.Chain{IDs: []core.PrincipalID{w.user, agent.ID}}
	if r := w.send(agent, http.MethodGet, "/v1/audit/entries", nil); r.code != http.StatusOK || last() != agent.ID {
		t.Fatalf("agent: %d %s (principal %q)", r.code, r.body, last())
	}
	for _, other := range []core.PrincipalID{w.user, "usr_someoneelse0000000000"} {
		if r := w.send(agent, http.MethodGet, "/v1/audit/entries?principal="+string(other), nil); r.code != http.StatusForbidden {
			t.Fatalf("agent reading %s: %d %s", other, r.code, r.body)
		}
	}
	if r := w.send(agent, http.MethodGet, "/v1/audit/approvals/apr_nope", nil); r.code != http.StatusNotFound {
		t.Fatalf("evidence of an approval the agent can't see: %d", r.code)
	}
}

// evidenceAudit is an audit log whose every approval has the decision d.
type evidenceAudit struct {
	*fakes.AuditLog
	d core.ApprovalDecisionEvidence
}

func (e evidenceAudit) ApprovalEvidence(_ context.Context, _ core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	return core.ApprovalEvidence{Approval: apr, Decisions: []core.ApprovalDecisionEvidence{e.d}}, nil
}

// The approval evidence holds the approver's ID token for a person who reads the audit log only: an agent, or an app
// even when it acts as that person, gets the decision without it. Passkey evidence is everyone's who sees the approval.
func TestApprovalEvidenceKeepsTheIDTokenFromAgentsAndApps(t *testing.T) {
	const token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJvd25lciJ9.c2lnbmF0dXJl"
	st := approvalStatement(t, "apr_x", "github.issue.comment.create@1", nil)
	upstream := evidence.DecisionEvidence{{Upstream: &evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream,
		ST: st, Who: "usr_alice", CID: "cch_1", Iss: "https://idp.test", Sub: "owner", IDT: token}}}
	passkey := evidence.DecisionEvidence{{WebAuthn: &evidence.Evidence{ST: st, Who: "usr_alice", Cred: []byte{1},
		WA: evidence.Assertion{AD: []byte{2}, CDJ: []byte("{}"), Sig: []byte{3}}}}}
	for _, method := range []struct {
		name  string
		set   evidence.DecisionEvidence
		token bool
	}{{"identity provider", upstream, true}, {"passkey", passkey, false}} {
		enc, err := method.set.Encode()
		if err != nil {
			t.Fatal(err)
		}
		entry, err := json.Marshal(audit.ApprovalDecided("wsp_x", "apr_x", "usr_alice", "approve", st, enc, nil, time.Now(), nil).Fields)
		if err != nil {
			t.Fatal(err)
		}
		rec := core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}} // an entry from before the split
		if method.token {
			rec.Entry, rec.Content, rec.ContentSalt = json.RawMessage(`{"approval":"apr_x"}`), entry, []byte{2}
		}
		w := newWorld(t, func(cfg *httpapi.Config) {
			cfg.Audit = evidenceAudit{&fakes.AuditLog{}, core.ApprovalDecisionEvidence{Seq: 1, Statement: st, Evidence: enc, Entry: rec}}
		})
		w.policy.Func = nil // writes ask
		person := w.principal()
		agent := w.principal(core.ScopeAuditRead, core.ScopeOpsRead, core.ScopeOpsWrite)
		agent.Kind, agent.ID = ids.KindAgent, "agt_reader000000000000000"
		agent.Chain = core.Chain{IDs: []core.PrincipalID{w.user, agent.ID}}
		app := w.principal(core.ScopeAuditRead, core.ScopeOpsRead, core.ScopeOpsWrite)
		app.App = "app_board"
		for _, c := range []struct {
			name string
			p    core.Principal
			gets bool // the ID token
		}{{"person", person, true}, {"agent", agent, false}, {"app acting as the person", app, false}} {
			var held gen.ApprovalRequired
			w.send(c.p, http.MethodPost, commentPath, comment("LGTM")).json(&held)
			var got gen.ApprovalEvidence
			r := w.send(c.p, http.MethodGet, "/v1/audit/approvals/"+held.Approval.Id, nil)
			r.json(&got)
			if r.code != http.StatusOK || len(got.Decisions) != 1 {
				t.Fatalf("%s, %s: %d %s", method.name, c.name, r.code, r.body)
			}
			d := got.Decisions[0]
			whole := c.gets || !method.token
			if b, err := base64.RawURLEncoding.DecodeString(d.Evidence); err != nil || (len(b) > 0) != whole ||
				(whole && !bytes.Equal(b, enc)) {
				t.Errorf("%s, %s: evidence %q %v", method.name, c.name, d.Evidence, err)
			}
			shown := (*d.Entry.Entry)["evidence"]
			if method.token {
				shown = (*d.Entry.Content)["evidence"]
			}
			if (shown != nil) != whole || (d.Entry.Salt != nil) != whole || (d.Entry.Redacted == nil) != whole ||
				(d.Entry.ContentSalt != nil) != (whole && method.token) {
				t.Errorf("%s, %s: entry %+v", method.name, c.name, d.Entry)
			}
		}
	}
}

// The route shows the statement of a repository file's download to a person who reads the log and to who may decide the
// approval, not to its requester, who sees the approval.
func TestApprovalEvidenceForRequesterAndDecider(t *testing.T) {
	const blob = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
	var d core.ApprovalDecisionEvidence
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Audit = evidenceOf{&fakes.AuditLog{}, &d} })
	w.policy.Func = nil // writes ask
	agent := w.principal(core.ScopeAuditRead, core.ScopeOpsRead, core.ScopeOpsWrite)
	agent.Kind, agent.ID = ids.KindAgent, "agt_reader000000000000000"
	agent.Chain = core.Chain{IDs: []core.PrincipalID{w.user, agent.ID}}
	var held gen.ApprovalRequired
	w.send(agent, http.MethodPost, commentPath, comment("LGTM")).json(&held)
	st := approvalStatement(t, held.Approval.Id, "github.file.download@1", map[string]string{"owner": "acme", "name": "web", "sha": blob})
	entry, err := json.Marshal(audit.ApprovalDecided("wsp_x", core.ApprovalID(held.Approval.Id), "usr_alice", "approve", st, nil, nil, time.Now(), nil).Fields)
	if err != nil {
		t.Fatal(err)
	}
	d = core.ApprovalDecisionEvidence{Seq: 1, Statement: st, Entry: core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}}}
	app := w.principal(core.ScopeAuditRead)
	app.App = "app_board" // may decide it: the fake lets the root's own token
	for _, c := range []struct {
		name  string
		p     core.Principal
		whole bool
	}{{"the requester", agent, false}, {"an app that may decide", app, true}, {"a person", w.principal(core.ScopeAuditRead), true}} {
		r := w.send(c.p, http.MethodGet, "/v1/audit/approvals/"+held.Approval.Id, nil)
		var got gen.ApprovalEvidence
		r.json(&got)
		if r.code != http.StatusOK || len(got.Decisions) != 1 {
			t.Fatalf("%s: %d %s", c.name, r.code, r.body)
		}
		x := got.Decisions[0]
		if (x.Statement != "") != c.whole || ((*x.Entry.Entry)["statement"] != nil) != c.whole || (x.Entry.Salt != nil) != c.whole ||
			(x.Entry.Redacted == nil) != c.whole {
			t.Errorf("%s: %s", c.name, r.body)
		}
	}
}

func approvalStatement(t *testing.T, apr, op string, bind map[string]string) []byte {
	t.Helper()
	if bind == nil {
		bind = map[string]string{}
	}
	st, err := evidence.Statement{V: evidence.Version, Wsp: "wsp_x", Aid: apr, Nonce: make([]byte, 16), Iat: 1, Exp: 2, Brk: "brk_x",
		Con: "con_x", Op: op, Eff: []string{}, Root: "usr_alice", Ch: make([]byte, 32), DH: make([]byte, 32), Bind: bind, N: 1,
		Dec: evidence.DecisionApprove}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// evidenceOf is an audit log whose every approval has the decision d points to.
type evidenceOf struct {
	*fakes.AuditLog
	d *core.ApprovalDecisionEvidence
}

func (e evidenceOf) ApprovalEvidence(ctx context.Context, wsp core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	return evidenceAudit{e.AuditLog, *e.d}.ApprovalEvidence(ctx, wsp, apr)
}

// The route applies the personal-connection rule to the person who asks: a decision about another member's personal
// connection reaches an admin with audit:read as metadata only, its owner whole.
func TestApprovalEvidenceOfAPersonalConnection(t *testing.T) {
	entry, err := json.Marshal(audit.ApprovalDecided("wsp_x", "apr_x", "usr_alice", "approve", []byte{0xa0}, nil, nil, time.Now(),
		map[string]any{"connection": "con_mine"}).Fields)
	if err != nil {
		t.Fatal(err)
	}
	members := &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{}}
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.AuditMembers = members
		cfg.Audit = evidenceAudit{&fakes.AuditLog{}, core.ApprovalDecisionEvidence{Seq: 1, Statement: []byte{0xa0},
			Entry: core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}}}}
	})
	admin := w.principal(core.ScopeAuditRead, core.ScopeAdminAudit)
	for owner, whole := range map[core.UserID]bool{core.UserID(w.user): true, "usr_someoneelse0000000000": false} {
		members.Owners["con_mine"] = owner
		var got gen.ApprovalEvidence
		r := w.send(admin, http.MethodGet, "/v1/audit/approvals/apr_x", nil)
		r.json(&got)
		if r.code != http.StatusOK || len(got.Decisions) != 1 {
			t.Fatalf("%s: %d %s", owner, r.code, r.body)
		}
		d := got.Decisions[0]
		if (d.Statement != "") != whole || (d.Entry.Salt != nil) != whole || (d.Entry.Redacted == nil) != whole ||
			((*d.Entry.Entry)["statement"] != nil) != whole {
			t.Errorf("owner %s: %+v", owner, d)
		}
	}
}

// Without a way to tell whose connection an entry is on, or for whom its content came, the log can't be redacted, so the API isn't
// served.
func TestNewNeedsWhatRedactsTheLog(t *testing.T) {
	var cfg httpapi.Config
	newWorld(t, func(c *httpapi.Config) { cfg = *c })
	if _, err := httpapi.New(cfg); err != nil {
		t.Fatal(err)
	}
	for name, without := range map[string]func(*httpapi.Config){
		"AuditMembers": func(c *httpapi.Config) { c.AuditMembers = nil }, "Consents": func(c *httpapi.Config) { c.Consents = nil },
	} {
		c := cfg
		without(&c)
		if _, err := httpapi.New(c); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a server without %s: %v", name, err)
		}
	}
}

// The list's time filters reach the audit log as given; a time that isn't RFC 3339 is a 400.
func TestAuditListTimeFilters(t *testing.T) {
	rec := &recordingAudit{AuditLog: &fakes.AuditLog{}}
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Audit = rec })
	r := w.send(w.principal(core.ScopeAuditRead), http.MethodGet,
		"/v1/audit/entries?since=2026-12-01T00:00:00Z&until=2026-12-02T12:00:00%2B01:00", nil)
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	q := rec.queries[len(rec.queries)-1]
	if !q.Since.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) || !q.Until.Equal(time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("since %v, until %v", q.Since, q.Until)
	}
	if r := w.send(w.principal(core.ScopeAuditRead), http.MethodGet, "/v1/audit/entries?since=yesterday", nil); r.code != http.StatusBadRequest {
		t.Fatalf("a malformed since: %d %s", r.code, r.body)
	}
}

// Requests refused before the pipeline are audited: no credentials, a missing client header, a missing scope.
func TestRefusalsBeforeThePipelineAreAudited(t *testing.T) {
	var got []core.AuditEntry
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.Refusals = func(ctx context.Context, e core.AuditEntry) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("the entry's write has no time limit")
			}
			got = append(got, e)
			return nil
		}
	})
	w.do(http.MethodGet, "/v1/me", nil, "X-Fake-Unauthenticated", "1")
	w.do(http.MethodPost, "/v1/auth/sign-out", map[string]any{})
	p := w.principal(core.ScopeOpsRead)
	p.Access = "fam_root"
	w.send(p, http.MethodGet, "/v1/audit/entries", nil)
	want := []struct {
		kind core.AuditKind
		code string
	}{{core.AuditAuth, "unauthenticated"}, {core.AuditAuth, "unauthenticated"}, {core.AuditRefusal, "insufficient_scope"}}
	if len(got) != len(want) {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	for i, e := range got {
		ref, _ := e.Fields["refusal"].(map[string]any)
		if e.Event != httpapi.EventRequestRefused || e.Kind != want[i].kind || ref["code"] != want[i].code ||
			e.Fields["client_addr"] != "192.0.2.10" {
			t.Fatalf("entry %d: %+v", i, e)
		}
	}
	if got[2].Fields["principal"] == nil || got[2].Fields["access"] != "fam_root" {
		t.Fatalf("the scope refusal doesn't name the principal and its access: %v", got[2].Fields)
	}
}

// Refusals of authenticated callers behind one address are logged per caller, in the caller's workspace: one app that keeps
// failing, or several, must not hide what a stranger or another workspace is refused there, and a stranger's flood must
// not hide theirs. More agents of the same user and app get no more entries.
func TestRefusalAuditBudgets(t *testing.T) {
	var got []core.AuditEntry
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.Refusals = func(_ context.Context, e core.AuditEntry) error { got = append(got, e); return nil }
	})
	burst := httpapi.DefaultRefusalAuditLimit.Burst // the clock stands still, so no bucket refills
	refused := func(p *core.Principal, wantIn core.WorkspaceID, want int, what string) {
		t.Helper()
		got = nil
		for range burst + 5 {
			r := resp{}
			if p == nil {
				r = w.do(http.MethodGet, "/v1/me", nil, "X-Fake-Unauthenticated", "1")
			} else {
				r = w.send(*p, http.MethodPost, "/v1/watches", map[string]any{}) // class any, and p lacks the scope
			}
			if r.code != http.StatusUnauthorized && r.code != http.StatusForbidden {
				t.Fatalf("%s: %d %s", what, r.code, r.body)
			}
		}
		if len(got) != want {
			t.Fatalf("%s: %d entries, want %d", what, len(got), want)
		}
		for _, e := range got {
			if e.Workspace != wantIn {
				t.Fatalf("%s: logged in %s, want %s", what, e.Workspace, wantIn)
			}
		}
	}
	p := w.principal(core.ScopeCatalogRead)
	p.App = "app_a"
	refused(&p, w.wsp, burst, "an app")
	agent := p
	agent.ID, agent.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
	agent.Chain = core.Chain{IDs: []core.PrincipalID{p.ID, agent.ID}}
	refused(&agent, w.wsp, 0, "its agent")
	app := p
	app.App = "app_b"
	refused(&app, w.wsp, burst, "the user's other app")
	foreign := p // the same user id in another workspace, which only a test can have
	foreign.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	refused(&foreign, foreign.Workspace, burst, "another workspace's caller")
	refused(nil, w.wsp, burst, "a stranger at the same address")
	app.App = "app_c"
	refused(&app, w.wsp, burst, "an app after the stranger")
}

// stubAdmin answers nothing; a handler that reaches it after the step-up check fails the test.
type stubAdmin struct {
	httpapi.Admin
	reached *bool
	begun   string // the one OAuth state the gateway handed out
}

func (a stubAdmin) OAuthStateBegun(_ context.Context, state string) bool { return state == a.begun }

func (a stubAdmin) CreateConnection(context.Context, gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	*a.reached = true
	return nil, kelso.New(problem.NotFound, "stub")
}

func (a stubAdmin) BeginConnectionOAuth(context.Context, gen.BeginConnectionOAuthRequestObject) (gen.BeginConnectionOAuthResponseObject, error) {
	*a.reached = true
	return nil, kelso.New(problem.NotFound, "stub")
}

func (a stubAdmin) GetConnectionOAuthFlow(context.Context, gen.GetConnectionOAuthFlowRequestObject) (gen.GetConnectionOAuthFlowResponseObject, error) {
	*a.reached = true
	return nil, kelso.New(problem.NotFound, "stub")
}

func (a stubAdmin) OauthCallback(context.Context, gen.OauthCallbackRequestObject) (gen.OauthCallbackResponseObject, error) {
	*a.reached = true
	return nil, kelso.New(problem.OAuthStateUnknown, "")
}

// The connection OAuth callback is public and a state the gateway didn't hand out goes to a broker, so it is limited
// per client address and over all addresses together.
func TestOAuthCallbackIsRateLimited(t *testing.T) {
	reached := false
	w := newWorld(t, func(cfg *httpapi.Config) {
		cfg.Admin = stubAdmin{reached: &reached}
		cfg.CallbackLimit = &httpapi.RateLimit{Burst: 2, Every: time.Hour}
	})
	for i := range 3 {
		reached = false
		r := w.do(http.MethodGet, "/oauth/callback?state=brk_x.con_x.s&code=c", nil)
		// A navigation: every answer is the web admin's result page, with the problem code only.
		want := "/oauth-done?reason=oauth_state_unknown&result=error"
		if i == 2 {
			want = "/oauth-done?reason=rate_limited&result=error"
		}
		if loc := r.h.Get("Location"); r.code != http.StatusSeeOther || loc != want || reached == (i == 2) {
			t.Fatalf("request %d: %d %s (reached the admin: %v)", i, r.code, loc, reached)
		}
	}

	w = newWorld(t, func(cfg *httpapi.Config) {
		cfg.Admin = stubAdmin{reached: &reached, begun: "brk_x.con_x.begun"}
		cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
	})
	global := httpapi.DefaultCallbackGlobalLimit.Burst
	for i := range global + 1 {
		r := w.do(http.MethodGet, "/oauth/callback?state=brk_x.con_x.s&code=c", nil,
			"X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i%250+1))
		if limited := strings.Contains(r.h.Get("Location"), "reason=rate_limited"); limited != (i == global) {
			t.Fatalf("request %d from many addresses: %d %s", i, r.code, r.h.Get("Location"))
		}
	}
	// A person who comes back with a state the gateway handed out gets through the flood.
	r := w.do(http.MethodGet, "/oauth/callback?state=brk_x.con_x.begun&code=c", nil, "X-Forwarded-For", "203.0.113.1")
	if strings.Contains(r.h.Get("Location"), "reason=rate_limited") {
		t.Fatalf("a begun flow during a flood: %d %s", r.code, r.h.Get("Location"))
	}
}

// Creating a connection and attaching an account with OAuth widen access: both need a step-up.
func TestConnectionCreationAndOAuthNeedStepUp(t *testing.T) {
	reached := false
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Admin = stubAdmin{reached: &reached} })
	w.authn.StepUp = func(_ core.Principal, _ [32]byte, a core.StepUpAssertion) error {
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	for _, path := range []string{"/v1/admin/connections", "/v1/admin/connections/" + ids.New(ids.PrefixConnection) + "/oauth"} {
		body := map[string]any{"connector": "github", "label": "x", "broker_group": testGroup}
		if r := w.send(w.principal(core.ScopeAdminConnections), http.MethodPost, path, body); r.code != http.StatusUnauthorized ||
			r.problem()["code"] != string(problem.StepUpRequired) || reached {
			t.Fatalf("%s without step-up: %d %s", path, r.code, r.body)
		}
		header := authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: ids.New(ids.PrefixConfirmChallenge), CredentialID: []byte{1},
			AuthenticatorData: []byte{2}, ClientDataJSON: []byte{3}, Signature: []byte{4}})
		w.send(w.principal(core.ScopeAdminConnections), http.MethodPost, path, body, "Kelso-Step-Up", header)
		if !reached {
			t.Fatalf("%s with step-up didn't reach the admin", path)
		}
		reached = false
	}
}

// deviceAS records the device authorization request and shows a device whose client name hides a character.
type deviceAS struct {
	core.AuthorizationServer
	got *core.DeviceAuthorizationRequest
}

func (a deviceAS) DeviceAuthorization(_ context.Context, _ core.WorkspaceID, req core.DeviceAuthorizationRequest) (core.DeviceAuthorizationGrant, error) {
	*a.got = req
	return core.DeviceAuthorizationGrant{DeviceCode: "dc", UserCode: "WDJB-MJHT", VerificationURI: "https://gw.test/device",
		ExpiresIn: 600, AgentPairing: req.Pairing != nil}, nil
}

func (deviceAS) GetDeviceAuthorization(context.Context, core.Principal, string) (core.DeviceAuthorization, error) {
	return core.DeviceAuthorization{UserCode: "WDJB-MJHT", ClientID: "kelso-cli", ClientName: "kelso\u202ecli",
		ClientAddress: "192.0.2.10", Scopes: []string{core.ScopeOpsRead}, Status: "pending", Pairing: &core.AgentPairing{AgentPairingRequest: core.AgentPairingRequest{Name: "worker\u202e", Machine: "laptop\u0007"}, ID: "agt_pair", JKT: "local-key"}}, nil
}

func TestDeviceAuthorizationRecordsTheAddressAndTheViewIsEscaped(t *testing.T) {
	var got core.DeviceAuthorizationRequest
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.AS = deviceAS{AuthorizationServer: cfg.AS, got: &got} })
	r := w.do(http.MethodPost, "/oauth2/device_authorization", "client_id=kelso-cli",
		"Content-Type", "application/x-www-form-urlencoded", client, "cli")
	if r.code != http.StatusOK || got.ClientAddr != "192.0.2.10" {
		t.Fatalf("%d %s; client address %q", r.code, r.body, got.ClientAddr)
	}
	r = w.send(w.principal(), http.MethodGet, "/v1/device-authorizations/WDJB-MJHT", nil)
	var d gen.DeviceAuthorization
	r.json(&d)
	if d.ClientName == nil || *d.ClientName != `kelso\u{202E}cli` || d.ClientAddress == nil || *d.ClientAddress != "192.0.2.10" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if d.Pairing == nil || d.Pairing.Name != `worker\u{202E}` || d.Pairing.Machine != `laptop\u{0007}` || d.Pairing.Id != "agt_pair" || d.Pairing.Jkt != "local-key" {
		t.Fatal("requester text was not escaped, or the real id or key was changed")
	}
}

// TestConsentRoutes: /oauth2/authorize sends the browser to the web admin's consent page with the request as its
// query; the page describes the request and allows it only with a step-up, or denies it.
func TestConsentRoutes(t *testing.T) {
	w := newWorld(t)
	q := "response_type=code&client_id=kelso-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A5%2Fcallback&code_challenge=" +
		strings.Repeat("a", 43) + "&code_challenge_method=S256&state=s1&resource=https%3A%2F%2Fgw.test%2Fv1&kelso_level=top"
	r := w.do(http.MethodGet, "/oauth2/authorize?"+q, nil)
	if r.code != http.StatusFound || r.h.Get("Location") != httpapi.ConsentPath+"?"+q {
		t.Fatalf("authorize: %d %q", r.code, r.h.Get("Location"))
	}
	params := map[string]any{"response_type": "code", "client_id": "kelso-cli", "redirect_uri": "http://127.0.0.1:5/callback",
		"code_challenge": strings.Repeat("a", 43), "code_challenge_method": "S256", "state": "s1",
		"resource": "https://gw.test/v1", "kelso_level": "top", "scope": "ops:read admin:audit", "kelso_ttl": 3600}
	user := w.principal()
	user.WebSession = "wss_x"
	r = w.send(user, http.MethodPost, "/v1/auth/authorize/describe", params)
	var c map[string]any
	if err := json.Unmarshal(r.body, &c); r.code != http.StatusOK || err != nil || c["client_id"] != "kelso-cli" || c["level"] != "top" {
		t.Fatalf("describe: %d %s", r.code, r.body)
	}
	if ts, _ := c["top_session"].(map[string]any); ts["default_s"] != float64(900) || ts["max_s"] != float64(8*3600) || ts["requested_s"] != float64(3600) {
		t.Fatalf("top_session: %s", r.body)
	}
	decide := func(verdict string) resp {
		b := map[string]any{"verdict": verdict}
		for k, v := range params {
			b[k] = v
		}
		return w.send(user, http.MethodPost, "/v1/auth/authorize/decision", b)
	}
	if r := decide("allow"); r.code != http.StatusUnauthorized || r.problem()["code"] != "step_up_required" {
		t.Fatalf("allow without a step-up: %d %s", r.code, r.body)
	}
	r = decide("deny")
	if r.code != http.StatusOK || !strings.Contains(string(r.body), "error=access_denied") || w.authz.DecidedTTL != time.Hour {
		t.Fatalf("deny: %d %s (ttl %s)", r.code, r.body, w.authz.DecidedTTL)
	}
}

// A top-level token's /v1/me says when its session ends (the family's ceiling); other tokens' don't.
func TestMeShowsTheAdminSessionEnd(t *testing.T) {
	w := newWorld(t)
	top := w.principal()
	top.Level, top.Constraints.TTL = core.LevelTop, 2*time.Hour
	var me gen.Me
	r := w.send(top, http.MethodGet, "/v1/me", nil)
	r.json(&me)
	if r.code != http.StatusOK || me.SessionExpiresAt == nil || me.SessionExpiresAt.Sub(w.clock.Now()) < 2*time.Hour-time.Second {
		t.Fatalf("top: %d %s", r.code, r.body)
	}
	std := w.principal()
	std.Constraints.TTL = 2 * time.Hour
	r = w.send(std, http.MethodGet, "/v1/me", nil)
	me = gen.Me{}
	r.json(&me)
	if r.code != http.StatusOK || me.SessionExpiresAt != nil {
		t.Fatalf("standard: %d %s", r.code, r.body)
	}
}

// Coverage lists the connection's explicit ops with what the policy store says of each; it needs admin:policy.
func TestPolicyCoverage(t *testing.T) {
	w := newWorld(t)
	w.pstore.Covered = map[string]bool{"github.search.issues": true}
	r := w.send(w.principal(), http.MethodPost, "/v1/admin/policies/coverage", map[string]any{"connection": "work-github"})
	var c gen.PolicyCoverage
	r.json(&c)
	if r.code != http.StatusOK || c.Connection != "work-github" || len(c.Items) == 0 {
		t.Fatalf("coverage: %d %s", r.code, r.body)
	}
	for _, it := range c.Items {
		if !it.Explicit || it.Title == "" {
			t.Errorf("item %+v: only explicit ops, with their titles", it)
		}
		if it.Op == "github.search.issues" && (it.Status != gen.PolicyCoverageItemsStatusCovered || len(it.Rules) != 1) {
			t.Errorf("covered op: %+v", it)
		}
	}
	r = w.send(w.principal(), http.MethodPost, "/v1/admin/policies/coverage", map[string]any{"connection": "work-github", "all": true})
	var all gen.PolicyCoverage
	r.json(&all)
	if len(all.Items) <= len(c.Items) {
		t.Errorf("all: %d ops, explicit: %d", len(all.Items), len(c.Items))
	}
	if r = w.send(w.principal(), http.MethodPost, "/v1/admin/policies/coverage", map[string]any{"connection": "nope"}); r.code != http.StatusNotFound {
		t.Errorf("unknown connection: %d %s", r.code, r.body)
	}
	if r = w.send(w.principal(core.ScopeOpsRead), http.MethodPost, "/v1/admin/policies/coverage", map[string]any{"connection": "work-github"}); r.code != http.StatusForbidden {
		t.Errorf("without admin:policy: %d %s", r.code, r.body)
	}
}

// Explain as a what-if caller: the descriptor the policy reads carries the given kind, level and app; the caller's
// id and chain stay. It needs admin:policy, and an app's name is refused.
func TestExplainAsAnotherCaller(t *testing.T) {
	w := newWorld(t)
	var seen core.Principal
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		seen = d.Principal
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}
	}
	app := "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	body := map[string]any{"connection": "work-github", "op": "github.user.get",
		"principal": map[string]any{"kind": "agent", "level": "top", "app": app}}
	r := w.send(w.principal(), http.MethodPost, "/v1/policy/explain", body)
	if r.code != http.StatusOK {
		t.Fatalf("explain: %d %s", r.code, r.body)
	}
	if seen.Kind != "agent" || seen.Level != core.LevelTop || seen.App != app || seen.ID == "" {
		t.Errorf("principal %+v", seen)
	}
	// An agent of the workspace: its own root, without the caller's roles, and never at the top level of who asks.
	body["principal"] = map[string]any{"of": "workspace"}
	top := w.principal()
	top.Level = core.LevelTop
	if r = w.send(top, http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusOK || seen.Of() != core.OfWorkspace ||
		seen.Kind != "agent" || seen.Level != core.LevelStandard || len(seen.Roles) != 0 || seen.App != "" || len(seen.Chain.IDs) != 1 {
		t.Errorf("as an agent of the workspace: %d %s, %+v", r.code, r.body, seen)
	}
	for _, with := range []map[string]any{{"kind": "user"}, {"roles": []string{"admin"}}, {"app": app}, {"level": "top"}, {"level": "reviewer"}} {
		with["of"] = "workspace"
		body["principal"] = with
		if r = w.send(w.principal(), http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusBadRequest {
			t.Errorf("an agent of the workspace with %v: %d %s", with, r.code, r.body)
		}
	}
	body["principal"] = map[string]any{"app": "Example app"}
	if r = w.send(w.principal(), http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusBadRequest {
		t.Errorf("an app's name: %d %s", r.code, r.body)
	}
	body["principal"] = map[string]any{"kind": "agent"}
	if r = w.send(w.principal(core.ScopeOpsRead), http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusForbidden {
		t.Errorf("without admin:policy: %d %s", r.code, r.body)
	}
}

// The JWKS may be cached for 5 minutes, well inside the token key's 1-hour overlap (ADR-0047).
func TestJWKSIsCacheableForFiveMinutes(t *testing.T) {
	w := newWorld(t)
	r := w.do(http.MethodGet, "/oauth2/jwks", nil)
	if r.code != http.StatusOK || r.h.Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("%d Cache-Control %q %s", r.code, r.h.Get("Cache-Control"), r.body)
	}
}

// A step-up handed off to the browser can be denied there (05 Confirmations): only by a web session of the same
// user, while pending; the CLI's poll then answers step_up_denied.
func TestStepUpHandOffDeny(t *testing.T) {
	w := newWorld(t)
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	cli := core.Principal{Workspace: w.wsp, ID: dev, Kind: ids.KindDevice, Family: core.FamilyID(ids.New(ids.PrefixFamily)),
		Chain: core.Chain{IDs: []core.PrincipalID{w.user, dev}}}
	opts, err := w.passkeys.StepUpOptions(context.Background(), cli, core.StepUpRequest{Method: "POST", Route: "/v1/audit/entries/{seq}/erase",
		Params: map[string]string{"seq": "3"}}, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/auth/step-up/" + opts.ChallengeID
	web := w.principal()
	web.WebSession = ids.New(ids.PrefixWebSession)
	other := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixUser)), Kind: ids.KindUser,
		WebSession: ids.New(ids.PrefixWebSession)}
	other.Chain.IDs = []core.PrincipalID{other.ID}
	for name, p := range map[string]core.Principal{"another user": other, "the user's token": w.principal()} {
		if r := w.send(p, http.MethodPost, path+"/deny", nil); r.code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := w.send(cli, http.MethodGet, path, nil); r.code != http.StatusOK || !strings.Contains(string(r.body), `"status":"pending"`) {
		t.Fatalf("poll before: %d %s", r.code, r.body)
	}
	if r := w.send(web, http.MethodPost, path+"/deny", nil); r.code != http.StatusNoContent {
		t.Fatalf("deny: %d %s", r.code, r.body)
	}
	if r := w.send(cli, http.MethodGet, path, nil); r.code != http.StatusForbidden || r.problem()["code"] != string(problem.StepUpDenied) {
		t.Fatalf("poll after: %d %s", r.code, r.body)
	}
	// Once; the page has nothing to confirm any more.
	if r := w.send(web, http.MethodPost, path+"/deny", nil); r.code != http.StatusNotFound {
		t.Fatalf("deny again: %d %s", r.code, r.body)
	}
	if r := w.send(web, http.MethodGet, path+"/hand-off", nil); r.code != http.StatusNotFound {
		t.Fatalf("hand-off after deny: %d %s", r.code, r.body)
	}
}

// TestCLIDownloadsNamesTheLicences: the Connect page links to the licence and notice files the listing names, so the
// listing names those the gateway serves, and has no licenses field when there are none.
func TestCLIDownloadsNamesTheLicences(t *testing.T) {
	list := func(files ...string) gen.CLIDownloadList {
		t.Helper()
		dir := t.TempDir()
		for _, f := range files {
			p := filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("content"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		set, err := downloads.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		w := newWorld(t, func(c *httpapi.Config) { c.CLIDownloads = set })
		r := w.do(http.MethodGet, "/v1/downloads/cli", nil, "X-Fake-Unauthenticated", "1")
		if r.code != http.StatusOK {
			t.Fatalf("%d %s", r.code, r.body)
		}
		var out gen.CLIDownloadList
		r.json(&out)
		if len(out.Items) != 1 {
			t.Fatalf("items: %s", r.body)
		}
		return out
	}
	got := list("linux_amd64/kelso", "licenses/LICENSE", "licenses/THIRD_PARTY_NOTICES.txt").Licenses
	if want := []string{"LICENSE", "THIRD_PARTY_NOTICES.txt"}; got == nil || !slices.Equal(*got, want) {
		t.Errorf("licenses %v, want %v", got, want)
	}
	if got := list("linux_amd64/kelso").Licenses; got != nil {
		t.Errorf("licenses %v without licence files, want none", *got)
	}
}

// A body longer than anyone may send is read on only for a caller whose credential holds: the rest of a stranger's is
// never read. A caller authenticated for that isn't checked twice, since a proof is good once.
func TestLongBodiesNeedACaller(t *testing.T) {
	guard, err := reqbody.New(reqbody.Limits{Max: 8 << 10, Public: 1 << 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(c *httpapi.Config) { c.Bodies = guard })
	w.router.Func = okRepo
	const path = "/v1/connections/work-github/ops/github.repo.get"
	body := func(size int) string { return `{"owner":"acme","name":"api"` + strings.Repeat(" ", size-29) + "}" }

	if r := w.send(w.principal(), http.MethodPost, path, body(8<<10)); r.code != http.StatusOK {
		t.Fatalf("a caller's long body: %d %s", r.code, r.body)
	}
	if n := len(w.tokens.reqs); n != 1 {
		t.Fatalf("the caller was verified %d times", n)
	}
	if r := w.send(w.principal(), http.MethodPost, path, body(8<<10+1)); r.code != http.StatusBadRequest {
		t.Fatalf("over the size: %d %s", r.code, r.body)
	}
	for _, c := range []struct {
		name    string
		headers []string
		code    int
	}{
		{"nobody", nil, http.StatusBadRequest},
		{"an unknown token", []string{"Authorization", "Bearer nope"}, http.StatusUnauthorized},
	} {
		sent := &counting{r: strings.NewReader(body(8 << 10))}
		r := httptest.NewRequest(http.MethodPost, "https://gw.test"+path, sent)
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(c.headers); i += 2 {
			r.Header.Set(c.headers[i], c.headers[i+1])
		}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, r)
		if rec.Code != c.code || sent.n > 1<<10+1 {
			t.Fatalf("%s: %d, %d bytes read: %s", c.name, rec.Code, sent.n, rec.Body)
		}
	}
	// The endpoints anyone may call follow the same rule: without a credential they take the smaller size only.
	if r := w.do(http.MethodPost, "/v1/auth/sign-in/options", body(2<<10), client, "web"); r.code != http.StatusBadRequest {
		t.Fatalf("a long body before sign-in: %d %s", r.code, r.body)
	}
}

type counting struct {
	r io.Reader
	n int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// A long body whose session proof lacks the current nonce gets the challenge a short one gets, so the browser retries.
func TestLongBodiesGetTheNonceChallenge(t *testing.T) {
	errNonce := errors.New("nonce")
	w := newWorld(t)
	v := httpapi.NonceSignal(proofFunc(func() (string, error) { return "", errNonce }),
		func(err error) bool { return errors.Is(err, errNonce) })
	w.authn.Func = func(r *http.Request) (core.Principal, error) {
		_, _ = v.VerifyProof(r.Context(), "proof", r.Method, "https://gw.test"+r.URL.Path)
		return core.Principal{}, kelso.New(problem.InvalidDPoP, "")
	}
	r := w.do(http.MethodPost, "/v1/connections/work-github/ops/github.repo.get", strings.Repeat(" ", reqbody.DefaultPublic+1),
		"Cookie", core.WebSessionCookie+"=x", client, "web")
	if r.code != http.StatusUnauthorized || !strings.Contains(r.h.Get("WWW-Authenticate"), "use_dpop_nonce") || r.h.Get("DPoP-Nonce") == "" {
		t.Fatalf("%d %v %s", r.code, r.h, r.body)
	}
}

// Pairing uses form metadata and advertises its purpose, so a client cannot mistake a personal-device grant for an agent login.
func TestDeviceAuthorizationCarriesAgentPairingPurpose(t *testing.T) {
	var got core.DeviceAuthorizationRequest
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.AS = deviceAS{AuthorizationServer: cfg.AS, got: &got} })
	r := w.do(http.MethodPost, "/oauth2/device_authorization", "client_id=kelso-cli&agent_name=triage&agent_machine=laptop&agent_connection=con_example", "Content-Type", "application/x-www-form-urlencoded", client, "cli")
	var body map[string]any
	r.json(&body)
	if r.code != http.StatusOK || body["agent_pairing"] != true || got.Pairing == nil || got.Pairing.Name != "triage" || got.Pairing.Machine != "laptop" || got.Pairing.Connection != "con_example" {
		t.Fatal("pairing purpose or metadata was lost")
	}
}
