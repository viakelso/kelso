package mcpserver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/reqbody"
)

const metadataURL = origin + "/.well-known/oauth-protected-resource/mcp"

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`

// recordingTokens records what the endpoint asked the token service, and can fail with a fixed error.
type recordingTokens struct {
	core.TokenService
	mu   sync.Mutex
	reqs []core.AccessRequest
	err  error
}

func (r *recordingTokens) VerifyAccess(ctx context.Context, req core.AccessRequest) (core.Principal, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	err := r.err
	r.mu.Unlock()
	if err != nil {
		return core.Principal{}, err
	}
	return r.TokenService.VerifyAccess(ctx, req)
}

// list posts tools/list of the pinned revision with headers.
func (w *world) list(headers ...string) resp {
	w.t.Helper()
	return w.post(listBody, append([]string{"Mcp-Method", "tools/list"}, headers...)...)
}

func challenges(r resp) []string { return r.h.Values("WWW-Authenticate") }

func TestUnauthenticatedGetsTheMCPChallenge(t *testing.T) {
	w := newWorld(t)
	for name, hdr := range map[string][]string{
		"no token":      nil,
		"unknown token": {"Authorization", "Bearer " + canary.New("mcp-token")},
		"bad scheme":    {"Authorization", "Basic dXNlcjpwYXNz"},
		"empty token":   {"Authorization", "Bearer "},
		"cookie only":   {"Cookie", "kelso_session=" + canary.New("cookie")},
	} {
		t.Run(name, func(t *testing.T) {
			r := w.list(hdr...)
			if r.code != http.StatusUnauthorized || r.json()["code"] != "unauthenticated" ||
				r.h.Get("Content-Type") != "application/problem+json" {
				t.Fatalf("%d %s", r.code, r.body)
			}
			ch := challenges(r)
			if len(ch) != 2 || !strings.HasPrefix(ch[0], "Bearer ") ||
				!strings.Contains(ch[0], `resource_metadata="`+metadataURL+`"`) || !strings.HasPrefix(ch[1], "DPoP ") {
				t.Fatalf("challenges %q", ch)
			}
			// The scope to ask for is this surface's, not every scope the authorization server knows.
			for _, c := range ch {
				if !strings.Contains(c, `scope="ops:read ops:write catalog:read approvals:wait"`) || strings.Contains(c, "admin") {
					t.Fatalf("challenge scope %q", c)
				}
			}
			// RFC 6750 §3.1: error="invalid_token" only when a token was sent.
			if sent := hdr != nil && hdr[0] == "Authorization"; strings.Contains(ch[0], "invalid_token") != sent {
				t.Fatalf("challenge %q for %s", ch[0], name)
			}
			if strings.Contains(string(r.body), canary.Marker) {
				t.Fatal("secret echoed")
			}
		})
	}
}

func TestTokenIsVerifiedForTheMCPResource(t *testing.T) {
	rec := &recordingTokens{}
	w := newWorld(t, func(c *mcpserver.Config) {
		rec.TokenService = c.Tokens
		c.Tokens = rec
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	r := w.list(append(w.as(w.principal()), "X-Forwarded-For", "198.51.100.7")...)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	got := rec.reqs[0]
	if got.Resource != "/mcp" || got.URL != origin+"/mcp" || got.Method != "POST" || got.Scheme != "DPoP" ||
		got.DPoP != "proof" || got.ClientAddr != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("access request %+v", got)
	}
}

func TestDPoPNonceIsAskedFor(t *testing.T) {
	rec := &recordingTokens{err: kelso.New(problem.InvalidDPoP, "use_dpop_nonce")}
	w := newWorld(t, func(c *mcpserver.Config) { rec.TokenService = c.Tokens; c.Tokens = rec })
	r := w.list(w.as(w.principal())...)
	if r.code != http.StatusUnauthorized || r.json()["code"] != "invalid_dpop" || r.h.Get("DPoP-Nonce") != "fake-nonce" ||
		!slices.ContainsFunc(challenges(r), func(c string) bool {
			return strings.HasPrefix(c, `DPoP error="use_dpop_nonce"`) && strings.Contains(c, metadataURL)
		}) {
		t.Fatalf("%d %v %s", r.code, r.h, r.body)
	}
	rec.err = kelso.New(problem.InvalidDPoP, "replayed")
	r = w.list(w.as(w.principal())...)
	if r.code != http.StatusUnauthorized || r.h.Get("DPoP-Nonce") != "" ||
		!slices.ContainsFunc(challenges(r), func(c string) bool { return strings.HasPrefix(c, `DPoP error="invalid_dpop_proof"`) }) {
		t.Fatalf("%d %v %s", r.code, r.h, r.body)
	}
}

// TestBearerIsCappedAtStandard: a token that isn't DPoP-bound is accepted only at level standard (05 DPoP).
func TestBearerIsCappedAtStandard(t *testing.T) {
	w := newWorld(t)
	std := w.principal()
	if r := w.list("Authorization", "Bearer "+w.token(std)); r.code != 200 {
		t.Fatalf("standard bearer: %d %s", r.code, r.body)
	}
	top := w.principal()
	top.Level = core.LevelTop
	if r := w.list("Authorization", "Bearer "+w.token(top)); r.code != http.StatusUnauthorized {
		t.Fatalf("top bearer: %d %s", r.code, r.body)
	}
	if r := w.list(w.as(top)...); r.code != 200 {
		t.Fatalf("top with DPoP: %d %s", r.code, r.body)
	}
}

func TestOtherWorkspacesTokenIsRefused(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	p.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	if r := w.list(w.as(p)...); r.code != http.StatusUnauthorized {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestForeignOriginIsRefused(t *testing.T) {
	w := newWorld(t)
	r := w.list(append(w.as(w.principal()), "Origin", "https://evil.example")...)
	if r.code != http.StatusBadRequest || r.json()["detail"] != "origin" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := w.list(append(w.as(w.principal()), "Origin", origin)...); r.code != 200 {
		t.Fatalf("own origin: %d %s", r.code, r.body)
	}
}

func TestOnlyPOSTAndOnlyOneMessage(t *testing.T) {
	w := newWorld(t)
	if r := w.request(http.MethodGet, "", w.as(w.principal())...); r.code != http.StatusMethodNotAllowed || r.h.Get("Allow") != "POST" {
		t.Fatalf("GET: %d %v", r.code, r.h)
	}
	if r := w.request(http.MethodDelete, "", w.as(w.principal())...); r.code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: %d", r.code)
	}
	if r := w.post("["+listBody+"]", w.as(w.principal())...); r.code != http.StatusBadRequest || r.json()["code"] != "invalid_input" {
		t.Fatalf("batch: %d %s", r.code, r.body)
	}
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":"` + strings.Repeat("a", reqbody.DefaultMax) + `"}}`
	if r := w.post(big, w.as(w.principal())...); r.code != http.StatusBadRequest {
		t.Fatalf("large body: %d", r.code)
	}
	// Unauthenticated requests are refused before the method or the body matters.
	if r := w.request(http.MethodGet, ""); r.code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET: %d", r.code)
	}
}

// TestStepUpForAMissingScope: a tools/call of a write with a read-only token is answered 403 insufficient_scope
// with the scope to ask for (the MCP step-up flow); nothing runs.
func TestStepUpForAMissingScope(t *testing.T) {
	w := newWorld(t)
	reader := w.principal(core.ScopeOpsRead)
	body, h := call(1, "github_issue_comment_create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "x"})
	r := w.post(body, append(w.as(reader), h...)...)
	if r.code != http.StatusForbidden || r.json()["code"] != "insufficient_scope" || r.json()["detail"] != "ops:write" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !slices.ContainsFunc(challenges(r), func(c string) bool {
		// The scope to ask for keeps what the token already holds (a client that re-authorizes for it loses nothing).
		return strings.HasPrefix(c, `Bearer error="insufficient_scope", scope="ops:read ops:write"`) && strings.Contains(c, metadataURL)
	}) {
		t.Fatalf("challenges %q", challenges(r))
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("sent")
	}
	// Where the ceiling of a managing app leaves the scope out, no other token would help: the client isn't sent for one.
	capped := reader
	capped.Ceiling = &core.AppCeiling{Scopes: []string{core.ScopeOpsRead}}
	r = w.post(body, append(w.as(capped), h...)...)
	if r.code != http.StatusForbidden || r.json()["code"] != "ceiling_denied" || r.json()["detail"] != "ops:write" ||
		slices.ContainsFunc(challenges(r), func(c string) bool { return strings.Contains(c, "insufficient_scope") }) {
		t.Fatalf("outside the ceiling: %d %s, %q", r.code, r.body, challenges(r))
	}
	// The same token reads.
	w.router.Func = okRepo
	body, h = call(2, "github_repo_get", map[string]any{"owner": "acme", "name": "api"})
	if res := result(t, w.post(body, append(w.as(reader), h...)...)); res["isError"] == true {
		t.Fatalf("read refused: %v", res)
	}
	// A token without any scope this surface serves is refused at once.
	r = w.list(w.as(w.principal(core.ScopeAuditRead))...)
	if r.code != http.StatusForbidden || r.json()["code"] != "insufficient_scope" {
		t.Fatalf("no mcp scope: %d %s", r.code, r.body)
	}
}

// TestToolsFollowScopes: a principal sees only the tools it may call, and the built-ins its scopes allow.
func TestToolsFollowScopes(t *testing.T) {
	w := newWorld(t)
	names := func(p core.Principal) []string {
		res := result(t, w.list(w.as(p)...))
		var out []string
		for _, tl := range res["tools"].([]any) {
			out = append(out, tl.(map[string]any)["name"].(string))
		}
		return out
	}
	waiter := names(w.principal(core.ScopeApprovalsWait))
	if !slices.Equal(waiter, []string{mcpserver.ToolApprovalWait, mcpserver.ToolSessionInfo}) {
		t.Fatalf("approvals:wait only: %v", waiter)
	}
	all := names(w.principal(core.ScopeOpsRead, core.ScopeContentRelease))
	for _, n := range []string{"github_repo_get", "github_pull_merge", mcpserver.ToolOpsSearch} {
		if !slices.Contains(all, n) {
			t.Fatalf("%s missing from %v", n, all)
		}
	}
	// Content release is listed only when the gateway can release.
	if slices.Contains(all, mcpserver.ToolContentRelease) {
		t.Fatalf("content release listed without a releaser: %v", all)
	}
	// Constraints narrow the catalog, and so the tools.
	p := w.principal()
	p.Constraints.Ops = []string{"github.repo.*"}
	narrow := names(p)
	if slices.Contains(narrow, "github_pull_merge") || !slices.Contains(narrow, "github_repo_get") {
		t.Fatalf("constrained: %v", narrow)
	}
}

// TestRefusalsAtTheBoundaryAreAudited: every refusal before the pipeline is an audit entry without the token, and
// unauthenticated floods are rate limited per client address.
func TestRefusalsAtTheBoundaryAreAudited(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) {
		c.RefusalLimit = mcpserver.RateLimit{Burst: 3, Every: 1 << 62}
		write := c.Refusals
		c.Refusals = func(ctx context.Context, e core.AuditEntry) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("the entry's write has no time limit")
			}
			return write(ctx, e)
		}
	})
	secret := canary.New("refused-token")
	for range 10 {
		w.list("Authorization", "Bearer "+secret)
	}
	got := w.refusals.Entries()
	if len(got) != 3 {
		t.Fatalf("%d entries, want 3 (rate limited)", len(got))
	}
	e := got[0]
	ref, _ := e.Fields["refusal"].(map[string]any)
	if e.Kind != core.AuditAuth || e.Event != mcpserver.EventRequestRefused || ref["code"] != "unauthenticated" ||
		e.Fields["client_addr"] != "127.0.0.1" || e.Fields["surface"] != "mcp" || e.Workspace != w.wsp {
		t.Fatalf("entry %+v", e)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), canary.Marker) {
		t.Fatal("token in the audit log")
	}
}

// Refusals of authenticated callers don't use up the budget of the address they share with others.
func TestAuthenticatedRefusalsHaveTheirOwnBudget(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.RefusalLimit = mcpserver.RateLimit{Burst: 3, Every: 1 << 62} })
	entries := func(app string) int {
		t.Helper()
		before := len(w.refusals.Entries())
		p := w.principal(core.ScopeAuditRead) // no scope this surface serves
		p.App, p.Access = app, "fam_root"
		h := []string{"Authorization", "Bearer canary-unknown"}
		if app != "" {
			h = w.as(p)
		}
		for range 5 {
			if r := w.list(h...); r.code != http.StatusForbidden && r.code != http.StatusUnauthorized {
				t.Fatalf("%q: %d %s", app, r.code, r.body)
			}
		}
		got := w.refusals.Entries()[before:]
		for _, e := range got {
			if app != "" && e.Fields["access"] != "fam_root" {
				t.Fatalf("a refusal of %q doesn't name the access: %v", app, e.Fields)
			}
		}
		return len(got)
	}
	for _, app := range []string{"app_a", "app_b", "", "app_c"} {
		if n := entries(app); n != 3 {
			t.Fatalf("app %q: %d entries, want 3", app, n)
		}
	}
}

// TestCallRefusalsAreTypedErrorResults: refusals inside a call are isError results with the problem's code, a
// one-line text, and an audit entry by the pipeline; secrets in the input never come back.
func TestCallRefusalsAreTypedErrorResults(t *testing.T) {
	w := newWorld(t)
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-github"}, DenyCode: "policy_denied"}
	}
	secret := strings.ToLower(canary.New("in-input")) // the repository name pattern is lower case
	body, h := call(1, "github_repo_get", map[string]any{"owner": "acme", "name": secret})
	res := result(t, w.post(body, append(w.as(w.principal()), h...)...))
	sc := res["structuredContent"].(map[string]any)
	pr := sc["problem"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if res["isError"] != true || sc["status"] != "error" || pr["code"] != "policy_denied" || pr["detail"] != "no-github" ||
		!strings.HasPrefix(pr["call"].(string), "call_") || !strings.Contains(text, "Don't retry") {
		t.Fatalf("result %v", res)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(canary.Marker)) {
		t.Fatal("input value in the error")
	}
	if n := len(w.audit.Entries()); n != 1 {
		t.Fatalf("%d audit entries, want the refusal", n)
	}
	// An unknown connection is not_found, like an invisible one.
	body, h = call(2, "github_repo_get", map[string]any{"owner": "acme", "name": "api"})
	w.conns.mu.Lock()
	w.conns.list[0].Status = "disabled"
	w.conns.mu.Unlock()
	r := w.post(body, append(w.as(w.principal()), h...)...)
	if r.code != 200 && r.code != 400 && r.code != 404 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), `"status":"ok"`) {
		t.Fatalf("a disabled connection ran: %s", r.body)
	}
}

// TestStepUpLooksAtTheToolThatRuns: the boundary reads the tool name with the protocol layer's key matching, so a
// case-variant duplicate can't make it check one tool while another runs.
func TestStepUpLooksAtTheToolThatRuns(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	reader := w.as(w.principal(core.ScopeOpsRead))
	msg := func(name, other string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"` + name + `","NAME":"` + other +
			`","arguments":{"owner":"acme","name":"api","number":7,"body":"x"}}}`
	}
	// The write runs (name), so the write's scope is checked, whatever NAME says.
	r := w.post(msg("github_issue_comment_create", "github_repo_get"), append(reader, "Mcp-Method", "tools/call",
		"Mcp-Name", "github_issue_comment_create")...)
	if r.code != http.StatusForbidden {
		t.Fatalf("write behind a read: %d %s", r.code, r.body)
	}
	// Bodies the boundary would read differently from the protocol layer are refused, never passed on unchecked:
	// trailing data (the protocol layer reads the first value), a repeated name or method.
	write := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"github_issue_comment_create",` +
		`"arguments":{"owner":"acme","name":"api","number":7,"body":"x"}}}`
	h := append(reader, "Mcp-Method", "tools/call", "Mcp-Name", "github_issue_comment_create")
	for name, body := range map[string]string{
		"trailing data":  write + ` x`,
		"second message": write + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		"repeated name": strings.Replace(write, `"name":"github_issue_comment_create"`,
			`"name":"github_repo_get","name":"github_issue_comment_create"`, 1),
		"repeated method": strings.Replace(write, `"method":"tools/call"`, `"method":"tools/list","method":"tools/call"`, 1),
	} {
		if r := w.post(body, h...); r.code != http.StatusBadRequest || r.json()["code"] != "invalid_input" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("sent")
	}
}
