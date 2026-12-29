package opruntime_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The op-call behaviours below are the gateway's side of a call: what reaches the broker, how a service answer
// becomes the caller's error, and that nothing secret or unasked travels back.

// answer is a broker that executed the request and relays the service's answer.
func answer(status int, header map[string]string, body string) func(core.ExecRequest) (core.ExecResult, error) {
	return func(req core.ExecRequest) (core.ExecResult, error) {
		h := &brokerv1.HttpResponse{Status: uint32(status), BodySize: uint64(len(body))}
		for k, v := range header {
			h.Headers = append(h.Headers, &brokerv1.Header{Name: k, Value: v})
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: h}, Body: []byte(body)}, nil
	}
}

// leaked fails when err, in any rendering, carries a canary.
func leaked(t *testing.T, what string, err error) {
	t.Helper()
	var ke *kelso.Error
	s := fmt.Sprintf("%v %+v", err, err)
	if e, ok := err.(interface{ Unwrap() error }); ok && e.Unwrap() != nil {
		s += " " + e.Unwrap().Error()
	}
	if ok := asKelso(err, &ke); ok {
		s += " " + ke.Detail + " " + ke.Refusal
	}
	canary.AssertAbsent(t, what, []byte(s))
}

func asKelso(err error, out **kelso.Error) bool {
	ke, ok := err.(*kelso.Error) //nolint:errorlint // Run returns *kelso.Error itself
	if ok {
		*out = ke
	}
	return ok
}

func TestInvalidInputNamesPathsNeverValues(t *testing.T) {
	e := newEnv(t)
	def, op, err := e.cat.Resolve(context.Background(), principal, "gh", "github.repo.get", 0)
	if err != nil {
		t.Fatal(err)
	}
	secret := canary.New("input")
	for name, in := range map[string]string{
		"bad pattern":   `{"owner":"` + secret + `!","name":"api"}`,
		"unknown field": `{"owner":"acme","name":"api","` + secret + `":1}`,
		"wrong type":    `{"owner":"acme","name":["` + secret + `"]}`,
		"not json":      `{"owner":"` + secret,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := e.rt.Describe(context.Background(), principal, def, op, json.RawMessage(in))
			if kelso.CodeOf(err) != problem.InvalidInput {
				t.Fatalf("err %v", err)
			}
			leaked(t, "invalid input error", err)
		})
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("invalid input reached the broker")
	}
}

// Service answers map to their own classes; a 403 from the service is never a policy denial; the service's text,
// which may echo a credential, never reaches the caller.
func TestServiceAnswersMapToTheirClass(t *testing.T) {
	pat := canary.GitHubPAT("svc")
	msg := `{"message":"Bad credentials for token ` + pat + `"}`
	cases := []struct {
		name   string
		status int
		header map[string]string
		body   string
		code   problem.Code
		retry  time.Duration
	}{
		{"source forbidden", 403, nil, msg, problem.SourceForbidden, 0},
		{"rate limit as 403", 403, map[string]string{"X-RateLimit-Remaining": "0", "Retry-After": "7"}, msg, problem.RateLimited, 7 * time.Second},
		{"rate limited", 429, map[string]string{"Retry-After": "9"}, msg, problem.RateLimited, 9 * time.Second},
		{"auth invalid", 401, nil, msg, problem.UpstreamError, 0},
		{"not found", 404, nil, msg, problem.NotFound, 0},
		{"conflict", 409, nil, msg, problem.Conflict, 0},
		{"rejected", 422, nil, msg, problem.InvalidInput, 0},
		{"service down", 502, nil, msg, problem.Transient, 0},
		{"not json", 200, nil, "<html>" + pat, problem.UpstreamError, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.router.Func = answer(tc.status, tc.header, tc.body)
			_, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
			var ke *kelso.Error
			if !asKelso(err, &ke) || ke.Code != tc.code {
				t.Fatalf("err %v, want %s", err, tc.code)
			}
			if tc.retry != 0 && ke.RetryAfter != tc.retry {
				t.Fatalf("retry after %v, want %v", ke.RetryAfter, tc.retry)
			}
			leaked(t, "service error", err)
			if len(e.router.Requests) != 1 {
				t.Fatalf("%d requests: a read is sent once per op step", len(e.router.Requests))
			}
		})
	}
}

// An at_most_once write is sent once whatever happens after it left: a timeout, a dropped tunnel or a response the
// broker could not check is an unknown outcome, never retried, never a refusal.
func TestAtMostOnceWritesAreNeverRetried(t *testing.T) {
	in := `{"owner":"acme","name":"api","number":7,"body":"hi"}`
	cases := []struct {
		name    string
		refusal string
		fn      func(core.ExecRequest) (core.ExecResult, error)
	}{
		{"timeout", "", func(core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, context.DeadlineExceeded }},
		{"tunnel dropped", "tunnel_dropped", func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: "tunnel_dropped"}}, nil
		}},
		{"response too large", grant.RefusalResponseTooLarge, func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalResponseTooLarge}}, nil
		}},
		{"no http answer", "", func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK}}, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.router.Func = tc.fn
			res, err := e.run(t, "github.issue.comment.create", in)
			if kelso.CodeOf(err) != problem.UnknownOutcome {
				t.Fatalf("err %v", err)
			}
			if len(e.router.Requests) != 1 || len(res.Grants) != 1 {
				t.Fatalf("%d requests, %d grants", len(e.router.Requests), len(res.Grants))
			}
			if n := e.repos.lookupCount(); n != 1 { // Describe's repo_id lookup, not one of the call's grants
				t.Fatalf("%d repo_id lookups", n)
			}
			var ke *kelso.Error
			if asKelso(err, &ke) && tc.refusal != "" && ke.Refusal != tc.refusal {
				t.Fatalf("refusal %q, want %q", ke.Refusal, tc.refusal)
			}
		})
	}
}

// TestUnconfirmedWrites is the rule for every at_most_once write, whatever its op: once the service answered the
// write, a failure that doesn't say no is an unknown outcome, sent once; a refusal keeps its code, and so does a
// request nothing ran. A write that is safe to repeat stays transient.
func TestUnconfirmedWrites(t *testing.T) {
	pat := canary.GitHubPAT("svc")
	msg := `{"message":"echo ` + pat + `"}`
	issue := struct{ op, in string }{"github.issue.create", `{"owner":"acme","name":"api","title":"hi"}`}
	comment := struct{ op, in string }{"github.issue.comment.create", `{"owner":"acme","name":"api","number":7,"body":"hi"}`}
	natural := struct{ op, in string }{"github.issue.label.add", `{"owner":"acme","name":"api","number":7,"labels":["bug"]}`}
	broker := func(st brokerv1.ExecResult_Status) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: st}}, nil
		}
	}
	for _, tc := range []struct {
		name string
		call struct{ op, in string }
		fn   func(core.ExecRequest) (core.ExecResult, error)
		want problem.Code
	}{
		{"500", issue, answer(500, nil, msg), problem.UnknownOutcome},
		{"502", issue, answer(502, nil, "<html>"+pat), problem.UnknownOutcome},
		{"503 with a wait", issue, answer(503, map[string]string{"Retry-After": "5"}, msg), problem.UnknownOutcome},
		{"408", issue, answer(408, nil, msg), problem.UnknownOutcome},
		{"201 not json", issue, answer(201, nil, "<html>"+pat), problem.UnknownOutcome},
		{"201 empty", issue, answer(201, nil, ""), problem.UnknownOutcome},
		{"201 {}", issue, answer(201, nil, " {} "), problem.UnknownOutcome},
		{"201 null", issue, answer(201, nil, "null\n"), problem.UnknownOutcome},
		{"201 []", issue, answer(201, nil, "[]"), problem.UnknownOutcome},
		{"201 without the issue", issue, answer(201, nil, msg), problem.UnknownOutcome},
		{"another op", comment, answer(502, nil, msg), problem.UnknownOutcome},
		{"another op, 201 empty", comment, answer(201, nil, ""), problem.UnknownOutcome},
		{"another op, 201 {}", comment, answer(201, nil, "{}"), problem.UnknownOutcome},
		{"another op, 201 null", comment, answer(201, nil, "null"), problem.UnknownOutcome},
		{"401", issue, answer(401, nil, msg), problem.UpstreamError},
		{"403", issue, answer(403, nil, msg), problem.SourceForbidden},
		{"404", issue, answer(404, nil, msg), problem.NotFound},
		{"409", issue, answer(409, nil, msg), problem.Conflict},
		{"422", issue, answer(422, nil, msg), problem.InvalidInput},
		{"429", issue, answer(429, map[string]string{"Retry-After": "9"}, msg), problem.RateLimited},
		{"the broker ran nothing", issue, broker(brokerv1.ExecResult_FAILED), problem.Transient},
		{"a natural write", natural, answer(502, nil, msg), problem.Transient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.router.Func = tc.fn
			_, err := e.run(t, tc.call.op, tc.call.in)
			var ke *kelso.Error
			if !asKelso(err, &ke) || ke.Code != tc.want {
				t.Fatalf("err %v, want %s", err, tc.want)
			}
			if tc.want == problem.UnknownOutcome && ke.RetryAfter != 0 {
				t.Errorf("retry after %v: an unknown outcome invites no retry", ke.RetryAfter)
			}
			if strings.Contains(ke.Error(), pat) {
				t.Errorf("the service's text shows: %v", ke)
			}
			if len(e.router.Requests) != 1 {
				t.Errorf("%d requests, want 1", len(e.router.Requests))
			}
		})
	}
}

// A declared read that fails before the write is no unknown outcome: nothing was written.
func TestAFailedReadBeforeAWriteIsNotUnknown(t *testing.T) {
	e := newReadEnv(t, readOpts{})
	def, op, err := e.cat.Resolve(context.Background(), principal, "gh", "github.pull.approve", 0)
	if err != nil {
		t.Fatal(err)
	}
	in := json.RawMessage(`{"owner":"acme","name":"api","number":7,"commit_id":"` + strings.Repeat("a", 40) + `"}`)
	d, _, err := e.rt.Describe(context.Background(), principal, def, op, in)
	if err != nil {
		t.Fatal(err)
	}
	before := len(e.router.Requests)
	e.router.Func = answer(502, nil, `{}`)
	_, err = e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{
		Outcome: core.OutcomeAllow, Rules: []string{"r"}}, Def: def, Op: op, Input: in, DH: [32]byte{1}})
	sent := e.router.Requests[before:]
	if err == nil || kelso.CodeOf(err) == problem.UnknownOutcome || len(sent) != 1 || sent[0].Exec.GetHttp().GetMethod() != "GET" {
		t.Fatalf("err %v after %d requests, want the read's own failure", err, len(sent))
	}
}

// An op that looks at the service after an unconfirmed write has the last word (kit.NotDone): Slack fails to save a
// draft, and the listing shows none, so the call is transient, not unknown; when the listing can't be read or doesn't
// settle it, the op's own unknown_outcome, which says where to look, is what the caller gets.
func TestTheOpsOwnFindingWins(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	const failed, none = `{"ok":false,"error":"internal_error"}`, `{"ok":true,"scheduled_messages":[]}`
	for _, tc := range []struct {
		name, save, list string
		want             problem.Code
		detail           string
	}{
		{"not made", failed, none, problem.Transient, ""},
		{"the listing fails", failed, failed, problem.UnknownOutcome, "slack.draft.list"},
		{"an unreadable yes", `{"ok":true}`, none, problem.UnknownOutcome, "slack.draft.list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var listed int
			e := newCapEnv(t, slack.Connector(), m, func(_, path string) string {
				if strings.HasSuffix(path, "/chat.scheduleMessage") {
					return tc.save
				}
				listed++
				return tc.list
			})
			_, err := e.run(t, "slack.draft.create", `{"channel":"C0KELSOGEN","text":"hi"}`, core.OutcomeAllow)
			var ke *kelso.Error
			if !asKelso(err, &ke) || ke.Code != tc.want || !strings.Contains(ke.Detail, tc.detail) || listed != 1 {
				t.Fatalf("err %v after %d listings, want %s %q", err, listed, tc.want, tc.detail)
			}
		})
	}
}

// Cursors are sealed: the caller never sees the service's page token, and a cursor works only for the op, the
// connection and the arguments it was issued for.
func TestCursorsAreSealedAndBound(t *testing.T) {
	e := newEnv(t)
	e.router.Func = answer(200, map[string]string{"Link": `<https://api.github.com/user/repos?per_page=1&page=4242>; rel="next"`},
		`[{"full_name":"acme/api","name":"api","owner":{"login":"acme"}}]`)
	res, err := e.run(t, "github.repo.list", `{"limit":1,"sort":"pushed"}`)
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(res.Output, &page); err != nil || page.Next == "" {
		t.Fatalf("output %s (%v)", res.Output, err)
	}
	if strings.Contains(page.Next, "4242") || strings.Contains(string(res.Output), "4242") {
		t.Fatalf("the service cursor shows: %s", res.Output)
	}

	// The same arguments with another page size continue where the service said.
	if _, err := e.run(t, "github.repo.list", `{"limit":2,"sort":"pushed","cursor":"`+page.Next+`"}`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(e.router.Requests[1].Exec.GetHttp().GetUrl())
	if err != nil || u.Query().Get("page") != "4242" {
		t.Fatalf("second page request %v (%v)", u, err)
	}

	tampered := []byte(page.Next)
	tampered[len(tampered)-3] ^= 1
	for name, in := range map[string]string{
		"other arguments": `{"limit":1,"sort":"created","cursor":"` + page.Next + `"}`,
		"tampered":        `{"limit":1,"sort":"pushed","cursor":"` + string(tampered) + `"}`,
		"forged":          `{"limit":1,"sort":"pushed","cursor":"4242"}`,
	} {
		t.Run(name, func(t *testing.T) {
			before := len(e.router.Requests)
			_, err := e.run(t, "github.repo.list", in)
			if kelso.CodeOf(err) != problem.CursorInvalid && kelso.CodeOf(err) != problem.InvalidInput {
				t.Fatalf("err %v", err)
			}
			if len(e.router.Requests) != before {
				t.Fatal("a refused cursor reached the broker")
			}
		})
	}
}

// What the broker is asked to send stays inside the manifest: the declared host, the declared request headers, no
// credential (the broker adds it) and the credential slot of the op.
func TestRequestsStayInsideTheManifest(t *testing.T) {
	e := newEnv(t)
	for _, run := range []struct{ op, in string }{
		{"github.repo.get", `{"owner":"acme","name":"api"}`},
		{"github.issue.comment.create", `{"owner":"acme","name":"api","number":7,"body":"hi"}`},
	} {
		e.router.Func = answer(201, nil, `{"id":1,"body":"hi","user":{"login":"a"},"full_name":"acme/api","name":"api","owner":{"login":"acme"}}`)
		if _, err := e.run(t, run.op, run.in); err != nil {
			t.Fatalf("%s: %v", run.op, err)
		}
	}
	for _, req := range e.router.Requests {
		h := req.Exec.GetHttp()
		if !strings.HasPrefix(h.GetUrl(), "https://api.github.com/") {
			t.Fatalf("url %s", h.GetUrl())
		}
		if h.GetCredentialSlot() == "" {
			t.Fatal("no credential slot")
		}
		names := map[string]bool{}
		for _, kv := range h.GetHeaders() {
			n := strings.ToLower(kv.GetName())
			names[n] = true
			switch n {
			case "authorization", "cookie", "proxy-authorization", "host":
				t.Fatalf("the gateway set %s", kv.GetName())
			}
		}
		if !names["accept"] || !names["x-github-api-version"] {
			t.Fatalf("connector headers missing: %v", names)
		}
		if uint64(len(req.Body)) != h.GetBodySize() {
			t.Fatalf("body size %d, sent %d", h.GetBodySize(), len(req.Body))
		}
	}
}

// A connection the caller can't see doesn't exist for it, and nothing is sent.
func TestInvisibleConnectionsAreNotFound(t *testing.T) {
	e := newEnv(t)
	other := core.Principal{Workspace: "wsp_t", ID: "usr_b", Kind: "user", Chain: core.Chain{IDs: []core.PrincipalID{"usr_b"}}}
	for _, label := range []string{"nope", "con_nope"} {
		if _, _, err := e.cat.Resolve(context.Background(), other, label, "github.repo.get", 0); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("%s: %v", label, err)
		}
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("sent")
	}
}

// A panic while an op runs fails the call, never the process; after a request left it is an unknown outcome.
func TestAPanicInAnOpFailsOnlyTheCall(t *testing.T) {
	e := newEnv(t)
	e.router.Func = func(core.ExecRequest) (core.ExecResult, error) { panic("decoder bug " + canary.New("panic")) }
	_, err := e.run(t, "github.issue.comment.create", `{"owner":"acme","name":"api","number":7,"body":"hi"}`)
	if kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Fatalf("err %v", err)
	}
	leaked(t, "panic error", err)
}
