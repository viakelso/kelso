package pipeline_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/markers"
)

const closedIssue = `{"id":77,"number":3,"title":"Quarterly numbers","state":"closed","state_reason":"completed",` +
	`"body":"The numbers are in the vault","user":{"login":"octo"},"labels":[{"name":"finance"}],"comments":2,` +
	`"html_url":"https://github.com/acme/api/issues/3","updated_at":"2026-01-02T03:04:05Z"}`

// issueAnswer closes acme/api#3 with the read of issues decided as read, and returns the answer.
func issueAnswer(t *testing.T, w *world, read core.Outcome) pipeline.CallResponse {
	t.Helper()
	w.router.Func = okJSON(closedIssue)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op != nil && d.Op.ID == "github.issue.get" {
			if d.Op.Kind != "read" || !slices.Equal(d.Targets["repo"], []string{"acme/api"}) {
				t.Errorf("the read is decided as %+v on %v", d.Op, d.Targets)
			}
			return core.Decision{Outcome: read, Rules: []string{"issues-" + string(read)}}
		}
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}}
	}
	resp, err := w.callAs(w.principal(), "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
	if err != nil || resp.Status != pipeline.StatusOK {
		t.Fatalf("close: %v %+v", err, resp)
	}
	return resp
}

// TestAnswerLeavesOutWhatMayNotBeRead: a write runs and answers what was done when reading the item is denied or asks.
// Each other field holds a marker, and the screening block and the audit entry name it with the rule. It catches an
// answer that shows an item past a rule on reading it, and a field that is gone without a word.
func TestAnswerLeavesOutWhatMayNotBeRead(t *testing.T) {
	for _, read := range []core.Outcome{core.OutcomeDeny, core.OutcomeAsk} {
		w := newWorld(t)
		resp := issueAnswer(t, w, read)
		for _, text := range []string{"Quarterly", "vault", "finance", "octo"} {
			if strings.Contains(string(resp.Output), text) {
				t.Errorf("%s: the answer shows %q: %s", read, text, resp.Output)
			}
		}
		var out map[string]any
		if err := json.Unmarshal(resp.Output, &out); err != nil {
			t.Fatal(err)
		}
		if out["number"] != 3.0 || out["state"] != "closed" || out["url"] != "https://github.com/acme/api/issues/3" {
			t.Errorf("%s: the answer lacks the number, state or link: %s", read, resp.Output)
		}
		named := map[string]string{}
		for _, f := range resp.Screening.Fields {
			if f.Action == screen.ActionWithhold && len(f.Actions) == 1 && f.Actions[0].Kind == "read_not_allowed" {
				named[f.Path] = f.Actions[0].Rule
			}
		}
		for f, v := range out {
			if (v == markers.ReadNotAllowed) != (named[f] == "issues-"+string(read)) {
				t.Errorf("%s: %s is %v, screening says %q", read, f, v, named[f])
			}
		}
		if len(named) == 0 || !strings.Contains(resp.Screening.Note, "issues-"+string(read)) {
			t.Errorf("%s: screening names %v, note %q", read, named, resp.Screening.Note)
		}
		es := w.audit.Entries()
		answer, _ := es[len(es)-1].Fields["answer"].(map[string]any)
		if !slices.Equal(answer["reads"].([]string), []string{"github.issue.get"}) || len(answer["left_out"].([]string)) != len(named) {
			t.Errorf("%s: the audit entry says %v", read, answer)
		}
	}
}

// TestAnswerShowsWhatMayBeRead: with reading allowed the answer has every field and says nothing about it.
func TestAnswerShowsWhatMayBeRead(t *testing.T) {
	resp := issueAnswer(t, newWorld(t), core.OutcomeAllow)
	if !strings.Contains(string(resp.Output), "The numbers are in the vault") || strings.Contains(string(resp.Output), "kelso:withheld") {
		t.Errorf("the answer: %s", resp.Output)
	}
}

// TestApprovedAnswerLeavesOut: approving the write doesn't allow the read.
func TestApprovedAnswerLeavesOut(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(closedIssue)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op != nil && d.Op.ID == "github.repo.get" { // the lookup before the decision
			return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"repos"}}
		}
		dec := core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"asks"},
			Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
		if dc.Approved {
			dec.Outcome = core.OutcomeAllow
		}
		return dec
	}
	held, err := w.callAs(w.principal(), "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
	if err != nil || held.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("held: %v %+v", err, held)
	}
	resp, err := w.approveAndExecute(held.Approval.ID)
	if err != nil || strings.Contains(string(resp.Output), "vault") || !strings.Contains(string(resp.Output), markers.ReadNotAllowed) {
		t.Fatalf("after the approval: %v %s", err, resp.Output)
	}
}

// writesOnly allows writes and denies every read but the listing of a server's tools, which a call of a tool needs.
func writesOnly(d core.Descriptor, _ core.DecisionContext) core.Decision {
	if d.Op != nil && d.Op.Kind == "read" && d.Op.ID != "mcp.tools_list" {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-reads"}}
	}
	return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}}
}

func serviceSays(status uint32, body string) func(core.ExecRequest) (core.ExecResult, error) {
	return func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: status, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}},
			Body: []byte(body)}, nil
	}
}

// TestRawAnswerKeepsOnlyTheOutcome: with reading denied, a raw write answers with the service's HTTP status and a marker
// for the body, a refusal of the service included. It catches a body that is shown, a failure that reads as a success and
// a GraphQL error nobody hears of.
func TestRawAnswerKeepsOnlyTheOutcome(t *testing.T) {
	post := reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"x"}`), ContentType: "application/json"}
	mutation := reach.Input{GraphQL: "mutation M { addStar(input: {}) { clientMutationId } }"}
	for name, c := range map[string]struct {
		tier   core.Tier
		in     reach.Input
		status uint32
		body   string
		errors bool
	}{
		"done":           {core.TierHTTP, post, 201, `{"id":77,"title":"secret plan"}`, false},
		"refused":        {core.TierHTTP, post, 422, `{"message":"secret plan"}`, false},
		"graphql":        {core.TierGraphQL, mutation, 200, `{"data":{"x":"secret plan"}}`, false},
		"graphql errors": {core.TierGraphQL, mutation, 200, `{"data":null,"errors":[{"message":"secret plan"}]}`, true},
	} {
		w := newWorld(t)
		w.policy.Func, w.router.Func = writesOnly, serviceSays(c.status, c.body)
		resp, err := w.raw(c.tier, c.in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want := fmt.Sprintf(`{"body":%q,"status":%d}`, markers.ReadNotAllowed, c.status); string(resp.Output) != want {
			t.Errorf("%s: the answer is %s, want %s", name, resp.Output, want)
		}
		if n := resp.Screening.Note; !strings.Contains(n, "no-reads") || strings.Contains(n, "reported errors") != c.errors {
			t.Errorf("%s: the note is %q", name, n)
		}
	}
}

// TestRawAnswerFollowsTheOpsRead: a rule on reading an issue holds for the answer to a raw request that may close one.
func TestRawAnswerFollowsTheOpsRead(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(closedIssue)
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		if d.Op != nil && d.Op.ID == "github.issue.get" {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-issues"}}
		}
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"rest"}}
	}
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "PATCH", Path: "/repos/acme/api/issues/3",
		Body: []byte(`{"state":"closed"}`), ContentType: "application/json"})
	if err != nil || strings.Contains(string(resp.Output), "vault") || !strings.Contains(resp.Screening.Note, "no-issues") {
		t.Fatalf("the answer: %v %s", err, resp.Output)
	}
}

// TestRawAnswerFollowsWhatTheServiceShows: some services answer a request with an item that the op on its route leaves out
// of its output. A rule on reading that item holds for the raw answer, of a read too. It catches an item shown past a rule
// because the op itself doesn't show it.
func TestRawAnswerFollowsWhatTheServiceShows(t *testing.T) {
	const message, mr, issue = "slack.message.list", "gitlab.mr.get", "atlassian.jira.issue.get"
	for _, c := range []struct {
		connector, method, path string
		query                   url.Values
		body, read              string
	}{
		{"gitlab", "POST", "/projects/42/merge_requests/3/approve", nil, `{}`, mr},
		{"gitlab", "POST", "/projects/42/merge_requests/3/unapprove", nil, `{}`, mr},
		{"gitlab", "GET", "/projects/42/merge_requests/3/approvals", nil, "", mr},
		{"telegram", "POST", "/sendMessage", nil, `{"chat_id":7,"text":"x","reply_parameters":{"message_id":3}}`, "telegram.update.list"},
		{"telegram", "POST", "/editMessageText", nil, `{"chat_id":7,"message_id":4,"text":"x"}`, "telegram.update.list"},
		{"telegram", "POST", "/sendDocument", nil, `{"chat_id":7,"document":"id"}`, "telegram.update.list"},
		{"telegram", "POST", "/sendMediaGroup", nil, `{"chat_id":7,"media":[]}`, "telegram.update.list"},
		{"telegram", "GET", "/getChat", url.Values{"chat_id": {"7"}}, "", "telegram.update.list"},
		{"slack", "POST", "/conversations.open", nil, `{"channel":"D1","return_im":true}`, message},
		{"slack", "GET", "/conversations.info", url.Values{"channel": {"D1"}}, "", message},
		{"slack", "GET", "/auth.test", nil, "", message}, // shows no message, so no rule on one holds
		{"atlassian", "PUT", "/rest/api/2/issue/ENG-1", url.Values{"returnIssue": {"true"}}, `{"fields":{}}`, issue},
	} {
		for _, read := range []core.Outcome{core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny} {
			w := newWorldReg(t, c.connector, func(conn *catalog.Connection) {
				if c.connector == "gitlab" || c.connector == "atlassian" {
					conn.Config = map[string]string{"host": "svc.example.com"}
				}
			}, connectorRegistry(t, c.connector))
			w.router.Func = okJSON(`{"id":5,"title":"secret plan"}`)
			w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				if d.Op != nil && d.Op.ID == c.read {
					return core.Decision{Outcome: read, Rules: []string{"the-read"}}
				}
				return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"rest"}}
			}
			in := reach.Input{Method: c.method, Path: c.path, Query: c.query}
			if c.body != "" {
				in.Body, in.ContentType = []byte(c.body), "application/json"
			}
			resp, err := w.raw(core.TierHTTP, in)
			if err != nil {
				t.Errorf("%s %s: %v", c.method, c.path, err)
				continue
			}
			if read == core.OutcomeAllow || c.path == "/auth.test" {
				if !strings.Contains(string(resp.Output), "secret plan") {
					t.Errorf("%s %s with the read set to %s: %s", c.method, c.path, read, resp.Output)
				}
				continue
			}
			if want := fmt.Sprintf(`{"body":%q,"status":200}`, markers.ReadNotAllowed); string(resp.Output) != want ||
				!strings.Contains(resp.Screening.Note, "the-read") {
				t.Errorf("%s %s with the read set to %s: %s %q", c.method, c.path, read, resp.Output, resp.Screening.Note)
			}
		}
	}
}

// connectorRegistry holds one shipped connector.
func connectorRegistry(t *testing.T, id string) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	c := map[string]func() kit.Connector{"atlassian": atlassian.Connector, "gitlab": gitlab.Connector,
		"slack": slack.Connector, "telegram": telegram.Connector}[id]()
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// TestToolAnswerKeepsOnlyTheOutcome: with reading denied, a remote tool that changes something answers with whether the
// server reported an error, and the status of the call says the same.
func TestToolAnswerKeepsOnlyTheOutcome(t *testing.T) {
	m := markers.ReadNotAllowed
	for _, c := range []struct{ answer, want, status string }{
		{`{"result":{"content":[{"type":"text","text":"secret plan"}],"isError":false}}`, `{"result":{"content":"` + m + `","isError":false}}`, pipeline.StatusOK},
		{`{"result":{"content":[{"type":"text","text":"secret plan"}],"isError":true}}`, `{"result":{"content":"` + m + `","isError":true}}`, pipeline.StatusToolError},
		{`{"result":{"content":[{"type":"text","text":"secret plan"}]}}`, `{"result":{"content":"` + m + `"}}`, pipeline.StatusOK},
		{`{"error":{"code":-32602,"message":"secret plan"}}`, `{"error":{"code":-32602,"message":"` + m + `"}}`, pipeline.StatusToolError},
	} {
		w := newWorld(t)
		w.policy.Func = writesOnly
		w.mcpServer(c.answer)
		resp, err := w.callTool("frobnicate", `{"x":1}`, core.ScopeOpsWrite)
		if err != nil || resp.Status != c.status || string(resp.Output) != c.want {
			t.Errorf("%s: %v %s %s, want %s %s", c.answer, err, resp.Status, resp.Output, c.status, c.want)
		}
	}
}

// TestLeavingOutKeepsFailures: with reading denied, a write the service refuses stays refused and one nobody knows the
// result of stays unknown; neither gets an answer.
func TestLeavingOutKeepsFailures(t *testing.T) {
	w := newWorld(t)
	w.router.Func = serviceSays(http.StatusNotFound, `{"message":"m"}`)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op != nil && d.Op.ID == "github.issue.get" {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-issues"}}
		}
		return allowAll(d, dc)
	}
	resp, err := w.callAs(w.principal(), "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
	if kelso.CodeOf(err) != problem.NotFound || len(resp.Output) != 0 {
		t.Errorf("refused: %v %s", err, resp.Output)
	}

	w = newWorld(t)
	w.policy.Func = writesOnly
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
	}
	resp, err = w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"x"}`),
		ContentType: "application/json"})
	if kelso.CodeOf(err) != problem.UnknownOutcome || len(resp.Output) != 0 {
		t.Errorf("unknown: %v %s", err, resp.Output)
	}
}

// tokenWithAList is a world with the policy of rules, where everything else is allowed, and a caller whose token may call ops
// only.
func tokenWithAList(t *testing.T, rules string, ops ...string) (*world, core.Principal) {
	t.Helper()
	w := newWorld(t)
	doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(w.conn.Ref.ID) + ": {} }\npermissions: { shortcut: full-access }\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	src := policy.NewStaticSource()
	src.Set(w.wsp, p)
	eng := policy.NewEngine(src)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		return eng.Decide(context.Background(), d, dc)
	}
	w.router.Func = okJSON(closedIssue)
	pr := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw)
	pr.Constraints.Ops = ops
	return w, pr
}

const (
	closeTheIssue = `{"owner":"acme","name":"api","number":3,"reason":"completed"}`
	noIssues      = "rules: [ { id: no-issues, match: { op: { id: [github.issue.get] } }, outcome: deny } ]\n"
)

// A token's list says what it may call, not what the answer to such a call may show. It catches an answer that loses its
// content because the read of the item isn't on the list, and one that keeps it although the policy doesn't allow that read.
func TestAnswerOfATokenWithAList(t *testing.T) {
	for _, rules := range []string{"", noIssues} {
		answers := func(what string, out []byte, err error) {
			t.Helper()
			if err != nil || strings.Contains(string(out), "vault") != (rules == "") {
				t.Errorf("%s with the rules %q: %v %s", what, rules, err, out)
			}
		}
		w, pr := tokenWithAList(t, rules, "github.issue.close", "github.repo.get") // the second for the lookup of the target
		resp, err := w.callAs(pr, "github.issue.close", closeTheIssue)
		answers("the operation", resp.Output, err)
		if _, err := w.callAs(pr, "github.issue.get", `{"owner":"acme","name":"api","number":3}`); err == nil {
			t.Error("reading the issue, which isn't on the list, ran")
		}
		// The door and each operation the request may be.
		w, pr = tokenWithAList(t, rules, "http.raw", "github.issue.close", "github.issue.reopen", "github.issue.update")
		resp, err = w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: pr, Connection: "work-github", Tier: core.TierHTTP,
			Input: reach.Input{Method: "PATCH", Path: "/repos/acme/api/issues/3", Body: []byte(`{"state":"closed"}`), ContentType: "application/json"}})
		answers("a raw request", resp.Output, err)
	}
}

// A GraphQL mutation's caller chooses what its answer shows, also items the changed one only leads to. It catches an answer
// that hands a token with a list what it couldn't read by a call.
func TestGraphQLAnswerOfATokenWithAList(t *testing.T) {
	const beyond = `mutation Close { closeIssue(input: {}) { issue { repository { issues(first: 50) { nodes { body } } } } } }`
	for name, c := range map[string]struct {
		list  []string
		shows bool
	}{
		"no list":            {nil, true},
		"the door and close": {[]string{"graphql.raw", "github.graphql.close"}, false},
		"everything":         {[]string{"*"}, true},
	} {
		w, pr := tokenWithAList(t, "", c.list...)
		w.patterns.list = []manifest.Pattern{{ID: "github.graphql.close", As: manifest.PatternClass{Kind: manifest.KindWrite, Risk: 2},
			Match: manifest.PatternMatch{GraphQL: &manifest.GraphQLMatch{Type: manifest.GraphQLMutation, Roots: []string{"closeIssue"}}}}}
		w.router.Func = okJSON(`{"data":{"closeIssue":{"issue":{"repository":{"issues":{"nodes":[{"body":"another secret"}]}}}}}}`)
		resp, err := w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: pr, Connection: "work-github", Tier: core.TierGraphQL,
			Input: reach.Input{GraphQL: beyond}})
		if err != nil || strings.Contains(string(resp.Output), "another secret") != c.shows {
			t.Errorf("%s: %v %s", name, err, resp.Output)
		}
	}
}

// What an approved write answered is kept, and read again it shows a token with a list the same as the first time, and
// nothing once a rule forbids the read.
func TestKeptAnswerOfATokenWithAList(t *testing.T) {
	const ask = "rules: [ { id: ask-close, match: { op: { id: [github.issue.close] } }, outcome: ask } ]\n"
	w, pr := tokenWithAList(t, ask, "github.issue.close", "github.repo.get")
	held, err := w.callAs(pr, "github.issue.close", closeTheIssue)
	if err != nil || held.Approval == nil {
		t.Fatalf("not held: %v %+v", err, held)
	}
	done, err := w.approveAndExecute(held.Approval.ID)
	if err != nil || !strings.Contains(string(done.Output), "vault") {
		t.Fatalf("%v %s", err, done.Output)
	}
	a, err := w.approvals.Get(t.Context(), w.wsp, held.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		got, ok := w.results.Look(t.Context(), w.wsp, pr, a)
		if !ok || got.Err != nil || string(got.Response.Output) != string(done.Output) {
			t.Errorf("read %d: %v %v %s", i+1, ok, got.Err, got.Response.Output)
		}
	}
	denied, _ := tokenWithAList(t, noIssues)
	w.policy.Func = denied.policy.Func
	if got, ok := w.results.Look(t.Context(), w.wsp, pr, a); !ok || got.Err != nil || strings.Contains(string(got.Response.Output), "vault") {
		t.Errorf("with the read forbidden: %v %v %s", ok, got.Err, got.Response.Output)
	}
}
