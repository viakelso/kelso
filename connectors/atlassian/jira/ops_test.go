package jira_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// call runs one op on conn through the conformance Ctx (the kit's checks, the fence, credential injection, the leak
// scan) against client.
func call(t *testing.T, client *http.Client, conn kit.Connection, cred, variant, opID, input string) (any, *conformance.Ctx, error) {
	t.Helper()
	m := loadManifest(t)
	var op kit.AnyOp
	for _, o := range jira.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	if op == nil || i < 0 {
		t.Fatalf("no op %s", opID)
	}
	ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], conn,
		&conformance.Backend{Client: client, Credential: cred, Variant: variant}, testkit.Epoch)
	ctx.Ops = jira.Ops()
	out, err := op.Invoke(ctx, json.RawMessage(input))
	return out, ctx, err
}

func cloudCall(t *testing.T, env *fakes.Env, opID, input string) (any, *conformance.Ctx, error) {
	return call(t, env.Client(), cloudConn, fakes.JiraCloudCredential, "cloud_token", opID, input)
}

func dcCall(t *testing.T, env *fakes.Env, opID, input string) (any, *conformance.Ctx, error) {
	return call(t, env.Client(), serverConn, fakes.JiraServerToken, "server_pat", opID, input)
}

func class(err error) string {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return string(se.Class)
	case errors.As(err, &ce):
		return string(ce.Code)
	case err == nil:
		return ""
	}
	return "other"
}

// TestProjectCheck: every op that names an issue refuses an issue outside the named project with not_found, sends
// nothing but the read of the issue, and changes nothing, so a rule on targets.project holds for issue ids.
func TestProjectCheck(t *testing.T) {
	other := `"project":"` + fakes.JiraProjectOps + `","issue":"` + fakes.JiraIssuePlain + `"`
	ops := map[string]string{
		"atlassian.jira.issue.get":             `{` + other + `}`,
		"atlassian.jira.issue.comment.list":    `{` + other + `}`,
		"atlassian.jira.issue.transition.list": `{` + other + `}`,
		"atlassian.jira.issue.comment.create":  `{` + other + `,"body":"hello"}`,
		"atlassian.jira.issue.transition":      `{` + other + `,"transition":"31","to":"Done"}`,
		"atlassian.jira.issue.assign":          `{` + other + `,"unassign":true}`,
		"atlassian.jira.issue.labels.update":   `{` + other + `,"add":["x"]}`,
		"atlassian.jira.issue.field.list":      `{` + other + `}`,
		"atlassian.jira.issue.update":          `{` + other + `,"fields":{"summary":"x"},"if_updated_at":"2026-01-15T09:00:00.000+0000"}`,
	}
	for opID, input := range ops {
		t.Run(opID, func(t *testing.T) {
			env := fakes.Start(t)
			before, _ := env.Jira.Issue(fakes.JiraIssuePlain)
			_, ctx, err := cloudCall(t, env, opID, input)
			if class(err) != "not_found" {
				t.Fatalf("err = %v, want not_found", err)
			}
			if len(ctx.Sent) != 1 || ctx.Sent[0].Method != "GET" {
				t.Fatalf("sent %v, want only the issue read", ctx.Sent)
			}
			after, _ := env.Jira.Issue(fakes.JiraIssuePlain)
			if !after.Updated.Equal(before.Updated) || after.Status != before.Status || len(after.Comments) != len(before.Comments) {
				t.Fatal("the issue changed")
			}
		})
	}
}

// rewrite is a transport that answers every request with body.
type rewrite struct{ body string }

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

// TestSearchConfinedToProject: whatever Jira answers, the search returns only issues of the named project (defence
// in depth behind CheckJQL).
func TestSearchConfinedToProject(t *testing.T) {
	body := `{"issues":[
		{"id":"10106","key":"SEC-1","fields":{"summary":"other project","project":{"id":"10002"},"status":{"name":"To Do","statusCategory":{"key":"new"}},"updated":"2026-01-14T14:30:00.000+0000"}},
		{"id":"10101","key":"KEL-1","fields":{"summary":"ours","project":{"id":"10000"},"status":{"name":"To Do","statusCategory":{"key":"new"}},"updated":"2026-01-15T09:00:00.000+0000"}}
	],"isLast":true}`
	out, _, err := call(t, &http.Client{Transport: rewrite{body}}, cloudConn, fakes.JiraCloudCredential, "cloud_token",
		"atlassian.jira.issue.search", `{"project":"10000"}`)
	if err != nil {
		t.Fatal(err)
	}
	page := out.(kit.Page[jira.IssueSummary])
	if len(page.Items) != 1 || page.Items[0].ID != "10101" {
		t.Fatalf("items %+v", page.Items)
	}
}

// TestHiddenProjectSearch: a project the account can't browse searches as empty, as Jira answers.
func TestHiddenProjectSearch(t *testing.T) {
	env := fakes.Start(t)
	out, _, err := dcCall(t, env, "atlassian.jira.issue.search", `{"project":"`+fakes.JiraProjectHidden+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if page := out.(kit.Page[jira.IssueSummary]); len(page.Items) != 0 {
		t.Fatalf("items %+v", page.Items)
	}
}

// TestWritesReachTheFake: each common write changes the issue as asked, on both deployments.
func TestWritesReachTheFake(t *testing.T) {
	for name, do := range map[string]func(*testing.T, *fakes.Env, string, string) (any, *conformance.Ctx, error){"cloud": cloudCall, "dc": dcCall} {
		t.Run(name, func(t *testing.T) {
			env := fakes.Start(t)
			ref := `"project":"` + fakes.JiraProjectKel + `","issue":"` + fakes.JiraIssueInject + `"`
			assignee := fakes.JiraOtherAccountID
			if name == "dc" {
				assignee = fakes.JiraOtherUserName
			}
			steps := []struct{ op, input string }{
				{"atlassian.jira.issue.comment.create", `{` + ref + `,"body":"Thanks, triaged."}`},
				{"atlassian.jira.issue.transition", `{` + ref + `,"transition":"` + fakes.JiraTransitionStart + `","to":"In Progress"}`},
				{"atlassian.jira.issue.assign", `{` + ref + `,"assignee":"` + assignee + `"}`},
				{"atlassian.jira.issue.labels.update", `{` + ref + `,"add":["board"]}`},
			}
			for _, s := range steps {
				if _, _, err := do(t, env, s.op, s.input); err != nil {
					t.Fatalf("%s: %v", s.op, err)
				}
			}
			is, _ := env.Jira.Issue(fakes.JiraIssueInject)
			if is.Status != "In Progress" || is.Assignee != fakes.JiraOtherHandle || !slices.Equal(is.Labels, []string{"board"}) ||
				len(is.Comments) != 1 || is.Comments[0] != "Thanks, triaged." {
				t.Fatalf("issue %+v", is)
			}
			// Closing and reopening: the Done transition sets the resolution; leaving Done clears it.
			if _, _, err := do(t, env, "atlassian.jira.issue.transition", `{`+ref+`,"transition":"`+fakes.JiraTransitionDone+`","to":"Done"}`); err != nil {
				t.Fatal(err)
			}
			if is, _ := env.Jira.Issue(fakes.JiraIssueInject); is.Resolution != "Done" {
				t.Fatalf("resolution %q", is.Resolution)
			}
			if _, _, err := do(t, env, "atlassian.jira.issue.transition", `{`+ref+`,"transition":"`+fakes.JiraTransitionToDo+`","to":"To Do"}`); err != nil {
				t.Fatal(err)
			}
			if is, _ := env.Jira.Issue(fakes.JiraIssueInject); is.Resolution != "" || is.Status != "To Do" {
				t.Fatalf("issue %+v", is)
			}
		})
	}
}

// TestNaturalWritesAreIdempotent: repeating a transition, an assignment or a label change sends no second write.
func TestNaturalWritesAreIdempotent(t *testing.T) {
	env := fakes.Start(t)
	ref := `"project":"` + fakes.JiraProjectKel + `","issue":"` + fakes.JiraIssuePlain + `"`
	for _, s := range []struct{ op, input string }{
		{"atlassian.jira.issue.transition", `{` + ref + `,"transition":"` + fakes.JiraTransitionStart + `","to":"in progress"}`},
		{"atlassian.jira.issue.assign", `{` + ref + `,"assignee":"` + fakes.JiraAccountID + `"}`},
		{"atlassian.jira.issue.labels.update", `{` + ref + `,"add":["bug"],"remove":["absent"]}`},
		// A stale if_updated_at: every field already has its value, so the update succeeds without a write (a retry).
		{"atlassian.jira.issue.update", `{` + ref + `,"fields":{"duedate":"2026-01-30","priority":{"name":"High"},"assignee":{"accountId":"` + fakes.JiraAccountID + `"}},"if_updated_at":"2020-01-01T00:00:00.000+0000"}`},
	} {
		out, ctx, err := cloudCall(t, env, s.op, s.input)
		if err != nil {
			t.Fatalf("%s: %v", s.op, err)
		}
		for _, x := range ctx.Sent {
			if x.Method != "GET" {
				t.Errorf("%s sent %s %s", s.op, x.Method, x.URL)
			}
		}
		if b, _ := json.Marshal(out); !bytes.Contains(b, []byte(`"changed":false`)) && !bytes.Contains(b, []byte(`"changed":[]`)) {
			t.Errorf("%s: %s", s.op, b)
		}
	}
}

// TestTransitionMovedOn: a transition approved for one status is refused when the workflow now leads elsewhere, and
// nothing is posted.
func TestTransitionMovedOn(t *testing.T) {
	env := fakes.Start(t)
	_, ctx, err := cloudCall(t, env, "atlassian.jira.issue.transition",
		`{"project":"10000","issue":"`+fakes.JiraIssueInject+`","transition":"`+fakes.JiraTransitionDone+`","to":"In Progress"}`)
	if class(err) != "conflict" {
		t.Fatalf("err = %v", err)
	}
	// Only the declared reads (the issue, and its transitions) were sent.
	for _, x := range ctx.Sent {
		if x.Method != "GET" {
			t.Errorf("sent %s %s", x.Method, x.URL)
		}
	}
	if len(ctx.Sent) == 0 || len(ctx.Reads) != len(ctx.Sent) {
		t.Fatalf("sent %d, reads %v", len(ctx.Sent), ctx.Reads)
	}
}

// TestCaptcha: Data Center's CAPTCHA after failed sign-ins is auth_invalid with fixed text.
func TestCaptcha(t *testing.T) {
	env := fakes.Start(t)
	env.Jira.RequireCaptcha()
	_, _, err := dcCall(t, env, "atlassian.jira.user.get", `{}`)
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrAuthInvalid || !strings.Contains(se.Message, "CAPTCHA") {
		t.Fatalf("err = %v", err)
	}
}

// TestCredentialOnTheWrongDeployment: each credential goes as the variant the broker picks for it (basic for the
// Cloud "email:token", bearer for a Data Center token), and neither opens the other deployment's host: auth_invalid
// without the service's text.
func TestCredentialOnTheWrongDeployment(t *testing.T) {
	env := fakes.Start(t)
	if _, _, err := call(t, env.Client(), serverConn, fakes.JiraCloudCredential, "cloud_token", "atlassian.jira.user.get", `{}`); class(err) != "auth_invalid" {
		t.Fatalf("cloud credential on data center: err = %v", err)
	}
	if _, _, err := call(t, env.Client(), cloudConn, fakes.JiraServerToken, "server_pat", "atlassian.jira.user.get", `{}`); class(err) != "auth_invalid" {
		t.Fatalf("data center token on cloud: err = %v", err)
	}
}

// TestUserGet: the account and its deployment, with no e-mail address.
func TestUserGet(t *testing.T) {
	env := fakes.Start(t)
	for name, c := range map[string]struct {
		do         func(*testing.T, *fakes.Env, string, string) (any, *conformance.Ctx, error)
		id, deploy string
	}{"cloud": {cloudCall, fakes.JiraAccountID, jira.DeploymentCloud}, "dc": {dcCall, fakes.JiraUserName, jira.DeploymentDataCenter}} {
		out, _, err := c.do(t, env, "atlassian.jira.user.get", `{}`)
		if err != nil {
			t.Fatal(err)
		}
		me := out.(jira.Me)
		if me.ID != c.id || me.Deployment != c.deploy || !me.Active {
			t.Errorf("%s: %+v", name, me)
		}
		if b, _ := json.Marshal(me); bytes.Contains(b, []byte("@")) {
			t.Errorf("%s: output carries an e-mail address: %s", name, b)
		}
	}
}

// failCtx is a Ctx whose requests fail: previews must not send.
type failCtx struct{ context.Context }

func (failCtx) Request(m, p string, o ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(m, p, o...)
}
func (failCtx) Do(*kit.Request, any) error                { return errors.New("sent") }
func (failCtx) DoRaw(*kit.Request) (*kit.Response, error) { return nil, errors.New("sent") }
func (failCtx) Connection() kit.Connection                { return cloudConn }

// preview renders an op's preview on Cloud as the gateway does: service content only through declared op reads
// (kit.ReadOp), which send only GETs; a plain request or a write is a test failure.
func preview(t *testing.T, env *fakes.Env, opID, input string) (kit.Preview, error) {
	t.Helper()
	m := loadManifest(t)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	j := slices.IndexFunc(jira.Ops(), func(o kit.AnyOp) bool { return o.Definition().ID == opID })
	if i < 0 || j < 0 {
		t.Fatalf("no op %s", opID)
	}
	ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn,
		&conformance.Backend{Client: env.Client(), Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
	ctx.Ops, ctx.Previewing = jira.Ops(), true
	p, err := jira.Ops()[j].RenderPreview(ctx, json.RawMessage(input))
	if len(ctx.Violations) != 0 || len(ctx.Reads) != len(ctx.Asked) {
		t.Errorf("%s preview: violations %v; %d request(s), %d of them declared reads", opID, ctx.Violations, len(ctx.Asked), len(ctx.Reads))
	}
	for _, r := range ctx.Asked {
		if r.Method != "GET" {
			t.Errorf("%s preview sent %s %s", opID, r.Method, r.PathTemplate)
		}
	}
	return p, err
}

// TestPreviews: every write's preview only reads (declared reads of atlassian.jira.issue.get), names the issue by key and
// summary beside its ids (the current assignee by name, the new one by the id the approval binds, named too when it is the reporter), changes nothing,
// and refuses an issue outside the project like the write would. Regression: the previews
// read the issue with plain requests, which the gateway refuses in a preview (target_unresolved).
func TestPreviews(t *testing.T) {
	env := fakes.Start(t)
	before, _ := env.Jira.Issue("KEL-1")
	ref := `"project":"10000","issue":"10101"`
	for op, c := range map[string]struct{ input, want string }{
		"atlassian.jira.issue.comment.create": {`{` + ref + `,"body":"x"}`, `Comment on KEL-1 "Crash on start when the config is empty" (issue 10101 in project KEL, 10000)`},
		"atlassian.jira.issue.transition":     {`{` + ref + `,"transition":"31","to":"Done"}`, `from status "In Progress" to "Done" (transition 31)`},
		"atlassian.jira.issue.assign":         {`{` + ref + `,"assignee":"` + fakes.JiraOtherAccountID + `"}`, `to "Bob Other" (` + fakes.JiraOtherAccountID + `) (now "Alice Tester" (` + fakes.JiraAccountID + `))`},
		"atlassian.jira.issue.labels.update":  {`{` + ref + `,"add":["a"],"remove":["b"]}`, "Labels of KEL-1"},
		"atlassian.jira.issue.update":         {`{` + ref + `,"fields":{"duedate":"2026-02-27"},"if_updated_at":"2026-01-15T09:00:00.000+0000"}`, "duedate: \"2026-01-30\" -> duedate: \"2026-02-27\""},
	} {
		p, err := preview(t, env, op, c.input)
		// A field update's lines are in Before and After (kit.FieldsPreview).
		if text := p.Text + "\n" + p.Before + " -> " + p.After; err != nil || !strings.Contains(text, c.want) {
			t.Errorf("%s: preview %q, %v; want it to contain %q", op, text, err, c.want)
		}
		other := strings.Replace(c.input, `"project":"10000"`, `"project":"10001"`, 1)
		if _, err := preview(t, env, op, other); class(err) != "not_found" {
			t.Errorf("%s: preview of an issue outside the project: %v", op, err)
		}
	}
	if after, _ := env.Jira.Issue("KEL-1"); !reflect.DeepEqual(before, after) {
		t.Errorf("a preview changed the issue: %+v -> %+v", before, after)
	}
}

// TestIssueCreate: a new issue is created as asked on both deployments, with its id, key and URL in the answer; the
// preview names the project, the type and the assignee. A transient failure and a 2xx without the issue are an
// unknown outcome, never an error an agent would retry into a second issue.
func TestIssueCreate(t *testing.T) {
	for name, do := range map[string]func(*testing.T, *fakes.Env, string, string) (any, *conformance.Ctx, error){"cloud": cloudCall, "dc": dcCall} {
		env := fakes.Start(t)
		assignee, host := fakes.JiraOtherAccountID, cloudConn.Config["host"]
		if name == "dc" {
			assignee, host = fakes.JiraOtherUserName, serverConn.Config["host"]
		}
		out, _, err := do(t, env, "atlassian.jira.issue.create", `{"project":"10000","issue_type":"10002","summary":"Upload stalls","description":"At 99%.","labels":["board"],"assignee":"`+assignee+`"}`)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c := out.(jira.Created)
		is, ok := env.Jira.Issue(c.IssueID)
		if !ok || c.ProjectID != "10000" || c.Key != is.Key || c.URL != "https://"+host+"/browse/"+c.Key ||
			is.Assignee != fakes.JiraOtherHandle || !slices.Equal(is.Labels, []string{"board"}) {
			t.Errorf("%s: %+v, issue %+v", name, c, is)
		}
	}
	p, err := preview(t, fakes.Start(t), "atlassian.jira.issue.create", `{"project":"10000","issue_type":"10002","summary":"Upload stalls","labels":["a","b"],"assignee":"`+fakes.JiraOtherAccountID+`"}`)
	if want := "New issue in project KEL \"Kelso Board\" (10000)\nType: \"Bug\" (10002)\nLabels: \"a\", \"b\"\nAssignee: \"Bob Other\" (" + fakes.JiraOtherAccountID + ")"; err != nil || p.Text != want {
		t.Errorf("preview %q, %v; want %q", p.Text, err, want)
	}
	for _, answer := range []struct {
		status int
		body   string
	}{{201, "<html>"}, {201, `{}`}, {201, `{"id":"10200"}`}} {
		client := &http.Client{Transport: createAnswer{answer.status, answer.body}}
		_, _, err := call(t, client, cloudConn, fakes.JiraCloudCredential, "cloud_token", "atlassian.jira.issue.create",
			`{"project":"10000","issue_type":"10001","summary":"x"}`)
		if !errors.Is(err, kit.ErrUpstreamBody) { // the gateway makes it unknown_outcome
			t.Errorf("%d %s: %v, want kit.ErrUpstreamBody", answer.status, answer.body, err)
		}
	}
}

// createAnswer is a transport that answers a project read with a project and everything else with status and body.
type createAnswer struct {
	status int
	body   string
}

func (a createAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	status, body := a.status, a.body
	if req.Method == http.MethodGet {
		status, body = 200, `{"id":"10000","key":"KEL","name":"Kelso Board","issueTypes":[{"id":"10001","name":"Task"}]}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

// TestAssignAutomatic: Jira's -1 (automatic assignee) is refused, not taken as a user id.
func TestAssignAutomatic(t *testing.T) {
	env := fakes.Start(t)
	for _, a := range []string{"-1", "-x"} {
		if _, _, err := cloudCall(t, env, "atlassian.jira.issue.assign", `{"project":"10000","issue":"10101","assignee":"`+a+`"}`); class(err) != "invalid_input" {
			t.Errorf("assignee %q: %v", a, err)
		}
	}
}

// TestCanonicalTargets: ids canonicalise without leading zeros; keys and anything else are refused.
func TestCanonicalTargets(t *testing.T) {
	for in, want := range map[string]string{"10000": "10000", "010000": "10000", "1": "1"} {
		if got, err := jira.CanonicalProject(nil, in); err != nil || got != want {
			t.Errorf("CanonicalProject(%q) = %q, %v", in, got, err)
		}
		if got, err := jira.CanonicalIssue(nil, in); err != nil || got != want {
			t.Errorf("CanonicalIssue(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "000", "KEL", "KEL-1", "-1", "1e5", " 1", "1234567890123456789", strings.Repeat("0", 65) + "1"} {
		if got, err := jira.CanonicalProject(nil, in); err == nil {
			t.Errorf("CanonicalProject(%q) = %q, want an error", in, got)
		}
	}
}

// TestIssueUpdateIfUnchanged: an update with the issue's updated time as the field list read it goes through; once
// the issue changed (another update), the same precondition is a conflict and nothing more is sent.
func TestIssueUpdateIfUnchanged(t *testing.T) {
	env := fakes.Start(t)
	ref := `"project":"` + fakes.JiraProjectKel + `","issue":"` + fakes.JiraIssuePlain + `"`
	out, _, err := cloudCall(t, env, "atlassian.jira.issue.field.list", `{`+ref+`}`)
	if err != nil {
		t.Fatal(err)
	}
	var ef jira.EditFields
	if b, err := json.Marshal(out); err != nil || json.Unmarshal(b, &ef) != nil || ef.Updated == "" {
		t.Fatalf("field list %v", out)
	}
	updated := ef.Updated
	env.Clock.Advance(time.Minute)
	in := `{` + ref + `,"fields":{"summary":"Renamed"},"if_updated_at":"` + updated + `"}`
	if _, _, err := cloudCall(t, env, "atlassian.jira.issue.update", in); err != nil {
		t.Fatalf("first update: %v", err)
	}
	in = `{` + ref + `,"fields":{"summary":"Renamed again"},"if_updated_at":"` + updated + `"}`
	_, ctx, err := cloudCall(t, env, "atlassian.jira.issue.update", in)
	if class(err) != "conflict" {
		t.Fatalf("second update: %v, want conflict", err)
	}
	for _, x := range ctx.Sent {
		if x.Method != "GET" {
			t.Errorf("sent %s %s", x.Method, x.URL)
		}
	}
	if is, _ := env.Jira.Issue(fakes.JiraIssuePlain); is.Summary != "Renamed" {
		t.Errorf("summary %q", is.Summary)
	}
}
