package gitlab_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// writeInputs is a valid input for every write op.
var writeInputs = map[string]string{
	"gitlab.issue.create":           `{"project":42,"title":"Crash on start"}`,
	"gitlab.issue.close":            `{"project":42,"iid":1}`,
	"gitlab.issue.reopen":           `{"project":42,"iid":3}`,
	"gitlab.issue.update":           `{"project":42,"iid":1,"fields":{"title":"x"},"if_updated_at":"2026-01-01T00:00:00Z"}`,
	"gitlab.issue.labels.update":    `{"project":42,"iid":1,"add":["p1"],"remove":["bug"]}`,
	"gitlab.issue.assignees.update": `{"project":42,"iid":1,"assignee_ids":[7001]}`,
	"gitlab.issue.react":            `{"project":42,"iid":1,"name":"eyes"}`,
	"gitlab.issue.note.create":      `{"project":42,"iid":1,"body":"On it."}`,
	"gitlab.mr.close":               `{"project":42,"iid":1}`,
	"gitlab.mr.reopen":              `{"project":42,"iid":1}`,
	"gitlab.mr.labels.update":       `{"project":42,"iid":1,"add":["needs-review"]}`,
	"gitlab.mr.assignees.update":    `{"project":42,"iid":1,"assignee_ids":[]}`,
	"gitlab.mr.react":               `{"project":42,"iid":1,"name":"tada"}`,
	"gitlab.mr.note.create":         `{"project":42,"iid":1,"body":"Rebased."}`,
	"gitlab.mr.approve":             `{"project":42,"iid":1,"sha":"` + mrSHA + `"}`,
	"gitlab.mr.unapprove":           `{"project":42,"iid":1}`,
	"gitlab.mr.merge":               `{"project":42,"iid":1,"sha":"` + mrSHA + `","squash":true}`,
	"gitlab.todo.done":              `{"todo":8002}`,
}

// mrSHA is the head of the stub's merge request (mrJSON).
var mrSHA = strings.Repeat("a", 40)

// mrJSON is merge request !1 of project 42 as GitLab returns it, open at mrSHA, with extra fields appended.
func mrJSON(extra string) string {
	return `{"id":6001,"iid":1,"project_id":42,"title":"Add widgets","state":"opened","draft":false,` +
		`"author":{"id":7002,"username":"alice-dev"},"source_branch":"widgets","target_branch":"main",` +
		`"sha":"` + mrSHA + `","merge_status":"can_be_merged","has_conflicts":false,` +
		`"head_pipeline":{"id":9001,"sha":"` + mrSHA + `","status":"success"},` +
		`"created_at":"2026-12-01T10:00:00.000Z","updated_at":"2026-12-01T10:00:00.000Z"` + extra + `}`
}

// approvalsJSON is the approval state of !1 with the account's flags.
func approvalsJSON(has, can bool) string {
	return fmt.Sprintf(`{"id":6001,"iid":1,"project_id":42,"approved":%t,"approvals_required":1,"approvals_left":%d,`+
		`"approved_by":[],"user_has_approved":%t,"user_can_approve":%t}`, has, map[bool]int{true: 0, false: 1}[has], has, can)
}

const mrPath = "/projects/42/merge_requests/1"

// readTable answers the declared reads of the approval, merge and field update ops.
func readTable(mr, approvals string) map[string]*kit.Response {
	return map[string]*kit.Response{
		"GET /projects/42": jsonResp(200, `{"id":42,"name":"Widgets","path_with_namespace":"kelso-test/widgets","visibility":"private"}`),
		"GET /projects/42/issues/1": jsonResp(200, `{"id":5001,"iid":1,"project_id":42,"title":"Crash","state":"opened",`+
			`"author":{"id":7001,"username":"kelso-gl"},"assignees":[],"labels":[],"updated_at":"2026-12-01T10:00:00.000Z"}`),
		"GET " + mrPath:                jsonResp(200, mr),
		"GET " + mrPath + "/approvals": jsonResp(200, approvals),
	}
}

// A preview writes nothing: no write op's preview sends a request, and every preview has text.
func TestPreviewsWriteNothing(t *testing.T) {
	m := loadManifest(t)
	seen := 0
	for _, op := range gitlab.Ops() {
		d := op.Definition()
		in, ok := writeInputs[d.ID]
		if !ok {
			continue
		}
		seen++
		ctx := newStub(t, m, d.ID, route(readTable(mrJSON(``), approvalsJSON(false, true))))
		p, err := op.RenderPreview(ctx, []byte(in))
		if err != nil || len(ctx.writes()) != 0 || len(ctx.bad) != 0 || len(ctx.sent) != len(ctx.reads) {
			t.Errorf("%s: preview %+v, %v, sent %d (reads %v), refused %v", d.ID, p, err, len(ctx.sent), ctx.reads, ctx.bad)
		}
		if p.Text == "" || len(p.RiskNotes) == 0 {
			t.Errorf("%s: preview without text or risk notes: %+v", d.ID, p)
		}
	}
	if seen != len(writeInputs) {
		t.Errorf("%d of %d inputs have an op", seen, len(writeInputs))
	}
}

func fakeCtx(t *testing.T, env *fakes.Env, m manifest.Manifest, opID, credential string) *conformance.Ctx {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == opID {
			b := &conformance.Backend{Client: env.Client(), Credential: credential}
			return conformance.NewCtx(t.Context(), m, o, connection, b, testkit.Epoch)
		}
	}
	t.Fatalf("no op %s", opID)
	return nil
}

func invoke(t *testing.T, env *fakes.Env, m manifest.Manifest, op kit.AnyOp, credential, input string) (any, error) {
	t.Helper()
	return op.Invoke(fakeCtx(t, env, m, op.Definition().ID, credential), json.RawMessage(input))
}

// class is a service error's class; the kit's own invalid_input (a refusal before anything is sent) counts as
// kit.ErrInvalidInput.
func class(err error) kit.ErrorClass {
	var se *kit.Error
	if errors.As(err, &se) {
		return se.Class
	}
	var ce *kit.CallError
	if errors.As(err, &ce) && ce.Code == problem.InvalidInput {
		return kit.ErrInvalidInput
	}
	return ""
}

// The common writes reach the service and leave the state GitLab keeps: close and reopen, labels, assignees, notes
// and award emoji. A read_api token can't write (source_forbidden), and the other account can't see the private
// project (not_found, as GitLab answers).
func TestWritesReachTheFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	gl := env.GitLab
	run := func(op kit.AnyOp, input string) any {
		t.Helper()
		out, err := invoke(t, env, m, op, fakes.GitLabToken, input)
		if err != nil {
			t.Fatalf("%s: %v", op.Definition().ID, err)
		}
		return out
	}

	if out := run(gitlab.IssueClose, `{"project":42,"iid":1}`).(gitlab.Issue); out.State != "closed" {
		t.Errorf("close: %+v", out)
	}
	if it, _ := gl.Item(42, "issue", 1); it.State != "closed" || it.ClosedBy == nil || it.ClosedBy.Username != fakes.GitLabUsername {
		t.Errorf("stored after close: %+v", it)
	}
	run(gitlab.IssueReopen, `{"project":42,"iid":1}`)
	run(gitlab.IssueLabelsUpdate, `{"project":42,"iid":1,"add":["p1","triaged"],"remove":["bug"]}`)
	run(gitlab.IssueAssigneesUpdate, `{"project":42,"iid":1,"assignee_ids":[7001,7003]}`)
	it, _ := gl.Item(42, "issue", 1)
	if it.State != "opened" || !slices.Equal(it.Labels, []string{"p1", "triaged"}) || len(it.Assignees) != 2 {
		t.Errorf("stored issue: %+v", it)
	}

	n := run(gitlab.IssueNoteCreate, `{"project":42,"iid":1,"body":"On it.","internal":true}`).(gitlab.Note)
	notes := gl.Notes(42, "issue", 1)
	if last := notes[len(notes)-1]; last.ID != n.ID || last.Body != "On it." || !last.Internal || n.On != gitlab.NoteOnIssue || n.IID != 1 {
		t.Errorf("note %+v, stored %+v", n, last)
	}
	run(gitlab.MRNoteCreate, `{"project":42,"iid":1,"body":"Rebased."}`)
	if notes := gl.Notes(42, "merge_request", 1); notes[len(notes)-1].Body != "Rebased." {
		t.Errorf("mr notes %+v", notes)
	}

	a := run(gitlab.MRReact, `{"project":42,"iid":1,"name":"tada"}`).(gitlab.Award)
	if aw := gl.Awards(42, "merge_request", 1); len(aw) != 1 || aw[0].Name != "tada" || a.User != fakes.GitLabUsername {
		t.Errorf("award %+v, stored %+v", a, aw)
	}
	if _, err := invoke(t, env, m, gitlab.MRReact, fakes.GitLabToken, `{"project":42,"iid":1,"name":"tada"}`); class(err) != kit.ErrConflict {
		t.Errorf("second award: %v", err)
	}
	if aw := gl.Awards(42, "merge_request", 1); len(aw) != 1 {
		t.Errorf("a refused award was stored: %+v", aw)
	}

	run(gitlab.MRClose, `{"project":42,"iid":1}`)
	if mr, _ := gl.Item(42, "merge_request", 1); mr.State != "closed" {
		t.Errorf("mr after close: %+v", mr)
	}

	if _, err := invoke(t, env, m, gitlab.IssueClose, fakes.GitLabReadToken, `{"project":42,"iid":2}`); class(err) != kit.ErrSourceForbidden {
		t.Errorf("read_api token: %v", err)
	}
	if it, _ := gl.Item(42, "issue", 2); it.State != "opened" {
		t.Errorf("a refused close changed the issue: %+v", it)
	}
	if _, err := invoke(t, env, m, gitlab.IssueNoteCreate, fakes.GitLabOtherToken, `{"project":42,"iid":1,"body":"x"}`); class(err) != kit.ErrNotFound {
		t.Errorf("other account: %v", err)
	}
}

// TestCanonicalProject: a project target is its numeric id, without leading zeros; paths, signs, spaces and ids
// beyond 2^53-1 are unresolved, never guessed.
func TestCanonicalProject(t *testing.T) {
	good := map[string]string{"42": "42", "042": "42", "0000042": "42", "1": "1", "9007199254740991": "9007199254740991"}
	for in, want := range good {
		if got, err := gitlab.CanonicalProject(nil, in); err != nil || got != want {
			t.Errorf("CanonicalProject(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "000", "-42", "+42", " 42", "42 ", "4 2", "kelso-test/widgets", "kelso-test%2Fwidgets",
		"9007199254740992", "99999999999999999999", "0x2a", "42.0", "١٢"} {
		if got, err := gitlab.CanonicalProject(nil, in); err == nil {
			t.Errorf("CanonicalProject(%q) = %q, want an error", in, got)
		}
	}
}

// TestTargetsAndBind: every op that takes a project has the canonical project target, and the bind fields are the
// route parameters the broker checks.
func TestTargetsAndBind(t *testing.T) {
	m := loadManifest(t)
	for _, op := range gitlab.Ops() {
		d := op.Definition()
		if d.ID == "gitlab.user.get" || d.ID == "gitlab.project.list" || d.ID == "gitlab.todo.done" {
			continue
		}
		if kit.Canonicalizers(op)["project"] == nil {
			t.Errorf("%s: no project canonicaliser", d.ID)
		}
		in := writeInputs[d.ID]
		if fi, ok := fileInputs[d.ID]; ok { // download_test.go
			in = fi
		}
		if d.ID == "gitlab.pipeline.job.list" {
			in = `{"project":42,"pipeline":9001}`
		}
		if d.ID == "gitlab.milestone.get" {
			in = `{"project":42,"milestone":7301}`
		}
		if in == "" {
			in = `{"project":42,"iid":1}`
			if !strings.Contains(string(d.InputSchema), `"iid"`) {
				in = `{"project":42}`
			}
		}
		desc, err := op.Describe(newStub(t, m, d.ID, nil), json.RawMessage(in))
		if err != nil || !slices.Equal(desc.Targets["project"], []string{"42"}) {
			t.Errorf("%s: targets %v, %v", d.ID, desc.Targets, err)
		}
	}
}

// TestQuickActionsRefused: a note body with a line GitLab could run as a quick action is refused by the preview and
// the call, before anything is sent, whatever the line break, the leading blanks or a code fence around it; text with
// a slash elsewhere goes through.
func TestQuickActionsRefused(t *testing.T) {
	m := loadManifest(t)
	for body, refused := range map[string]bool{
		"/close":                      true,
		"/CLOSE":                      true,
		"Done.\n/label ~triaged":      true,
		"Done.\r\n/merge":             true,
		"Done.\r/approve":             true, // GitLab deletes \r: "Done./approve" isn't a command, but a lone \r is a break elsewhere
		"Done.\n  /assign @alice-dev": true,
		"Done.\n\t/move group/other":  true,
		"Done.\u2028/close":           true,
		"Done.\n\u200b/close":         true, // a zero-width space before the slash
		"Done.\n\ufeff/close":         true,
		"```\n/approve\n```":          true, // GitLab skips fenced commands; the guard doesn't rely on that
		"/unknown_command":            true,
		"/tmp is full":                true,
		"see a/b and /tmp in text":    false,
		"path:\n  - `/etc/hosts`":     false,
		"no slash":                    false,
		"1/2 done\n> quoted /close":   false,
	} {
		in, _ := json.Marshal(map[string]any{"project": 42, "iid": 1, "body": body})
		for _, op := range []kit.AnyOp{gitlab.IssueNoteCreate, gitlab.MRNoteCreate} {
			id := op.Definition().ID
			ctx := newStub(t, m, id, func(*kit.Prepared) *kit.Response { return jsonResp(201, `{"id":1}`) })
			_, perr := op.RenderPreview(ctx, in)
			_, err := op.Invoke(ctx, in)
			if got := class(perr) == kit.ErrInvalidInput && class(err) == kit.ErrInvalidInput; got != refused {
				t.Errorf("%s %q: refused %v (preview %v, call %v), want %v", id, body, got, perr, err, refused)
			}
			if refused && len(ctx.sent) != 0 {
				t.Errorf("%s %q: sent %d requests", id, body, len(ctx.sent))
			}
			if err != nil && strings.Contains(err.Error(), body) && body != "" {
				t.Errorf("%s: the refusal quotes the body: %v", id, err)
			}
		}
	}
}

// TestQuickActionsAgainstTheFake: the fake runs quick actions as GitLab does (so a missing guard shows), and the op
// refuses them, leaving the issue as it was.
func TestQuickActionsAgainstTheFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	before, _ := env.GitLab.Item(42, "issue", 2)
	notes := len(env.GitLab.Notes(42, "issue", 2))
	_, err := invoke(t, env, m, gitlab.IssueNoteCreate, fakes.GitLabToken, `{"project":42,"iid":2,"body":"Agreed.\n/label ~security\n/close"}`)
	if class(err) != kit.ErrInvalidInput {
		t.Fatalf("quick actions: %v", err)
	}
	if after, _ := env.GitLab.Item(42, "issue", 2); after.State != before.State || !slices.Equal(after.Labels, before.Labels) ||
		len(env.GitLab.Commands()) != 0 || len(env.GitLab.Notes(42, "issue", 2)) != notes {
		t.Fatalf("the refused note changed the issue: %+v", after)
	}

	// The same body sent straight to the fake: GitLab would label and close the issue (201 with the rest as the
	// note), and a body of commands only answers 202 with no note.
	post := func(body string) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"body": body})
		req, _ := http.NewRequestWithContext(t.Context(), "POST", "https://"+fakes.HostGitLab+"/api/v4/projects/42/issues/2/notes", strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+fakes.GitLabToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if status, n := post("Agreed.\r\n/label ~security"); status != 201 || n["body"] != "Agreed." {
		t.Fatalf("mixed body: %d %v", status, n)
	}
	if it, _ := env.GitLab.Item(42, "issue", 2); !slices.Contains(it.Labels, "security") {
		t.Fatalf("the fake didn't run /label: %+v", it)
	}
	if status, out := post("/close"); status != 202 || out["id"] != nil {
		t.Fatalf("commands only: %d %v", status, out)
	}
	if it, _ := env.GitLab.Item(42, "issue", 2); it.State != "closed" {
		t.Fatalf("the fake didn't run /close: %+v", it)
	}
	if status, _ := post("```\n/reopen\n```"); status != 201 {
		t.Fatalf("fenced command: %d", status)
	}
	if it, _ := env.GitLab.Item(42, "issue", 2); it.State != "closed" {
		t.Fatal("the fake ran a fenced command")
	}
}

// TestNoteCreateAnswers: a 202 (GitLab ran the body as commands only) is an error and a 2xx without a note is an
// unknown outcome (the gateway never retries it), never a created note.
func TestNoteCreateAnswers(t *testing.T) {
	m := loadManifest(t)
	for _, tt := range []struct {
		status int
		body   string
		class  kit.ErrorClass
	}{
		{202, `{"commands_changes":{"state_event":"close"},"summary":["Closed this issue."]}`, kit.ErrInvalidInput},
		{201, `{"commands_changes":{}}`, ""},
		{200, `{"id":0}`, ""},
	} {
		ctx := newStub(t, m, "gitlab.issue.note.create", func(*kit.Prepared) *kit.Response { return jsonResp(tt.status, tt.body) })
		out, err := gitlab.IssueNoteCreate.Invoke(ctx, json.RawMessage(`{"project":42,"iid":1,"body":"Done."}`))
		if tt.class != "" {
			if class(err) != tt.class {
				t.Errorf("%d %s: %+v, %v; want %s", tt.status, tt.body, out, err, tt.class)
			}
			continue
		}
		// A 2xx without the note: the note may exist, so the outcome is unknown (never retried), not transient.
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.UnknownOutcome {
			t.Errorf("%d %s: %+v, %v; want unknown_outcome", tt.status, tt.body, out, err)
		}
	}
}

// TestIssueCreateRefusals: what GitLab would do silently with a new issue (run its description's quick actions, drop
// an assignee who isn't a member) and what it refuses is refused by the preview and the call, nothing sent; a 2xx
// without the issue is kit.ErrUpstreamBody, never a created issue (the gateway makes it unknown_outcome).
func TestIssueCreateRefusals(t *testing.T) {
	m := loadManifest(t)
	members := map[string]*kit.Response{
		"GET /projects/42":             jsonResp(200, `{"id":42,"path_with_namespace":"kelso-test/widgets"}`),
		"GET /projects/42/members/all": jsonResp(200, `[{"id":7001,"username":"kelso-gl"}]`),
	}
	for _, tt := range []struct{ name, in, want string }{
		{"quick action", `{"project":42,"title":"x","description":"Steps.\n/close"}`, "input.description: "},
		{"quick action after \\r", `{"project":42,"title":"x","description":"Steps.\r/close"}`, "input.description: "},
		{"blank title", `{"project":42,"title":" "}`, "input.title: "},
		{"label separator", `{"project":42,"title":"x","labels":["a\u2028b"]}`, "a label name"},
		{"not a member", `{"project":42,"title":"x","assignee_ids":[7001,7004]}`, "input.assignee_ids: user 7004"},
	} {
		ctx := newStub(t, m, "gitlab.issue.create", route(members))
		_, perr := gitlab.IssueCreate.RenderPreview(ctx, json.RawMessage(tt.in))
		_, err := gitlab.IssueCreate.Invoke(ctx, json.RawMessage(tt.in))
		for _, e := range []error{perr, err} {
			var ce *kit.CallError
			if !errors.As(e, &ce) || ce.Code != problem.InvalidInput || !strings.HasPrefix(ce.Reason, tt.want) {
				t.Errorf("%s: %v, want invalid_input %q", tt.name, e, tt.want)
			}
		}
		if len(ctx.writes()) != 0 || len(ctx.bad) != 0 {
			t.Errorf("%s: wrote %d, refused %v", tt.name, len(ctx.writes()), ctx.bad)
		}
	}
	for _, resp := range []*kit.Response{jsonResp(201, `{}`), jsonResp(201, `<html>`)} {
		ctx := newStub(t, m, "gitlab.issue.create", func(*kit.Prepared) *kit.Response { return resp })
		if out, err := gitlab.IssueCreate.Invoke(ctx, json.RawMessage(`{"project":42,"title":"x"}`)); !errors.Is(err, kit.ErrUpstreamBody) {
			t.Errorf("%d %s: %+v, %v; want kit.ErrUpstreamBody", resp.Status, resp.Body, out, err)
		}
	}
}

// TestLabelPreviews: label names reach a preview line, so a name with a line break, a separator or a format
// character is refused by the preview and the call, and every name is quoted on its line (an approver can't be shown
// a forged "Remove:" line).
func TestLabelPreviews(t *testing.T) {
	m := loadManifest(t)
	in := `{"project":42,"iid":1,"add":["p1","needs review"],"remove":["bug"]}`
	p, err := gitlab.IssueLabelsUpdate.RenderPreview(newStub(t, m, "gitlab.issue.labels.update", nil), json.RawMessage(in))
	if err != nil || p.Text != "Change the labels of issue #1 of project 42\nAdd: \"p1\", \"needs review\"\nRemove: \"bug\"" {
		t.Errorf("preview %q, %v", p.Text, err)
	}
	for _, bad := range []string{"p3\nRemove: x", "p3\rx", "a\u2028b", "a\u2029b", "a\u0085b", "a\u202eb", "a\u200bb", "a\x7fb", "a\tb"} {
		b, _ := json.Marshal(map[string]any{"project": 42, "iid": 1, "remove": []string{bad}})
		for _, op := range []kit.AnyOp{gitlab.IssueLabelsUpdate, gitlab.MRLabelsUpdate} {
			ctx := newStub(t, m, op.Definition().ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, `{"id":1}`) })
			_, perr := op.RenderPreview(ctx, b)
			_, err := op.Invoke(ctx, b)
			refused := func(err error) bool { return err != nil && strings.HasPrefix(err.Error(), "invalid_input") }
			if !refused(perr) || !refused(err) || len(ctx.sent) != 0 {
				t.Errorf("%s %q: preview %v, call %v, sent %d", op.Definition().ID, bad, perr, err, len(ctx.sent))
			}
		}
	}
}

// TestPaging: the next page comes from the Link header, or from X-Next-Page without one; a Link to another page
// parameter shape or a non-numeric page ends the list.
func TestPaging(t *testing.T) {
	m := loadManifest(t)
	for _, tt := range []struct {
		name string
		hdr  []string
		next bool
	}{
		{"link", []string{"Link", `<https://gitlab.com/api/v4/projects/42/issues?page=2&per_page=20>; rel="next"`}, true},
		{"x-next-page", []string{"X-Next-Page", "2"}, true},
		{"last page", []string{"X-Next-Page", ""}, false},
		{"bad page", []string{"X-Next-Page", "2; drop"}, false},
		{"huge page", []string{"X-Next-Page", "12345678901"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newStub(t, m, "gitlab.issue.list", func(*kit.Prepared) *kit.Response {
				return jsonResp(http.StatusOK, `[]`, tt.hdr...)
			})
			out, err := gitlab.IssueList.Invoke(ctx, json.RawMessage(`{"project":42}`))
			if err != nil {
				t.Fatal(err)
			}
			if got := out.(kit.Page[gitlab.IssueSummary]).Next != ""; got != tt.next {
				t.Errorf("next %v, want %v", got, tt.next)
			}
		})
	}
}

// TestMergeChecks: the merge reads the merge request first; a draft, a conflict, a moved head, a closed one or one
// merged at another head is refused before sending; one merged at the pinned head is a no-op; GitLab's own refusals
// are conflicts, and a 2xx that doesn't say merged is an unknown outcome.
func TestMergeChecks(t *testing.T) {
	m := loadManifest(t)
	in := []byte(writeInputs["gitlab.mr.merge"])
	merged := `{"id":6001,"iid":1,"project_id":42,"state":"merged","sha":"` + mrSHA + `","merge_commit_sha":"` + strings.Repeat("c", 40) + `"}`
	for _, tt := range []struct {
		name  string
		mr    string
		put   *kit.Response
		class kit.ErrorClass
		write bool
	}{
		{"mergeable", mrJSON(``), jsonResp(200, merged), "", true},
		{"draft", mrJSON(`,"draft":true`), nil, kit.ErrConflict, false},
		{"conflicts", strings.Replace(mrJSON(``), `"has_conflicts":false`, `"has_conflicts":true`, 1), nil, kit.ErrConflict, false},
		{"head moved", strings.Replace(mrJSON(``), `"sha":"`+mrSHA, `"sha":"`+strings.Repeat("b", 40), 1), nil, kit.ErrConflict, false},
		{"closed", strings.Replace(mrJSON(``), `"opened"`, `"closed"`, 1), nil, kit.ErrConflict, false},
		{"merged at the pinned head", strings.Replace(mrJSON(``), `"opened"`, `"merged"`, 1), nil, "", false},
		{"merged at another head", strings.Replace(strings.Replace(mrJSON(``), `"opened"`, `"merged"`, 1), `"sha":"`+mrSHA, `"sha":"`+strings.Repeat("b", 40), 1), nil, kit.ErrConflict, false},
		{"409", mrJSON(``), jsonResp(409, `{"message":"SHA does not match HEAD of source branch"}`), kit.ErrConflict, true},
		{"405", mrJSON(``), jsonResp(405, `{"message":"405 Method Not Allowed"}`), kit.ErrConflict, true},
		{"422", mrJSON(``), jsonResp(422, `{"message":"Branch cannot be merged"}`), kit.ErrConflict, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			table := readTable(tt.mr, approvalsJSON(false, true))
			table["PUT "+mrPath+"/merge"] = tt.put
			ctx := newStub(t, m, "gitlab.mr.merge", route(table))
			pv, err := gitlab.MRMerge.RenderPreview(ctx, in)
			if err != nil || len(ctx.writes()) != 0 {
				t.Fatalf("preview %v, writes %v", err, ctx.writes())
			}
			if refused := strings.Contains(strings.Join(pv.RiskNotes, "\n"), "Will be refused"); refused != (tt.class != "" && !tt.write) {
				t.Errorf("preview notes %v", pv.RiskNotes)
			}
			_, err = gitlab.MRMerge.Invoke(ctx, in)
			if tt.class == "" && err != nil || tt.class != "" && class(err) != tt.class {
				t.Errorf("error %v, want %q", err, tt.class)
			}
			if got := len(ctx.writes()) > 0; got != tt.write {
				t.Errorf("writes %v", ctx.writes())
			}
			if len(ctx.bad) != 0 {
				t.Errorf("refused requests %v", ctx.bad)
			}
		})
	}
	table := readTable(mrJSON(``), "")
	table["PUT "+mrPath+"/merge"] = jsonResp(200, mrJSON(``))
	_, err := gitlab.MRMerge.Invoke(newStub(t, m, "gitlab.mr.merge", route(table)), in)
	var ce *kit.CallError
	if !errorsAs(err, &ce) || ce.Code != problem.UnknownOutcome {
		t.Errorf("a 200 still open: %v", err)
	}
}

// TestApproveChecks: approve and unapprove read the approval state first: a repeat sends nothing, an approval the
// account can't give is refused before sending.
func TestApproveChecks(t *testing.T) {
	m := loadManifest(t)
	after := jsonResp(201, approvalsJSON(true, false))
	for _, tt := range []struct {
		op       kit.AnyOp
		has, can bool
		class    kit.ErrorClass
		write    bool
	}{
		{gitlab.MRApprove, false, true, "", true},
		{gitlab.MRApprove, true, false, "", false},
		{gitlab.MRApprove, false, false, kit.ErrConflict, false},
		{gitlab.MRUnapprove, true, false, "", true},
		{gitlab.MRUnapprove, false, true, "", false},
	} {
		id := tt.op.Definition().ID
		table := readTable(mrJSON(``), approvalsJSON(tt.has, tt.can))
		table["POST "+mrPath+"/approve"], table["POST "+mrPath+"/unapprove"] = after, after
		ctx := newStub(t, m, id, route(table))
		_, err := tt.op.Invoke(ctx, []byte(writeInputs[id]))
		if tt.class == "" && err != nil || tt.class != "" && class(err) != tt.class {
			t.Errorf("%s has %v can %v: %v", id, tt.has, tt.can, err)
		}
		if got := len(ctx.writes()) > 0; got != tt.write || len(ctx.bad) != 0 {
			t.Errorf("%s has %v can %v: writes %v, refused %v", id, tt.has, tt.can, ctx.writes(), ctx.bad)
		}
	}
}

// TestApproveIsCritical: an approval can complete an auto-merge, so gitlab.mr.approve carries a critical effect like
// gitlab.mr.merge: the floor holds both for a human with a passkey, never a reviewer agent (07 Floor).
func TestApproveIsCritical(t *testing.T) {
	m := loadManifest(t)
	for _, id := range []string{"gitlab.mr.approve", "gitlab.mr.merge"} {
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })
		if i < 0 {
			t.Fatalf("no op %s", id)
		}
		o := m.Ops[i]
		if o.Risk != 4 || !slices.ContainsFunc(o.Effects, func(e string) bool { return slices.Contains(manifest.CriticalEffects, e) }) {
			t.Errorf("%s: risk %d effects %v, want critical", id, o.Risk, o.Effects)
		}
	}
}

// TestApprovePreviewAutoMerge: the approval's preview states the auto-merge setting, and warns when it is on (the
// approval can merge) or unknown.
func TestApprovePreviewAutoMerge(t *testing.T) {
	m := loadManifest(t)
	for _, tt := range []struct {
		extra, line, note string
	}{
		{`,"merge_when_pipeline_succeeds":true`, "Auto-merge: on", "Auto-merge is on"},
		{`,"merge_when_pipeline_succeeds":false`, "Auto-merge: off", ""},
		{``, "Auto-merge: unknown", "didn't say whether auto-merge is on"},
	} {
		ctx := newStub(t, m, "gitlab.mr.approve", route(readTable(mrJSON(tt.extra), approvalsJSON(false, true))))
		pv, err := gitlab.MRApprove.RenderPreview(ctx, []byte(writeInputs["gitlab.mr.approve"]))
		if err != nil || len(ctx.writes()) != 0 {
			t.Fatalf("%s: %v, writes %v", tt.line, err, ctx.writes())
		}
		notes := strings.Join(pv.RiskNotes, "\n")
		mentions := strings.Contains(strings.ToLower(notes), "auto-merge")
		if !strings.Contains(pv.Text, "\n"+tt.line) || mentions != (tt.note != "") || !strings.Contains(notes, tt.note) {
			t.Errorf("%s: text %q notes %q", tt.line, pv.Text, notes)
		}
	}
}

// approvalsSeq answers the approvals read with each of states in turn (the last one repeats) and the approve and
// unapprove POSTs with post.
func approvalsSeq(states []*kit.Response, post *kit.Response) func(p *kit.Prepared) *kit.Response {
	n := 0
	return func(p *kit.Prepared) *kit.Response {
		switch path := strings.SplitN(p.Path, "?", 2)[0]; {
		case p.Method == "GET" && path == mrPath:
			return jsonResp(200, mrJSON(``))
		case p.Method == "GET" && path == mrPath+"/approvals":
			r := states[min(n, len(states)-1)]
			n++
			return r
		case p.Method == "POST":
			return post
		}
		return nil
	}
}

// TestApprovalRaces: GitLab's 401 to an approval the user may not give (including one given meanwhile) and its
// 404 to withdrawing an approval that isn't there are not a refused credential or a missing merge request: the run
// reads again and answers the no-op or the fixed refusal. A credential that is really refused fails the re-read with
// its own class.
func TestApprovalRaces(t *testing.T) {
	m := loadManifest(t)
	unauth := jsonResp(401, `{"message":"401 Unauthorized"}`)
	notFound := jsonResp(404, `{"message":"404 Not found"}`)
	open, approved, cant := jsonResp(200, approvalsJSON(false, true)), jsonResp(200, approvalsJSON(true, false)), jsonResp(200, approvalsJSON(false, false))
	for _, tt := range []struct {
		name   string
		op     kit.AnyOp
		states []*kit.Response
		post   *kit.Response
		class  kit.ErrorClass // "" means success
		other  bool           // an error that is neither success nor conflict
	}{
		{"approved meanwhile", gitlab.MRApprove, []*kit.Response{open, approved}, unauth, "", false},
		{"may not approve", gitlab.MRApprove, []*kit.Response{open, cant}, unauth, kit.ErrConflict, false},
		{"credential refused", gitlab.MRApprove, []*kit.Response{open, unauth}, unauth, kit.ErrAuthInvalid, false},
		{"withdrawn meanwhile", gitlab.MRUnapprove, []*kit.Response{approved, open}, notFound, "", false},
		{"merge request gone", gitlab.MRUnapprove, []*kit.Response{approved, notFound}, notFound, kit.ErrNotFound, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id := tt.op.Definition().ID
			ctx := newStub(t, m, id, approvalsSeq(tt.states, tt.post))
			out, err := tt.op.Invoke(ctx, []byte(writeInputs[id]))
			switch {
			case tt.other:
				if err == nil || class(err) == kit.ErrConflict {
					t.Errorf("error %v, want the re-read's", err)
				}
			case tt.class == "" && err != nil:
				t.Errorf("error %v", err)
			case tt.class != "" && class(err) != tt.class:
				t.Errorf("error %v, want %s", err, tt.class)
			}
			if tt.class == "" && !tt.other {
				if r := out.(gitlab.ApprovalResult); r.Changed {
					t.Errorf("a race reported as a change: %+v", r)
				}
			}
			if len(ctx.bad) != 0 {
				t.Errorf("refused requests %v", ctx.bad)
			}
		})
	}
}
