package jira_test

import (
	"encoding/json"
	"errors"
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

// Held writes (09 Declared reads; 06 "Declared reads are not the approved request"): every write reads the
// issue (and a transition its transitions) only through declared reads, so its one request of its own, the one an
// approval's grant pays for, is the write. A runtime that sends no declared reads fails closed before anything is
// sent.
func TestWritesReadThroughDeclaredReads(t *testing.T) {
	ref := `"project":"` + fakes.JiraProjectKel + `","issue":"` + fakes.JiraIssueInject + `"`
	for _, c := range []struct {
		op, input, write string
		reads            []string
	}{
		{"atlassian.jira.issue.create", `{"project":"` + fakes.JiraProjectKel + `","issue_type":"10002","summary":"x","assignee":"` + fakes.JiraOtherAccountID + `"}`,
			"POST /issue", []string{"atlassian.jira.project.get", "atlassian.jira.user.lookup"}},
		{"atlassian.jira.issue.comment.create", `{` + ref + `,"body":"hi"}`, "POST /issue/{issue}/comment",
			[]string{"atlassian.jira.issue.get"}},
		{"atlassian.jira.issue.transition", `{` + ref + `,"transition":"` + fakes.JiraTransitionStart + `","to":"In Progress"}`,
			"POST /issue/{issue}/transitions", []string{"atlassian.jira.issue.get", "atlassian.jira.issue.transition.list", "atlassian.jira.issue.transition.list"}},
		{"atlassian.jira.issue.assign", `{` + ref + `,"assignee":"` + fakes.JiraOtherAccountID + `"}`, "PUT /issue/{issue}/assignee",
			[]string{"atlassian.jira.issue.get"}},
		{"atlassian.jira.issue.labels.update", `{` + ref + `,"add":["board"]}`, "PUT /issue/{issue}", []string{"atlassian.jira.issue.get"}},
		{"atlassian.jira.issue.update", `{` + ref + `,"fields":{"duedate":"2027-01-15"},"if_updated_at":"2026-01-14T13:00:00.000+0000"}`, "PUT /issue/{issue}", []string{"atlassian.jira.issue.field.list"}},
	} {
		env := fakes.Start(t)
		_, ctx, err := cloudCall(t, env, c.op, c.input)
		if err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		var got []string
		for _, r := range ctx.Reads {
			op, _, _ := strings.Cut(r, " ")
			got = append(got, op)
		}
		if strings.Join(got, ",") != strings.Join(c.reads, ",") || len(ctx.Violations) != 0 || len(ctx.Asked) != len(c.reads)+1 {
			t.Errorf("%s: reads %v, violations %v, %d request(s)", c.op, ctx.Reads, ctx.Violations, len(ctx.Asked))
		}
		if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != c.write {
			t.Errorf("%s: its own request is %s %s, want %s", c.op, last.Method, last.PathTemplate, c.write)
		}

		m := loadManifest(t)
		mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == c.op })]
		op := jira.Ops()[slices.IndexFunc(jira.Ops(), func(o kit.AnyOp) bool { return o.Definition().ID == c.op })]
		ctx = conformance.NewCtx(t.Context(), m, mo, cloudConn,
			&conformance.Backend{Client: env.Client(), Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
		if _, err := op.Invoke(plainCtx{ctx}, json.RawMessage(c.input)); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
			t.Errorf("%s without declared reads: %v, sent %d", c.op, err, len(ctx.Sent))
		}
		if _, err := op.RenderPreview(plainCtx{ctx}, json.RawMessage(c.input)); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
			t.Errorf("%s preview without declared reads: %v, sent %d", c.op, err, len(ctx.Sent))
		}
	}
}

// plainCtx hides the conformance Ctx's Reader and OpReader: a runtime that sends no declared reads.
type plainCtx struct{ c *conformance.Ctx }

func (p plainCtx) Deadline() (time.Time, bool)                 { return p.c.Deadline() }
func (p plainCtx) Done() <-chan struct{}                       { return p.c.Done() }
func (p plainCtx) Err() error                                  { return p.c.Err() }
func (p plainCtx) Value(k any) any                             { return p.c.Value(k) }
func (p plainCtx) Connection() kit.Connection                  { return p.c.Connection() }
func (p plainCtx) Do(r *kit.Request, out any) error            { return p.c.Do(r, out) }
func (p plainCtx) DoRaw(r *kit.Request) (*kit.Response, error) { return p.c.DoRaw(r) }
func (p plainCtx) Request(m, path string, o ...kit.RequestOption) *kit.Request {
	return p.c.Request(m, path, o...)
}
