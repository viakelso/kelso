package linear_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/pkg/manifest"
)

// Held writes (09 Declared reads; 06 "Declared reads are not the approved request"): every write resolves
// its issue (and a reaction its comment) with declared reads of the read ops its manifest entry lists, so the only
// request of its own, the one an approval's grant pays for, is the mutation. Regression: the lookup was the write's
// own request and used the approval's one grant, so the approved mutation was refused approval_closed. A runtime
// that sends no declared reads fails closed before anything is sent.
func TestWritesReadThroughDeclaredReads(t *testing.T) {
	m := loadManifest(t)
	issueRead := "linear.issue.get POST /graphql"
	commentRead := "linear.comment.get POST /graphql"
	for _, c := range []struct {
		op, input string
		reads     []string
		mutation  string
	}{
		{"linear.issue.create", `{"team":"ENG","title":"x","labels":["` + fakes.LinearLabelBug + `"],"assignee":"` + fakes.LinearBob + `"}`,
			[]string{"linear.team.get POST /graphql", "linear.label.list POST /graphql", "linear.user.list POST /graphql"}, "IssueCreate"},
		{"linear.comment.create", `{"issue":"ENG-1","body":"hello"}`, []string{issueRead}, "CommentCreate"},
		{"linear.issue.update", `{"issue":"ENG-1","fields":{"title":"x"},"if_updated_at":"2026-01-14T07:30:00Z"}`, []string{issueRead}, "IssueUpdate"},
		{"linear.issue.state.update", `{"issue":"ENG-1","state":"` + fakes.LinearStateEngDone + `"}`, []string{issueRead}, "IssueSetState"},
		{"linear.issue.assignee.update", `{"issue":"ENG-2","assignee":"` + fakes.LinearBob + `"}`, []string{issueRead}, "IssueSetAssignee"},
		{"linear.issue.labels.update", `{"issue":"ENG-1","add":["` + fakes.LinearLabelUrgent + `"]}`, []string{issueRead}, "IssueSetLabels"},
		{"linear.reaction.create", `{"issue":"ENG-1","emoji":"eyes"}`, []string{issueRead}, "ReactionCreate"},
		{"linear.reaction.create", `{"issue":"ENG-1","comment":"` + fakes.LinearCommentEng1a + `","emoji":"eyes"}`,
			[]string{issueRead, commentRead}, "ReactionCreate"},
	} {
		env := fakes.Start(t)
		var mo manifest.Op
		for _, o := range m.Ops {
			if o.ID == c.op {
				mo = o
			}
		}
		var op kit.AnyOp
		for _, o := range linear.Ops() {
			if o.Definition().ID == c.op {
				op = o
			}
		}
		for _, r := range c.reads {
			if ro := r[:len(r)-len(" POST /graphql")]; !slices.Contains(mo.Reads, ro) {
				t.Errorf("%s: manifest reads %v lack %s", c.op, mo.Reads, ro)
			}
		}
		b := &conformance.Backend{Client: env.Client(), Credential: fakes.LinearToken}
		newCtx := func() *conformance.Ctx {
			ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Label: "work", Connector: "linear"}, b, fakes.ScriptEpoch)
			ctx.Ops = linear.Ops()
			return ctx
		}

		ctx := newCtx()
		ctx.Previewing = true
		// Only the previews of the field update (the values it shows) and of a new issue (the names of what it sets)
		// read, and only through declared reads.
		wantPreview := 0
		if c.op == "linear.issue.update" {
			wantPreview = 1
		}
		if c.op == "linear.issue.create" {
			wantPreview = len(c.reads)
		}
		if _, err := op.RenderPreview(ctx, json.RawMessage(c.input)); err != nil || len(ctx.Sent) != wantPreview ||
			len(ctx.Reads) != wantPreview || len(ctx.Violations) != 0 {
			t.Errorf("%s preview: %v, sent %d, reads %v, violations %v", c.op, err, len(ctx.Sent), ctx.Reads, ctx.Violations)
		}

		ctx = newCtx()
		if _, err := op.Invoke(ctx, json.RawMessage(c.input)); err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		if !slices.Equal(ctx.Reads, c.reads) || len(ctx.Violations) != 0 || len(ctx.Sent) != len(c.reads)+1 {
			t.Errorf("%s: reads %v, violations %v, sent %d", c.op, ctx.Reads, ctx.Violations, len(ctx.Sent))
		}
		var last struct {
			OperationName string `json:"operationName"`
		}
		raw, _ := json.Marshal(ctx.Sent[len(ctx.Sent)-1].Body)
		if err := json.Unmarshal(raw, &last); err != nil || last.OperationName != c.mutation {
			t.Errorf("%s: the write's own request is %q, want %q", c.op, last.OperationName, c.mutation)
		}

		ctx = newCtx()
		if _, err := op.Invoke(plainCtx{ctx}, json.RawMessage(c.input)); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
			t.Errorf("%s without declared reads: %v, sent %d", c.op, err, len(ctx.Sent))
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
