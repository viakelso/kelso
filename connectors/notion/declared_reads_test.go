package notion_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

// Held writes (09 Declared reads; 06 "Declared reads are not the approved request"): every write reads the
// page (a reply its discussion, a status update the database's options) only through declared reads of the read
// op whose route it is, so its one request of its own, the one an approval's grant pays for, is the write.
// Regression: the page check was the write's own request and used the approval's one grant, so the approved write
// was refused approval_closed. A runtime that sends no declared reads fails closed before anything is sent.
func TestWritesReadThroughDeclaredReads(t *testing.T) {
	m := loadManifest(t)
	page := "notion.page.get GET /pages/{page}"
	t1, tasks := q(fakes.NotionTask1), q(fakes.NotionDBTasks)
	for _, c := range []struct {
		op, input, write string
		reads            []string
	}{
		{"notion.comment.create", `{"page":` + t1 + `,"database":` + tasks + `,"body":"hi"}`, "POST /comments", []string{page}},
		{"notion.comment.create", `{"page":` + t1 + `,"discussion":` + q(fakes.NotionDiscussion1) + `,"body":"hi"}`, "POST /comments",
			[]string{"notion.discussion.get GET /pages/{page}", "notion.discussion.get GET /comments"}},
		{"notion.page.status.update", `{"page":` + t1 + `,"property":"Status","status":"Done"}`, "PATCH /pages/{page}",
			[]string{page, "notion.database.get GET /databases/{database}"}},
		{"notion.block.append", `{"page":` + t1 + `,"blocks":["hi"]}`, "PATCH /blocks/{block}/children", []string{page}},
		{"notion.page.update", `{"page":` + t1 + `,"fields":{"Status":"Done","Notes":"x"},"if_updated_at":"2026-01-13T13:30:00.000Z"}`, "PATCH /pages/{page}",
			[]string{page, "notion.database.get GET /databases/{database}"}},
	} {
		env := fakes.Start(t)
		mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == c.op })]
		op := notion.Ops()[slices.IndexFunc(notion.Ops(), func(o kit.AnyOp) bool { return o.Definition().ID == c.op })]
		newCtx := func() *conformance.Ctx {
			ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Connector: notion.ID},
				&conformance.Backend{Client: env.Client(), Credential: fakes.NotionToken}, fakes.ScriptEpoch)
			ctx.Ops = notion.Ops()
			return ctx
		}
		ctx := newCtx()
		if _, err := op.Invoke(ctx, json.RawMessage(c.input)); err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		if !slices.Equal(ctx.Reads, c.reads) || len(ctx.Violations) != 0 || len(ctx.Asked) != len(c.reads)+1 {
			t.Errorf("%s: reads %v, violations %v, %d request(s)", c.op, ctx.Reads, ctx.Violations, len(ctx.Asked))
		}
		if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != c.write {
			t.Errorf("%s: its own request is %s %s, want %s", c.op, last.Method, last.PathTemplate, c.write)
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
