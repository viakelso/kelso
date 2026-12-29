package mattermost_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

// Held writes (09 Declared reads; 06 "Declared reads are not the approved request"): the edit and the reaction
// read the post (its author and channel) only through a declared read of mattermost.post.get, so their one request
// of their own, the one an approval's grant pays for, is the write. Regression: the read was the write's own request
// and used the approval's one grant, so the approved write was refused approval_closed. A runtime that sends no
// declared reads fails closed before anything is sent.
func TestWritesReadThroughDeclaredReads(t *testing.T) {
	m := loadManifest(t)
	for _, c := range []struct{ op, write string }{
		{"mattermost.post.update", "PUT /posts/{post_id}/patch"},
		{"mattermost.post.react", "POST /reactions"},
	} {
		env := fakes.Start(t)
		mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == c.op })]
		newCtx := func() *conformance.Ctx {
			ctx := conformance.NewCtx(t.Context(), m, mo, connection,
				&conformance.Backend{Client: env.Client(), Credential: fakes.MattermostToken}, testkit.Epoch)
			ctx.Ops = mattermost.Ops()
			return ctx
		}
		ctx := newCtx()
		if _, err := opByID(t, c.op).Invoke(ctx, json.RawMessage(writeInputs[c.op])); err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		want := []string{"mattermost.post.get GET /posts/{post_id}"}
		if !slices.Equal(ctx.Reads, want) || len(ctx.Violations) != 0 || len(ctx.Asked) != 2 {
			t.Errorf("%s: reads %v, violations %v, %d request(s)", c.op, ctx.Reads, ctx.Violations, len(ctx.Asked))
		}
		if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != c.write {
			t.Errorf("%s: its own request is %s %s, want %s", c.op, last.Method, last.PathTemplate, c.write)
		}

		ctx = newCtx()
		if _, err := opByID(t, c.op).Invoke(plainCtx{ctx}, json.RawMessage(writeInputs[c.op])); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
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

// Direct messages to a user (1.7.0): the post reads the direct channel through a declared read of
// mattermost.dm.get, so its one request of its own is the post in that channel; without declared reads it fails
// closed before anything is sent.
func TestDirectMessageReadsThroughDeclaredRead(t *testing.T) {
	m := loadManifest(t)
	const op = "mattermost.dm.post.create"
	in := json.RawMessage(`{"user_id":"` + fakes.MattermostOtherUserID + `","message":"The review is done."}`)
	env := fakes.Start(t)
	mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == op })]
	newCtx := func() *conformance.Ctx {
		ctx := conformance.NewCtx(t.Context(), m, mo, connection,
			&conformance.Backend{Client: env.Client(), Credential: fakes.MattermostToken}, testkit.Epoch)
		ctx.Ops = mattermost.Ops()
		return ctx
	}
	ctx := newCtx()
	out, err := opByID(t, op).Invoke(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := out.(mattermost.Post); !ok || p.ChannelID != fakes.MattermostDirect {
		t.Errorf("posted %#v, want a post in the direct channel %s", out, fakes.MattermostDirect)
	}
	if want := []string{"mattermost.dm.get GET /users/me/channels"}; !slices.Equal(ctx.Reads, want) || len(ctx.Violations) != 0 {
		t.Errorf("reads %v, violations %v", ctx.Reads, ctx.Violations)
	}
	if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != "POST /posts" {
		t.Errorf("its own request is %s %s, want POST /posts", last.Method, last.PathTemplate)
	}
	ctx = newCtx()
	if _, err := opByID(t, op).Invoke(plainCtx{ctx}, in); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
		t.Errorf("without declared reads: %v, sent %d", err, len(ctx.Sent))
	}
}
