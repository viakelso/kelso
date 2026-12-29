package telegram_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

// Held writes (09 Declared reads; 06 "Declared reads are not the approved request"): the edit reads the chat (and,
// in a channel, the bot's membership) only through declared reads, so its one request of its own, the one an
// approval's grant pays for, is the edit. Regression: the reads were the edit's own requests and used the
// approval's one grant, so the approved edit was refused approval_closed. A runtime that sends no declared reads
// fails closed before anything is sent.
func TestEditReadsThroughDeclaredReads(t *testing.T) {
	m := loadManifest(t)
	mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "telegram.message.update" })]
	for _, c := range []struct {
		input string
		reads []string
	}{
		{`{` + supergroup + `,"message_id":11,"text":"Looking into it; the runner is out of disk."}`,
			[]string{"telegram.chat.get GET /getChat"}},
		{`{` + channel + `,"message_id":30,"text":"Release 1.4 is out; 1.4.1 follows."}`,
			[]string{"telegram.chat.get GET /getChat", "telegram.chat.membership.get GET /getChatMember"}},
	} {
		env := fakes.Start(t)
		newCtx := func() *conformance.Ctx {
			ctx := conformance.NewCtx(t.Context(), m, mo, connection,
				&conformance.Backend{Client: env.Client(), Credential: fakes.TelegramBotToken}, fakes.ScriptEpoch)
			ctx.Ops = telegram.Ops()
			return ctx
		}
		ctx := newCtx()
		if _, err := telegram.MessageUpdate.Invoke(ctx, json.RawMessage(c.input)); err != nil {
			t.Fatalf("%s: %v", c.input, err)
		}
		if !slices.Equal(ctx.Reads, c.reads) || len(ctx.Violations) != 0 || len(ctx.Asked) != len(c.reads)+1 {
			t.Errorf("%s: reads %v, violations %v, %d request(s)", c.input, ctx.Reads, ctx.Violations, len(ctx.Asked))
		}
		if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != "POST /editMessageText" {
			t.Errorf("its own request is %s %s", last.Method, last.PathTemplate)
		}
		for _, r := range mo.Routes {
			if !strings.Contains(r.Path, "editMessageText") {
				t.Errorf("the edit's manifest entry lists a read route of its own: %s %s", r.Method, r.Path)
			}
		}

		ctx = newCtx()
		if _, err := telegram.MessageUpdate.Invoke(plainCtx{ctx}, json.RawMessage(c.input)); !errors.Is(err, kit.ErrNoReader) || len(ctx.Sent) != 0 {
			t.Errorf("%s without declared reads: %v, sent %d", c.input, err, len(ctx.Sent))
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
