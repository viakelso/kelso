package google_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// inputsCtx records the input of every declared op read (kit.ReadOp) and runs it as the conformance Ctx does.
type inputsCtx struct {
	*conformance.Ctx
	inputs []json.RawMessage
}

func (c *inputsCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	c.inputs = append(c.inputs, input)
	return c.Ctx.ReadOp(readOp, input)
}

// The read that screens a message before a write changes it (trash, untrash, labels) or before an attachment of it
// is fetched asks for the body a read of the message may return, the connection's max_body_chars: a sign-in code
// past the read's default cut (20000 characters) would otherwise pass the screening unseen, while the agent's own
// read of the whole body is withheld.
func TestScreeningReadAsksForTheWholeBody(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{
		{google.MessageTrash, `{"id":"` + fakes.GmailInvoice + `"}`},
		{google.MessageUntrash, `{"id":"` + fakes.GmailInvoice + `"}`},
		{google.MessageLabelsUpdate, `{"id":"` + fakes.GmailPlain + `","add":["STARRED"]}`},
	} {
		for _, most := range []string{"", "300000"} {
			ctx := &inputsCtx{Ctx: e.ctx(c.op)}
			want := google.DefaultMaxBodyChars
			if most != "" {
				ctx.Conn.Config = map[string]string{"max_body_chars": most}
				want = 300000
			}
			if _, err := c.op.Invoke(ctx, json.RawMessage(c.input)); err != nil {
				t.Fatalf("%s: %v", c.op.Definition().ID, err)
			}
			if len(ctx.inputs) != 1 {
				t.Fatalf("%s: %d declared reads", c.op.Definition().ID, len(ctx.inputs))
			}
			var in google.MessageGetIn
			if err := json.Unmarshal(ctx.inputs[0], &in); err != nil || in.MaxBodyChars != want || in.Fields != kit.FieldsFull {
				t.Errorf("%s (max_body_chars %q): the screening read asked %s", c.op.Definition().ID, most, ctx.inputs[0])
			}
		}
	}
}
