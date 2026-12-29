package telegram_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

// stubCtx is a kit.Ctx that answers from a function instead of a service, for answers the Telegram fake doesn't
// give (a 2xx without a message, a group migrated to a supergroup, a broken body). Every request is checked with
// kit.Prepare against the op's manifest entry, as the gateway's runtime does; a refused request is recorded and
// fails the call.
type stubCtx struct {
	context.Context
	conformance.TestSealer
	m  manifest.Manifest
	op manifest.Op
	// answer returns the response to a prepared request; nil answers 404 "chat not found".
	answer func(p *kit.Prepared) *kit.Response
	sent   []*kit.Prepared
	bad    []string
	// account is the connection's pinned account (the bot id); newStub sets the conformance connection's.
	account string
	// reads lists the declared op reads (kit.ReadOp) op code ran, by read op id.
	reads []string
}

var (
	_ kit.Ctx          = (*stubCtx)(nil)
	_ kit.OpReader     = (*stubCtx)(nil)
	_ kit.CursorSealer = (*stubCtx)(nil)
	_ kit.Clock        = (*stubCtx)(nil)
)

var stubNow = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func newStub(t testing.TB, m manifest.Manifest, opID string, answer func(p *kit.Prepared) *kit.Response) *stubCtx {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == opID {
			return &stubCtx{Context: t.Context(), m: m, op: o, answer: answer, account: connection.Account}
		}
	}
	t.Fatalf("no manifest op %s", opID)
	return nil
}

func (c *stubCtx) Now() time.Time { return stubNow }

func (c *stubCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}

func (c *stubCtx) Connection() kit.Connection {
	conn := connection
	conn.Account = c.account
	return conn
}

func (c *stubCtx) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, stubNow)
}

func (c *stubCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	p, err := kit.Prepare(c.op, c.m.Headers, c.m.Limits, req)
	if err != nil {
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput {
			c.bad = append(c.bad, req.Method+" "+req.PathTemplate+": "+err.Error())
		}
		return nil, err
	}
	c.sent = append(c.sent, p)
	var resp *kit.Response
	if c.answer != nil {
		resp = c.answer(p)
	}
	if resp == nil {
		resp = jsonResp(400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`)
	}
	return resp, nil
}

// ReadOp implements kit.OpReader as the gateway does: it runs the declared read op's own code, its requests checked
// against that op's manifest entry.
func (c *stubCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := c.m.DeclaredRead(c.op, readOp)
	if err != nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read not in the op's manifest reads"}
	}
	i := slices.IndexFunc(telegram.Ops(), func(o kit.AnyOp) bool {
		d := o.Definition()
		return d.ID == ro.ID && d.Version == ro.Version
	})
	if i < 0 {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "no such read op"}
	}
	c.reads = append(c.reads, readOp)
	op := c.op
	c.op = ro
	defer func() { c.op = op }()
	out, err := telegram.Ops()[i].Invoke(c, input)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func jsonResp(status int, body string, kv ...string) *kit.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return &kit.Response{Status: status, Header: h, Body: []byte(body)}
}

func errorsAs[T error](err error, target *T) bool { return errors.As(err, target) }
