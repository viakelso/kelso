package mattermost_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

// stubCtx is a kit.Ctx that answers from a table instead of a service, for answers the fake doesn't give (a
// service that names another channel, an unconfirmed write). Every request is checked with kit.Prepare against the
// op's manifest entry, as the gateway's runtime does; a refused request is recorded and fails the call.
type stubCtx struct {
	context.Context
	conformance.TestSealer
	m       manifest.Manifest
	op      manifest.Op
	account string
	// answer returns the response to a prepared request; nil answers 404.
	answer func(p *kit.Prepared) *kit.Response
	sent   []*kit.Prepared
	bad    []string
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
			return &stubCtx{Context: t.Context(), m: m, op: o, answer: answer, account: fakes.MattermostUserID}
		}
	}
	t.Fatalf("no manifest op %s", opID)
	return nil
}

func (c *stubCtx) Now() time.Time { return stubNow }

// ReadOp implements kit.OpReader as the gateway does: it runs the declared read op's own code, its requests checked
// against that op's manifest entry.
func (c *stubCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := c.m.DeclaredRead(c.op, readOp)
	if err != nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read not in the op's manifest reads"}
	}
	i := slices.IndexFunc(mattermost.Ops(), func(o kit.AnyOp) bool {
		d := o.Definition()
		return d.ID == ro.ID && d.Version == ro.Version
	})
	if i < 0 {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "no such read op"}
	}
	op := c.op
	c.op = ro
	defer func() { c.op = op }()
	out, err := mattermost.Ops()[i].Invoke(c, input)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (c *stubCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}

func (c *stubCtx) Connection() kit.Connection {
	return kit.Connection{ID: "con_stub", Label: "work", Connector: "mattermost", Config: map[string]string{"host": fakes.HostMattermost},
		Account: c.account}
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
		resp = resp404()
	}
	return resp, nil
}

func resp404() *kit.Response {
	return resp(404, `{"id":"app.post.get.app_error","message":"Unable to get the post.","status_code":404}`)
}

// newRequest is an authenticated GET to the fake.
func newRequest(url, token string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}
