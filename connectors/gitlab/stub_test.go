package gitlab_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// stubCtx is a kit.Ctx that answers from a table instead of a service, for states and error shapes the GitLab fake
// doesn't produce. Every request is checked with kit.Prepare against the
// op's manifest entry, as the gateway's runtime does; a refused request is recorded and fails the call.
type stubCtx struct {
	context.Context
	conformance.TestSealer
	m  manifest.Manifest
	op manifest.Op
	// answer returns the response to a prepared request; nil answers 404.
	answer func(p *kit.Prepared) *kit.Response
	sent   []*kit.Prepared
	bad    []string
	// reads lists the declared reads sent: "<op> <method> <path>", "op:<op> …" for kit.ReadOp.
	reads []string
	// account is the connection's pinned account ("" when unknown).
	account string
	// settings are the connection's settings, beside its host.
	settings map[string]string
}

var (
	_ kit.Ctx          = (*stubCtx)(nil)
	_ kit.CursorSealer = (*stubCtx)(nil)
	_ kit.Clock        = (*stubCtx)(nil)
	_ kit.Reader       = (*stubCtx)(nil)
	_ kit.OpReader     = (*stubCtx)(nil)
)

var stubNow = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func newStub(t testing.TB, m manifest.Manifest, opID string, answer func(p *kit.Prepared) *kit.Response) *stubCtx {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == opID {
			return &stubCtx{Context: t.Context(), m: m, op: o, answer: answer}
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
	cfg := map[string]string{"host": "gitlab.com"}
	for k, v := range c.settings {
		cfg[k] = v
	}
	return kit.Connection{ID: "con_stub", Label: "work", Connector: "gitlab", Config: cfg, Account: c.account}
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
		// A path value that is not one plain segment comes from the input (invalid_input); anything else is a
		// request op code should never build.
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
		resp = jsonResp(404, `{"message":"404 Not Found"}`)
	}
	return resp, nil
}

// Read sends a declared read (kit.Read) through the stub, checked against the read op's routes as the broker does.
func (c *stubCtx) Read(readOp string, req *kit.Request) (*kit.Response, error) {
	ro, err := c.m.DeclaredRead(c.op, readOp)
	if err != nil {
		c.bad = append(c.bad, "read "+readOp+": "+err.Error())
		return nil, &kit.CallError{Code: problem.Internal, Reason: "undeclared read"}
	}
	op := c.op
	c.op = ro
	defer func() { c.op = op }()
	n := len(c.sent)
	resp, err := c.DoRaw(req)
	if len(c.sent) > n {
		c.reads = append(c.reads, readOp+" "+c.sent[n].Method+" "+c.sent[n].Path)
	}
	return resp, err
}

// ReadOp runs a declared read op of the connector (kit.ReadOp) with the stub as its Ctx: its requests are checked
// against the read op's routes and recorded in reads, prefixed "op:" (screening is the gateway's, not tested here).
func (c *stubCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := c.m.DeclaredRead(c.op, readOp)
	if err != nil {
		c.bad = append(c.bad, "read op "+readOp+": "+err.Error())
		return nil, &kit.CallError{Code: problem.Internal, Reason: "undeclared read"}
	}
	var impl kit.AnyOp
	for _, o := range gitlab.Ops() {
		if d := o.Definition(); d.ID == ro.ID && d.Version == ro.Version {
			impl = o
		}
	}
	op := c.op
	c.op = ro
	defer func() { c.op = op }()
	n := len(c.sent)
	out, err := impl.Invoke(c, input)
	for _, p := range c.sent[n:] {
		c.reads = append(c.reads, "op:"+readOp+" "+p.Method+" "+p.Path)
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// writes lists the non-GET requests sent.
func (c *stubCtx) writes() []string {
	var out []string
	for _, p := range c.sent {
		if p.Method != "GET" && p.Method != "HEAD" {
			out = append(out, p.Method+" "+p.Path)
		}
	}
	return out
}

// route answers from a table keyed "METHOD /path" (the query ignored).
func route(table map[string]*kit.Response) func(p *kit.Prepared) *kit.Response {
	return func(p *kit.Prepared) *kit.Response {
		return table[p.Method+" "+strings.SplitN(p.Path, "?", 2)[0]]
	}
}

func jsonResp(status int, body string, kv ...string) *kit.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return &kit.Response{Status: status, Header: h, Body: []byte(body)}
}

func errorsAs[T error](err error, target *T) bool { return errors.As(err, target) }

// loadManifestF is loadManifest for a fuzz target's setup.
func loadManifestF(f *testing.F) manifest.Manifest { return loadManifest(f) }
