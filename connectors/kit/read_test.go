package kit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// plainCtx is a Ctx that can't send declared reads.
type plainCtx struct{ context.Context }

func (plainCtx) Request(method, path string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, path, opts...)
}
func (plainCtx) Do(*kit.Request, any) error                { return errors.New("no") }
func (plainCtx) DoRaw(*kit.Request) (*kit.Response, error) { return nil, errors.New("no") }
func (plainCtx) Connection() kit.Connection                { return kit.Connection{} }

// readerCtx answers declared reads with a fixed response and records what it was asked.
type readerCtx struct {
	plainCtx
	resp  *kit.Response
	err   error
	asked []string
}

func (c *readerCtx) Read(op string, req *kit.Request) (*kit.Response, error) {
	c.asked = append(c.asked, op+" "+req.Method+" "+req.PathTemplate)
	return c.resp, c.err
}

func TestRead(t *testing.T) {
	req := func(c kit.Ctx) *kit.Request {
		return c.Request("GET", "/repos/{owner}/{name}", kit.Path("acme", "api"))
	}

	// A Ctx that can't read fails closed with target_unresolved, and nothing is asked.
	var out map[string]any
	err := kit.Read(plainCtx{context.Background()}, "github.repo.get", req(plainCtx{}), &out)
	var ce *kit.CallError
	if !errors.As(err, &ce) || ce.Code != problem.TargetUnresolved || !errors.Is(err, kit.ErrNoReader) {
		t.Fatalf("err %v", err)
	}

	cases := []struct {
		name  string
		resp  *kit.Response
		err   error
		class kit.ErrorClass
		want  string
	}{
		{"ok", &kit.Response{Status: 200, Header: http.Header{}, Body: []byte(`{"id":7}`)}, nil, "", "7"},
		{"not found", &kit.Response{Status: 404, Header: http.Header{}, Body: []byte(`{}`)}, nil, kit.ErrNotFound, ""},
		{"rate limited", &kit.Response{Status: 429, Header: http.Header{"Retry-After": {"3"}}}, nil, kit.ErrRateLimited, ""},
		{"refused", nil, errors.New("refused"), "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &readerCtx{plainCtx: plainCtx{context.Background()}, resp: tc.resp, err: tc.err}
			var got struct {
				ID int `json:"id"`
			}
			err := kit.Read(c, "github.repo.get", req(c), &got)
			if len(c.asked) != 1 || c.asked[0] != "github.repo.get GET /repos/{owner}/{name}" {
				t.Fatalf("asked %v", c.asked)
			}
			var se *kit.Error
			switch {
			case tc.err != nil:
				if !errors.Is(err, tc.err) {
					t.Fatalf("err %v", err)
				}
			case tc.class != "":
				if !errors.As(err, &se) || se.Class != tc.class {
					t.Fatalf("err %v, want class %s", err, tc.class)
				}
			case err != nil || got.ID != 7:
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}

	// ReadRaw leaves a non-2xx status to the caller.
	c := &readerCtx{plainCtx: plainCtx{context.Background()}, resp: &kit.Response{Status: 404}}
	if r, err := kit.ReadRaw(c, "github.repo.get", req(c)); err != nil || r.Status != 404 {
		t.Fatalf("ReadRaw %v %v", r, err)
	}
}

// opReaderCtx answers ReadOp with fixed JSON.
type opReaderCtx struct {
	plainCtx
	out   json.RawMessage
	err   error
	asked []string
}

func (c *opReaderCtx) ReadOp(op string, in json.RawMessage) (json.RawMessage, error) {
	c.asked = append(c.asked, op+" "+string(in))
	return c.out, c.err
}

func TestReadOp(t *testing.T) {
	type in struct {
		Owner string `json:"owner"`
	}
	var out struct {
		Title string `json:"title"`
	}
	if err := kit.ReadOp(plainCtx{context.Background()}, "github.pull.get", in{"acme"}, &out); !errors.Is(err, kit.ErrNoReader) {
		t.Fatalf("err %v", err)
	}
	c := &opReaderCtx{plainCtx: plainCtx{context.Background()}, out: json.RawMessage(`{"title":"Add retry"}`)}
	if err := kit.ReadOp(c, "github.pull.get", in{"acme"}, &out); err != nil || out.Title != "Add retry" ||
		len(c.asked) != 1 || c.asked[0] != `github.pull.get {"owner":"acme"}` {
		t.Fatalf("%+v %v %v", out, err, c.asked)
	}
	c = &opReaderCtx{plainCtx: plainCtx{context.Background()}, out: json.RawMessage(`[`)}
	var ce *kit.CallError
	if err := kit.ReadOp(c, "github.pull.get", in{"acme"}, &out); !errors.As(err, &ce) || ce.Code != problem.Internal {
		t.Fatalf("bad output: %v", err)
	}
	if err := kit.ReadOp(c, "github.pull.get", func() {}, &out); !errors.As(err, &ce) {
		t.Fatalf("bad input: %v", err)
	}
	c = &opReaderCtx{plainCtx: plainCtx{context.Background()}, err: kit.ErrNoReader}
	if err := kit.ReadOp(c, "github.pull.get", in{"acme"}, nil); !errors.Is(err, kit.ErrNoReader) {
		t.Fatalf("refused: %v", err)
	}
}

// budgetCtx reports a fixed read budget.
type budgetCtx struct {
	plainCtx
	left int
}

func (c budgetCtx) ReadsLeft() int { return c.left }

func TestReadsLeft(t *testing.T) {
	if n, ok := kit.ReadsLeft(plainCtx{context.Background()}); ok || n != 0 || !kit.CanRead(plainCtx{context.Background()}, 100) {
		t.Fatalf("no bound: %d %v", n, ok)
	}
	c := budgetCtx{plainCtx{context.Background()}, 2}
	if n, ok := kit.ReadsLeft(c); !ok || n != 2 || !kit.CanRead(c, 2) || kit.CanRead(c, 3) {
		t.Fatalf("bound 2: %d %v", n, ok)
	}
	if n, _ := kit.ReadsLeft(budgetCtx{plainCtx{context.Background()}, -1}); n != 0 {
		t.Fatalf("overspent: %d", n)
	}
}
