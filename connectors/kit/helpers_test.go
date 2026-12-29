package kit_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// now is the fixed time of these tests.
var now = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// gcmSealer is a test CursorSealer with AES-256-GCM (the gateway uses pkg/aead).
type gcmSealer struct{ aead cipher.AEAD }

func newSealer(t testing.TB) gcmSealer {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	return gcmSealer{g}
}

func (s gcmSealer) SealCursor(plain, aad []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return s.aead.Seal(nonce, nonce, plain, aad), nil
}

func (s gcmSealer) OpenCursor(sealed, aad []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("short")
	}
	return s.aead.Open(nil, sealed[:n], sealed[n:], aad)
}

// handler answers a prepared request in tests.
type handler func(p *kit.Prepared) *kit.Response

// testCtx is a kit.Ctx over a manifest op and a handler. It records what op code asked for (before Prepare) and
// what was prepared.
type testCtx struct {
	context.Context
	op       manifest.Op
	conn     kit.Connection
	handle   handler
	asked    []*kit.Request
	prepared []*kit.Prepared
}

func newCtx(op manifest.Op, h handler) *testCtx {
	return &testCtx{Context: context.Background(), op: op, conn: kit.Connection{ID: "con_test1", Label: "work", Connector: "demo"}, handle: h}
}

func (c *testCtx) Request(method, tpl string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, tpl, opts...)
}

func (c *testCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	c.asked = append(c.asked, req)
	p, err := kit.Prepare(c.op, &manifest.Headers{Request: []string{"Accept"}}, nil, req)
	if err != nil {
		return nil, err
	}
	c.prepared = append(c.prepared, p)
	if c.handle == nil {
		return &kit.Response{Status: http.StatusNotFound, Body: []byte(`{"message":"Not Found"}`)}, nil
	}
	return c.handle(p), nil
}

func (c *testCtx) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, now)
}

func (c *testCtx) Connection() kit.Connection { return c.conn }

// sealingCtx adds a cursor sealer.
type sealingCtx struct {
	*testCtx
	gcmSealer
}

func jsonResp(status int, body string) *kit.Response {
	return &kit.Response{Status: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(body)}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ce *kit.CallError
	if !errors.As(err, &ce) || string(ce.Code) != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

func joined(problems []string) string { return strings.Join(problems, "\n") }
