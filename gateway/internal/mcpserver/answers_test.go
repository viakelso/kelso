package mcpserver_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/gateway/internal/core"
)

// watched reports each write of a response's body.
type watched struct {
	http.ResponseWriter
	wrote func()
}

func (w watched) Write(b []byte) (int, error) { w.wrote(); return w.ResponseWriter.Write(b) }
func (w watched) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// A broker's answer is counted while the tool result made of it is written, and not after.
func TestAnswerIsHeldUntilTheResultIsWritten(t *testing.T) {
	w := newWorld(t)
	h := w.srv.Config.Handler
	var most atomic.Int64
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(watched{rw, func() { most.Store(max(most.Load(), int64(w.router.Held()))) }}, r)
	}))
	t.Cleanup(w.srv.Close)
	cs := w.client(w.principal(), "", nil)
	if res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api"}}); err != nil || res.IsError {
		t.Fatalf("%v %+v", err, texts(res))
	}
	if most.Load() != core.MCPCopies {
		t.Fatalf("%d answers held while the result was written", most.Load())
	}
	for end := time.Now().Add(10 * time.Second); w.router.Held() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d answers still held", w.router.Held())
		}
	}
}
