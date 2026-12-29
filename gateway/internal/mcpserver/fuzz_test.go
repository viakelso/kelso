package mcpserver_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/mcpserver"
)

// FuzzEndpoint posts arbitrary bodies and protocol headers with a valid token through the whole endpoint: the
// boundary, the protocol layer and the tools. Nothing panics, nothing reaches a broker without a well-formed call,
// and no answer is a server error.
func FuzzEndpoint(f *testing.F) {
	for _, s := range []string{
		listBody,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"github_repo_get","arguments":{"owner":"a","name":"b"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"kelso_op_describe","arguments":{"op":"github.repo.get"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"kelso_approval_wait","arguments":{"approval_id":"apr_x","timeout_s":0}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":null}`,
		`[{"jsonrpc":"2.0"}]`, `{`, ``, `"x"`,
	} {
		f.Add([]byte(s), "tools/call", "github_repo_get", mcpserver.Revision)
		f.Add([]byte(s), "", "", "2025-11-25")
	}
	w := newWorld(f, func(c *mcpserver.Config) { c.Log = slog.New(slog.DiscardHandler) }) // f.Log is off limits in the target
	w.router.Func = okRepo
	hdr := w.as(w.principal())
	f.Fuzz(func(t *testing.T, body []byte, method, name, version string) {
		r := httptest.NewRequest(http.MethodPost, origin+mcpserver.Path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set(hdr[0], hdr[1])
		r.Header.Set(hdr[2], hdr[3])
		for k, v := range map[string]string{"Mcp-Method": method, "Mcp-Name": name, "Mcp-Protocol-Version": version} {
			if v != "" && !strings.ContainsAny(v, "\r\n\x00") {
				r.Header.Set(k, v)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second) // a fuzzed wait may ask for 60 s
		defer cancel()
		rec := httptest.NewRecorder()
		w.mcp.Handler().ServeHTTP(rec, r.WithContext(ctx))
		if rec.Code >= 500 {
			t.Fatalf("%d for %q: %s", rec.Code, body, rec.Body.Bytes())
		}
	})
}
