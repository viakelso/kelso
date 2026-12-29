package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoIn struct {
	Text string `json:"text"`
}

type echoOut struct {
	Echo string `json:"echo"`
}

// officialServer is the MCP reference implementation's streamable HTTP server with one tool, stateless as the
// gateway's pinned revision is.
func officialServer(jsonResponse bool) http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-gateway", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "kelso_echo", Description: "echo the text"},
		func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, echoOut, error) {
			if in.Text == "fail" {
				return nil, echoOut{}, fmt.Errorf("refused")
			}
			return nil, echoOut{Echo: in.Text}, nil
		})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: jsonResponse})
}

// TestMCPInteropWithTheReferenceImplementation runs the reference MCP client over stdio against `kelso mcp`, which
// relays with its DPoP-bound /mcp token to the reference server behind the fake gateway: tool listing, a tool call, a
// tool error and ping, for the pinned revision and the previous one, with JSON and SSE responses.
func TestMCPInteropWithTheReferenceImplementation(t *testing.T) {
	for _, tc := range []struct {
		version string
		json    bool
	}{{"2026-07-28", true}, {"2026-07-28", false}, {"2025-11-25", true}, {"2025-11-25", false}} {
		t.Run(fmt.Sprintf("%s/json=%v", tc.version, tc.json), func(t *testing.T) {
			h := newHarness(t)
			h.login()
			h.g.RequireNonce = true
			h.g.MCP = officialServer(tc.json)

			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			var stderr lockedWriter
			env := h.env()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			exit := make(chan int, 1)
			go func() {
				exit <- Run(ctx, Env{Args: []string{"mcp"}, Stdin: inR, Stdout: outW, Stderr: &stderr,
					Getenv: func(k string) string { return env[k] }, HTTPClient: h.g.Client()})
				_ = outW.Close()
			}()

			client := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil)
			cs, err := client.Connect(ctx, &mcp.IOTransport{Reader: outR, Writer: inW}, &mcp.ClientSessionOptions{ProtocolVersion: tc.version})
			if err != nil {
				t.Fatalf("connect: %v (stderr: %s)", err, stderr.String())
			}
			tools, err := cs.ListTools(ctx, nil)
			if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "kelso_echo" {
				t.Fatalf("tools/list: %v %+v", err, tools)
			}
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "kelso_echo", Arguments: map[string]any{"text": "hello"}})
			if err != nil || res.IsError {
				t.Fatalf("tools/call: %v %+v", err, res)
			}
			if out, _ := res.StructuredContent.(map[string]any); out["echo"] != "hello" {
				t.Fatalf("result %+v", res.StructuredContent)
			}
			res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "kelso_echo", Arguments: map[string]any{"text": "fail"}})
			if err != nil || !res.IsError {
				t.Fatalf("tool error: %v %+v", err, res)
			}
			if err := cs.Ping(ctx, nil); err != nil {
				t.Fatalf("ping: %v", err)
			}
			_ = cs.Close()
			if code := <-exit; code != 0 {
				t.Fatalf("kelso mcp exit %d: %s", code, stderr.String())
			}
			mcpPosts := 0
			for _, r := range h.g.Requests() {
				if r.Path == "/mcp" {
					mcpPosts++
				}
			}
			if mcpPosts < 4 {
				t.Fatalf("%d posts reached /mcp", mcpPosts)
			}
		})
	}
}

func TestMCPNeedsSignIn(t *testing.T) {
	h := newHarness(t)
	r := h.runIn(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n", "mcp")
	if r.code != 4 || r.out != "" || !strings.Contains(r.err, "kelso login") {
		t.Fatalf("exit %d out %q err %s", r.code, r.out, r.err)
	}
}

type lockedWriter struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
