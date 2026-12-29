//go:build unix

package mcpshim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
)

const handle = "fh_abcdefghijklmnopqrstuvwxyz"

var fileBytes = []byte("%PDF-1.7 the report")

// fakeFiles is a FileDelivery over a temporary write root; Fetch answers handle with fileBytes as the gateway would.
type fakeFiles struct {
	root    string
	refuse  error
	mu      sync.Mutex
	fetched []string
	opened  int
}

func (f *fakeFiles) delivery() *FileDelivery {
	return &FileDelivery{
		Open: func() (*config.Target, error) {
			f.mu.Lock()
			f.opened++
			f.mu.Unlock()
			if f.refuse != nil {
				return nil, f.refuse
			}
			return config.WriteRoots{Roots: []string{f.root}}.Open(f.root, "", false)
		},
		Fetch: func(_ context.Context, h string, tg *config.Target) (config.Saved, error) {
			f.mu.Lock()
			f.fetched = append(f.fetched, h)
			f.mu.Unlock()
			sum := sha256.Sum256(fileBytes)
			resp := &http.Response{StatusCode: 200, Header: http.Header{
				"Content-Type":        {"application/pdf"},
				"Content-Disposition": {"attachment; filename*=UTF-8''report.pdf"},
			}, Body: io.NopCloser(bytes.NewReader(fileBytes)),
				Trailer: http.Header{"Repr-Digest": {"sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"}}}
			return tg.Receive(resp, h)
		},
	}
}

func runFiles(t *testing.T, h http.Handler, files *FileDelivery, in string) []map[string]any {
	t.Helper()
	return runShim(t, h, &Shim{Files: files}, in)
}

// runShim runs s (its HTTP, Endpoint, In, Out and Log set here) against h with input in.
func runShim(t *testing.T, h http.Handler, s *Shim, in string) []map[string]any {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	var out, log bytes.Buffer
	s.HTTP, s.Endpoint, s.In, s.Out, s.Log = srv.Client(), srv.URL+"/mcp", strings.NewReader(in), &out, &log
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	var msgs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not one JSON message: %q", line)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

// downloadResult is the gateway's answer to a download tool called with deliver handle.
func downloadResult(msg map[string]any) map[string]any {
	sc := map[string]any{"status": "ok", "call": "call_1", "data": map[string]any{
		"file": map[string]any{"name": "report.pdf", "type": "application/pdf"},
		"content": map[string]any{"deliver": "handle", "handle": handle, "url": "/v1/files/" + handle,
			"expires_at": "2026-12-07T10:51:07Z", "class": "binary", "screened": false},
	}}
	text, _ := json.Marshal(sc)
	return result(msg, map[string]any{"structuredContent": sc, "content": []any{
		map[string]any{"type": "text", "text": string(text)},
		map[string]any{"type": "resource_link", "uri": "kelso-file:" + handle, "name": "report.pdf"},
	}})
}

// deliverOf reads the deliver argument the gateway received.
func deliverOf(msg map[string]any) any {
	params, _ := msg["params"].(map[string]any)
	args, _ := params["arguments"].(map[string]any)
	if in, ok := args["input"].(map[string]any); ok {
		return in["deliver"]
	}
	return args["deliver"]
}

func TestDeliverPath(t *testing.T) {
	for _, c := range []struct{ name, call string }{
		{"op tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"key":"PROJ-7","id":"10042","n":12345678901234567890,"deliver":"path"}}}`},
		{"discovery tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kelso_op_read","arguments":{"op":"jira.attachment.download","input":{"key":"PROJ-7","deliver":"path"}}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := &fakeFiles{root: t.TempDir()}
			var got map[string]any
			up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
				got = msg
				jsonReply(w, downloadResult(msg))
			}}
			msgs := runFiles(t, up, files.delivery(), c.call+"\n")
			if deliverOf(got) != "handle" {
				t.Fatalf("the gateway got deliver %v", deliverOf(got))
			}
			if strings.Contains(c.name, "op") {
				args := got["params"].(map[string]any)["arguments"].(map[string]any)
				if args["n"] != 1.2345678901234567e19 || args["key"] != "PROJ-7" {
					t.Fatalf("other arguments changed: %v", args)
				}
			}
			if len(msgs) != 1 || len(files.fetched) != 1 || files.fetched[0] != handle {
				t.Fatalf("msgs %v fetched %v", msgs, files.fetched)
			}
			res := msgs[0]["result"].(map[string]any)
			content := res["structuredContent"].(map[string]any)["data"].(map[string]any)["content"].(map[string]any)
			path := filepath.Join(files.root, "report.pdf")
			sum := sha256.Sum256(fileBytes)
			if content["deliver"] != "path" || content["path"] != path || content["sha256"] != hex.EncodeToString(sum[:]) || content["url"] != nil {
				t.Fatalf("content %v", content)
			}
			items := res["content"].([]any)
			if len(items) != 1 || !strings.Contains(items[0].(map[string]any)["text"].(string), `"deliver":"path"`) {
				t.Fatalf("content items %v", items)
			}
			if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, fileBytes) {
				t.Fatalf("file %q %v", b, err)
			}
		})
	}
}

func TestDeliverPathRefusedTarget(t *testing.T) {
	files := &fakeFiles{root: t.TempDir(), refuse: config.CheckPlatform("windows")}
	sent := 0
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { sent++; jsonReply(w, downloadResult(msg)) }}
	msgs := runFiles(t, up, files.delivery(),
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"deliver":"path"}}}`+"\n")
	if sent != 0 || len(msgs) != 1 || errCode(msgs[0]) != CodeGateway {
		t.Fatalf("sent %d, %v", sent, msgs)
	}
	data := msgs[0]["error"].(map[string]any)["data"].(map[string]any)
	if data["code"] != "file_refused" || data["problem"].(map[string]any)["detail"] != "platform" {
		t.Fatalf("data %v", data)
	}
}

func TestDeliverPathPassesOtherAnswersThrough(t *testing.T) {
	files := &fakeFiles{root: t.TempDir()}
	held := map[string]any{"structuredContent": map[string]any{"status": "approval_required", "approval": "apr_x"}}
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { jsonReply(w, result(msg, held)) }}
	msgs := runFiles(t, up, files.delivery(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"deliver":"path"}}}`+"\n"+
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"deliver":"handle"}}}`+"\n")
	if len(msgs) != 2 || len(files.fetched) != 0 || files.opened != 1 {
		t.Fatalf("msgs %v fetched %v opened %d", msgs, files.fetched, files.opened)
	}
	for _, m := range msgs {
		if m["result"].(map[string]any)["structuredContent"].(map[string]any)["status"] != "approval_required" {
			t.Fatalf("changed: %v", m)
		}
	}
	if es, _ := os.ReadDir(files.root); len(es) != 0 {
		t.Fatalf("wrote %v", es)
	}
}

func TestToolsListOffersPath(t *testing.T) {
	files := &fakeFiles{root: t.TempDir()}
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		jsonReply(w, result(msg, map[string]any{"tools": []any{
			map[string]any{"name": "jira_attachment_download", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{
				"deliver": map[string]any{"type": "string", "enum": []any{"metadata", "inline", "handle"}}}}},
			map[string]any{"name": "github_issue_get", "inputSchema": map[string]any{"type": "object"}},
		}}))
	}}
	msgs := runFiles(t, up, files.delivery(), `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n")
	tools := msgs[0]["result"].(map[string]any)["tools"].([]any)
	enum := tools[0].(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)["deliver"].(map[string]any)["enum"].([]any)
	if len(enum) != 4 || enum[3] != "path" {
		t.Fatalf("enum %v", enum)
	}
	// Without Files the list is relayed as it is.
	msgs, _ = run(t, up, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n")
	tools = msgs[0]["result"].(map[string]any)["tools"].([]any)
	if enum := tools[0].(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)["deliver"].(map[string]any)["enum"].([]any); len(enum) != 3 {
		t.Fatalf("enum %v", enum)
	}
}

func FuzzFileResponse(f *testing.F) {
	f.Add(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"inputSchema":{"properties":{"deliver":{"enum":["handle"]}}}}]}}`)
	f.Add(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"data":{"content":{"deliver":"handle","handle":"fh_x"}}}}}`)
	f.Fuzz(func(t *testing.T, b string) {
		s := &Shim{Files: &FileDelivery{Fetch: func(context.Context, string, *config.Target) (config.Saved, error) {
			return config.Saved{}, config.CheckPlatform("windows")
		}}}
		_ = offerPath([]byte(b), true)
		_ = s.deliverPath(envelope{Method: "tools/call", ID: json.RawMessage("1"), file: &pathCall{ctx: context.Background()}}, []byte(b))
	})
}

// A login without /v1 access is neither offered deliver path nor accepted with it; the answer says why.
func TestDeliverPathNeedsAPIAccess(t *testing.T) {
	files := &fakeFiles{root: t.TempDir()}
	d := files.delivery()
	checks := 0
	d.Check = func(context.Context) error { checks++; return ErrFilesUnavailable }
	calls := 0
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if msg["method"] == "tools/call" {
			calls++
		}
		jsonReply(w, result(msg, map[string]any{"tools": []any{
			map[string]any{"name": "jira_attachment_download", "inputSchema": map[string]any{"properties": map[string]any{
				"deliver": map[string]any{"enum": []any{"metadata", "inline", "handle"}}}}}}}))
	}}
	msgs := byID(runFiles(t, up, d,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n"+
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"deliver":"path"}}}`+"\n"))
	tools := msgs["1"]["result"].(map[string]any)["tools"].([]any)
	if enum := tools[0].(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)["deliver"].(map[string]any)["enum"].([]any); len(enum) != 3 {
		t.Fatalf("path offered without /v1 access: %v", enum)
	}
	data := msgs["2"]["error"].(map[string]any)["data"].(map[string]any)
	if calls != 0 || data["code"] != "file_refused" || data["problem"].(map[string]any)["detail"] != config.ReasonNoAPIAccess {
		t.Fatalf("calls %d data %v", calls, data)
	}
	if checks != 1 || files.opened != 0 {
		t.Fatalf("checked %d times, opened %d", checks, files.opened)
	}
}

// A check that failed for a passing reason (the network) is asked again.
func TestAvailabilityRetriesTransientFailures(t *testing.T) {
	n := 0
	d := &FileDelivery{Check: func(context.Context) error {
		n++
		if n == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}}
	if d.available(t.Context()) == nil || d.available(t.Context()) != nil || d.available(t.Context()) != nil || n != 2 {
		t.Fatalf("checks %d", n)
	}
}

// A fetch that fails after the call returned its handle hands the handle to the agent.
func TestDeliverPathFailureCarriesTheHandle(t *testing.T) {
	files := &fakeFiles{root: t.TempDir()}
	d := files.delivery()
	d.Fetch = func(context.Context, string, *config.Target) (config.Saved, error) {
		return config.Saved{}, config.CheckPlatform("windows")
	}
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { jsonReply(w, downloadResult(msg)) }}
	msgs := runFiles(t, up, d, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"deliver":"path"}}}`+"\n")
	data := msgs[0]["error"].(map[string]any)["data"].(map[string]any)
	if data["handle"] != handle {
		t.Fatalf("data %v", data)
	}
}
