//go:build unix

package mcpshim

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
)

const stageID = "stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// toolList is a tools/list answer with an op tool whose "file" is a staged-file field and "where" is not.
const toolList = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"telegram_document_send","inputSchema":{"type":"object","properties":{` +
	`"file":{"type":"object","required":["stage"],"properties":{"stage":{"type":"string","pattern":"^stg_[a-z2-7]{26}$"}}},` +
	`"where":{"type":"object","properties":{"path":{"type":"string"}}}}}}]}}`

// learned is a shim that has seen toolList, with files.
func learned(files *FileDelivery) *Shim {
	s := &Shim{Files: files}
	s.learnTools([]byte(toolList))
	return s
}

func argsOf(msg map[string]any) map[string]any {
	params, _ := msg["params"].(map[string]any)
	args, _ := params["arguments"].(map[string]any)
	return args
}

func TestStagePath(t *testing.T) {
	for _, c := range []struct{ name, call string }{
		{"op tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"telegram_document_send","arguments":{"chat_id":-100,"file":{"path":"/w/report.txt"}}}}`},
		{"discovery tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kelso_op_write","arguments":{"op":"telegram.document.send","input":{"chat_id":-100,"file":{"path":"/w/report.txt"}}}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			var staged []string
			files := (&fakeFiles{root: t.TempDir()}).delivery()
			files.Stage = func(_ context.Context, path string) (string, error) {
				staged = append(staged, path)
				return stageID, nil
			}
			files.StageFields = func(_ context.Context, op string) ([]string, error) {
				if op != "telegram.document.send" {
					t.Errorf("fields of %s", op)
				}
				return []string{"file"}, nil
			}
			var got map[string]any
			up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
				got = msg
				jsonReply(w, result(msg, map[string]any{"content": []any{}}))
			}}
			msgs := runShim(t, up, learned(files), c.call+"\n")
			if len(staged) != 1 || staged[0] != "/w/report.txt" {
				t.Fatalf("staged %v", staged)
			}
			args := argsOf(got)
			if in, ok := args["input"].(map[string]any); ok {
				args = in
			}
			f, _ := args["file"].(map[string]any)
			if len(f) != 1 || f["stage"] != stageID {
				t.Fatalf("the gateway got file %v", args["file"])
			}
			if msgs[0]["error"] != nil {
				t.Fatalf("answer %v", msgs[0])
			}
		})
	}
}

func TestStagePathRefused(t *testing.T) {
	files := (&fakeFiles{root: t.TempDir()}).delivery()
	files.Stage = func(context.Context, string) (string, error) {
		return "", config.Refused("protected", "a kelso file")
	}
	called := false
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		called = true
		jsonReply(w, result(msg, map[string]any{}))
	}}
	msgs := runShim(t, up, learned(files), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"telegram_document_send","arguments":{"file":{"path":"/home/me/.config/kelso/x"}}}}`+"\n")
	if called {
		t.Fatal("a refused file reached the gateway")
	}
	e, _ := msgs[0]["error"].(map[string]any)
	data, _ := e["data"].(map[string]any)
	if data["code"] != "file_refused" {
		t.Fatalf("answer %v", msgs[0])
	}
}

func TestStagePathNeedsAPIAccess(t *testing.T) {
	files := (&fakeFiles{root: t.TempDir()}).delivery()
	files.Stage = func(context.Context, string) (string, error) { t.Fatal("staged"); return "", nil }
	files.Check = func(context.Context) error { return ErrFilesUnavailable }
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { t.Fatal("forwarded") }}
	msgs := runShim(t, up, learned(files), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"telegram_document_send","arguments":{"file":{"path":"/w/a"}}}}`+"\n")
	e, _ := msgs[0]["error"].(map[string]any)
	data, _ := e["data"].(map[string]any)
	if data["code"] != "file_refused" {
		t.Fatalf("answer %v", msgs[0])
	}
}

// A field that isn't only a path, and a stage id, go through untouched.
func TestStagePathLeavesOthers(t *testing.T) {
	files := (&fakeFiles{root: t.TempDir()}).delivery()
	files.Stage = func(context.Context, string) (string, error) { t.Fatal("staged"); return "", nil }
	var got map[string]any
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		got = msg
		jsonReply(w, result(msg, map[string]any{}))
	}}
	runFiles(t, up, files, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"file":{"stage":"`+stageID+`"},"where":{"path":"a","line":3}}}}`+"\n")
	f, _ := argsOf(got)["file"].(map[string]any)
	if f["stage"] != stageID {
		t.Fatalf("file %v", argsOf(got)["file"])
	}
}

// Only the fields the op's schema marks as staged files are staged: a {"path"} argument elsewhere, of an unknown tool
// or of an op whose schema has no such field is the op's own data and reaches the gateway as sent.
func TestStagePathOnlySchemaFields(t *testing.T) {
	for _, c := range []struct{ name, call, want string }{
		{"other field", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"telegram_document_send","arguments":{"where":{"path":"/etc/passwd"}}}}`, "where"},
		{"unknown tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"notion_page_create","arguments":{"file":{"path":"/etc/passwd"}}}}`, "file"},
		{"op without file fields", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kelso_op_write","arguments":{"op":"github.file.list","input":{"file":{"path":"/etc/passwd"}}}}}`, "file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := (&fakeFiles{root: t.TempDir()}).delivery()
			files.Stage = func(context.Context, string) (string, error) { t.Fatal("staged"); return "", nil }
			files.StageFields = func(context.Context, string) ([]string, error) { return nil, nil }
			var got map[string]any
			up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
				got = msg
				jsonReply(w, result(msg, map[string]any{}))
			}}
			runShim(t, up, learned(files), c.call+"\n")
			args := argsOf(got)
			if in, ok := args["input"].(map[string]any); ok {
				args = in
			}
			v, _ := args[c.want].(map[string]any)
			if v["path"] != "/etc/passwd" {
				t.Fatalf("the gateway got %v", args)
			}
		})
	}
}

func TestOfferStagePath(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"telegram_document_send","inputSchema":{"type":"object","properties":{"file":{"type":"object","required":["stage"],"properties":{"stage":{"type":"string","pattern":"^stg_[a-z2-7]{26}$"}}}}}}]}}`
	var msg map[string]any
	if err := decode(offerPath([]byte(list), true), &msg); err != nil {
		t.Fatal(err)
	}
	tool := msg["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)
	f := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)["file"].(map[string]any)
	if _, ok := f["properties"].(map[string]any)["path"]; !ok || f["required"] != nil || f["anyOf"] == nil {
		t.Fatalf("file schema %v", f)
	}
	if string(offerPath([]byte(list), false)) != list {
		t.Fatal("offered a path without Stage")
	}
}

// A list of staged files (kit.FilesField): every {"path"} element is staged, in order, and the list offers the path
// alternative on its items.
func TestStagePathList(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"gmail_send","inputSchema":{"type":"object","properties":{` +
		`"files":{"type":"array","x-kelso":["stage"],"items":{"type":"object","required":["stage"],"properties":{"stage":{"type":"string","pattern":"^stg_[a-z2-7]{26}$"}}}}}}}]}}`
	var msg map[string]any
	if err := decode(offerPath([]byte(list), true), &msg); err != nil {
		t.Fatal(err)
	}
	items := msg["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)["files"].(map[string]any)["items"].(map[string]any)
	if _, ok := items["properties"].(map[string]any)["path"]; !ok {
		t.Fatalf("items %v", items)
	}
	files := (&fakeFiles{root: t.TempDir()}).delivery()
	var staged []string
	files.Stage = func(_ context.Context, path string) (string, error) {
		staged = append(staged, path)
		return stageID, nil
	}
	s := &Shim{Files: files}
	s.learnTools([]byte(list))
	var got map[string]any
	up := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		got = msg
		jsonReply(w, result(msg, map[string]any{}))
	}}
	runShim(t, up, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gmail_send","arguments":{"files":[{"path":"/w/a.png"},{"stage":"`+stageID+`"},{"path":"/w/b.png"}]}}}`+"\n")
	if len(staged) != 2 || staged[0] != "/w/a.png" || staged[1] != "/w/b.png" {
		t.Fatalf("staged %v", staged)
	}
	l, _ := argsOf(got)["files"].([]any)
	for _, e := range l {
		if e.(map[string]any)["stage"] != stageID {
			t.Fatalf("the gateway got %v", l)
		}
	}
}
