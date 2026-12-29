package mcpshim

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestLocalize: the notice goes before the instructions of initialize and server/discover results and into a
// kelso_session_info result; errors, other tools and messages it can't read are left as they are.
func TestLocalize(t *testing.T) {
	s := &Shim{Local: &Local{Profile: "home", Rule: "only_profile", Dir: "/tmp/x"}}
	env := func(method, params string) envelope {
		return envelope{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: method, Params: json.RawMessage(params)}
	}
	notice := "kelso mcp: no folder entry matched the server's directory /tmp/x; using the only profile home " +
		"(--folder in this MCP entry sets one)."
	got := string(s.localize(env("server/discover", `{}`), []byte(`{"jsonrpc":"2.0","id":1,"result":{"instructions":"gw.","n":1.50}}`)))
	if !strings.Contains(got, `"instructions":"`+notice) || !strings.Contains(got, `gw."`) || !strings.Contains(got, `"n":1.50`) {
		t.Fatalf("discover %s", got)
	}
	info := env("tools/call", `{"name":"kelso_session_info"}`)
	got = string(s.localize(info, []byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"session":null},"content":[{"type":"text","text":"gw"}]}}`)))
	if !strings.Contains(got, `"local":{`) || !strings.Contains(got, `"folder_matched":false`) ||
		!strings.Contains(got, `"content":[{"text":"`+notice) {
		t.Fatalf("session info %s", got)
	}
	for _, tc := range []struct {
		env  envelope
		line string
	}{
		{info, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"structuredContent":{"status":"error"}}}`},
		{info, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"x"}}`},
		{env("tools/call", `{"name":"github_issue_get"}`), `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{}}}`},
		{env("tools/list", `{}`), `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`},
		{env("initialize", `{}`), `not json`},
	} {
		if got := string(s.localize(tc.env, []byte(tc.line))); got != tc.line {
			t.Errorf("%s changed:\n%s", tc.line, got)
		}
	}
	if n := (&Local{Profile: "acme", Rule: "folder_default", Folder: "~/w/acme/"}).Notice(); n !=
		"kelso mcp: profile acme (the folder entry's default, folder ~/w/acme/)." {
		t.Fatalf("notice %q", n)
	}
}

// TestNoticeFitsTheCap: directories show as ~/… and are cut from the left; the notice is at most MaxNotice bytes,
// and the whole instructions at most MaxInstructions, the notice giving way.
func TestNoticeFitsTheCap(t *testing.T) {
	l := &Local{Profile: "home", Rule: "default_profile", Dir: "/home/u/src/" + strings.Repeat("deep/", 60) + "proj",
		Home: "/home/u"}
	n := l.Notice()
	if len(n) > MaxNotice || !strings.Contains(n, "…") || !strings.Contains(n, "deep/proj;") {
		t.Fatalf("notice %d bytes: %q", len(n), n)
	}
	l.Dir = "/home/u/src/acme"
	if n := l.Notice(); !strings.Contains(n, "directory ~/src/acme;") {
		t.Fatalf("notice %q", n)
	}
	l = &Local{Profile: "acme", Rule: "folder_only", Folder: strings.Repeat("ü", 300)}
	if n := l.Notice(); len(n) > MaxNotice {
		t.Fatalf("notice %d bytes", len(n))
	}
	s := &Shim{Local: l}
	ins := strings.Repeat("g", MaxInstructions-50)
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"instructions": ins}})
	var got struct {
		Result struct {
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(s.localize(envelope{Method: "initialize", ID: json.RawMessage("1")}, line), &got); err != nil {
		t.Fatal(err)
	}
	if i := got.Result.Instructions; len(i) > MaxInstructions || !strings.HasSuffix(i, ins) || !strings.HasPrefix(i, "kelso mcp") {
		t.Fatalf("instructions %d bytes: %q", len(i), i[:80])
	}
}
