package app

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/sdk/go/view"
)

// `kelso mcp` in a folder that allows several profiles (34 kelso mcp with several profiles): one server, the
// profiles' tools merged, each call sent to its profile with its own token and view.

// perProfileServer is a gateway /mcp that serves, per request, the tools of the profile its view names: the
// built-ins every profile has, a tool both profiles share, and one of the profile's own.
func perProfileServer() http.Handler {
	servers := map[string]*mcp.Server{}
	for _, name := range []string{"default", "home", "acme-ro"} {
		s := mcp.NewServer(&mcp.Implementation{Name: "fake-gateway", Version: "1"},
			&mcp.ServerOptions{Instructions: "gateway instructions for " + name + "."})
		s.AddTool(&mcp.Tool{Name: "kelso_session_info", InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: map[string]any{"session": nil},
					Content: []mcp.Content{&mcp.TextContent{Text: "session of " + name}}}, nil
			})
		s.AddTool(&mcp.Tool{Name: "github_issue_get", InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "denied for " + name}}}, nil
			})
		s.AddTool(&mcp.Tool{Name: name + "_only", InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: map[string]any{"from": name}, Content: []mcp.Content{}}, nil
			})
		servers[name] = s
	}
	return mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		v, err := view.FromHeader(r.Header.Values(view.Header))
		if err != nil {
			return nil
		}
		return servers[v.Profile]
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

func appendConfig(t *testing.T, p *profiles, src string) {
	t.Helper()
	path := filepath.Join(p.userDir(), "config.toml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, []byte("\n"+src)...), 0o600); err != nil { //nolint:gosec // G703: the test's own config
		t.Fatal(err)
	}
}

func TestMCPServesTheFolderProfilesTogether(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "home", "--gateway", p.g.URL()))
	p.cwd = p.mkdir("work/acme")
	appendConfig(t, p, `[[folder]]
path = "~/work/acme"
profiles = ["default", "home", "later"]
default = "default"
note = "ACME."

[folder.profile.home]
focus = { services = ["github"] }
`)
	appendConfig(t, p, "[profile.later]\ngateway = \""+p.g.URL()+"\"\n")
	p.g.MCP = perProfileServer()

	cs, stop := runMCPProfiles(t, p)
	ins := cs.InitializeResult().Instructions
	for _, want := range []string{"kelso mcp: profiles default, home, later for folder ~/work/acme",
		"Profile later is unavailable: ",
		"gateway instructions for default.", "gateway instructions for home."} {
		if !strings.Contains(ins, want) {
			t.Fatalf("instructions lack %q:\n%s", want, ins)
		}
	}
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	want := []string{"default_github_issue_get", "default_kelso_session_info", "default_only",
		"home_github_issue_get", "home_kelso_session_info", "home_only"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}

	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "home_kelso_session_info"})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	sc := res.StructuredContent.(map[string]any)
	local, _ := sc["local"].(map[string]any)
	if sc["profile"] != "home" || local["profile"] != "home" || local["rule"] != "folder_profiles" {
		t.Fatalf("session info %v", sc)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "default_github_issue_get"})
	if err != nil || !res.IsError || res.Content[0].(*mcp.TextContent).Text != "profile default: denied for default" {
		t.Fatalf("%v %+v", err, res)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	// Every request carried its own profile's view: the folder's settings for that profile.
	seen := map[string]int{}
	for _, r := range p.g.Requests() {
		if r.Path != "/mcp" {
			continue
		}
		v, err := view.FromHeader(r.Header.Values(view.Header))
		if err != nil {
			t.Fatal(err)
		}
		seen[v.Profile]++
		if v.Note != "ACME." || (v.Profile == "home") != slices.Equal(v.Services, []string{"github"}) {
			t.Fatalf("view %+v", v)
		}
	}
	if seen["default"] == 0 || seen["home"] == 0 {
		t.Fatalf("views %v", seen)
	}
	// --profile still serves one profile, under the gateway's own names.
	cs, stop = runMCPProfiles(t, p, "--profile", "home")
	tools, err = cs.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 3 || tools.Tools[0].Name == "home_kelso_session_info" {
		t.Fatalf("%v %+v", err, tools)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// A folder that allows a login profile and its child serves the child, whatever the folder's default: the parent
// stays the person's, reached with --profile.
func TestMCPServesTheChildOverItsParent(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
	p.cwd = p.mkdir("work/acme")
	appendConfig(t, p, "[[folder]]\npath = \"~/work/acme\"\nprofiles = [\"default\", \"acme-ro\"]\ndefault = \"default\"\n")
	p.g.MCP = perProfileServer()

	cs, stop := runMCPProfiles(t, p)
	if ins := cs.InitializeResult().Instructions; !strings.HasPrefix(ins, "kelso mcp: profile acme-ro (the folder entry's child profile, served in place of its parent") {
		t.Fatalf("instructions: %s", ins)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "kelso_session_info"})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	local, _ := res.StructuredContent.(map[string]any)["local"].(map[string]any)
	if local["profile"] != "acme-ro" || local["rule"] != "folder_child" {
		t.Fatalf("session info %v", res.StructuredContent)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, r := range p.g.Requests() {
		if v, err := view.FromHeader(r.Header.Values(view.Header)); r.Path == "/mcp" && (err != nil || v.Profile != "acme-ro") {
			t.Fatalf("a request as %+v (%v)", v, err)
		}
	}
}

// A child stands in for its parent: a folder that allows both serves the child, and the parent stays the person's.
func TestMCPServedProfiles(t *testing.T) {
	f := &profile.File{Profile: map[string]*profile.Profile{
		"acme": {}, "acme-ro": {Kind: "child", Parent: "acme"}, "home": {}, "home-ro": {Kind: "child", Parent: "home"},
	}}
	for _, tc := range []struct{ allowed, want []string }{
		{[]string{"acme", "home"}, []string{"acme", "home"}},
		{[]string{"acme", "acme-ro"}, []string{"acme-ro"}},
		{[]string{"acme-ro", "acme", "home"}, []string{"acme-ro", "home"}},
		{[]string{"home-ro", "acme"}, []string{"home-ro", "acme"}},
	} {
		if got := profile.Served(f, tc.allowed); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.allowed, got, tc.want)
		}
	}
}
