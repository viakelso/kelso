package app

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/view"
)

// The MCP side of profiles (24 Profiles in MCP): `kelso mcp` serves one profile, sends its view on every
// request, says which rule chose the profile and when no folder entry matched, and serves a local explanation when
// it can't tell which profile to serve.

// sessionServer is a gateway /mcp with instructions and a kelso_session_info tool.
func sessionServer() http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-gateway", Version: "1"},
		&mcp.ServerOptions{Instructions: "gateway instructions."})
	s.AddTool(&mcp.Tool{Name: "kelso_session_info", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: map[string]any{"session": nil, "profile": "acme"},
				Content: []mcp.Content{&mcp.TextContent{Text: "gateway text"}}}, nil
		})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// withMCPProfile sets the resolver `kelso mcp` uses for one test.
func withMCPProfile(t *testing.T, f func(ctx context.Context, inv *invocation, args resolve.Args) (resolve.Resolved, *session, error)) {
	prev := mcpProfile
	mcpProfile = f
	t.Cleanup(func() { mcpProfile = prev })
}

// runMCPClient runs `kelso mcp args…` and connects the reference client to it over stdio.
func runMCPClient(t *testing.T, h *harness, version string, args ...string) (*mcp.ClientSession, func() int) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderr lockedWriter
	env := h.env()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	exit := make(chan int, 1)
	go func() {
		exit <- Run(ctx, Env{Args: append([]string{"mcp"}, args...), Stdin: inR, Stdout: outW, Stderr: &stderr,
			Getenv: func(k string) string { return env[k] }, HTTPClient: h.g.Client()})
		_ = outW.Close()
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil)
	cs, err := client.Connect(ctx, &mcp.IOTransport{Reader: outR, Writer: inW}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		cancel()
		t.Fatalf("connect: %v (stderr: %s)", err, stderr.String())
	}
	return cs, func() int {
		_ = cs.Close()
		_ = inW.Close()
		defer cancel()
		return <-exit
	}
}

func TestMCPSendsTheViewAndSaysWhichProfile(t *testing.T) {
	for _, version := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			h.g.MCP = sessionServer()
			v := view.View{Profile: "acme", Services: []string{"github"}, Note: "acme only"}
			var gotArgs resolve.Args
			withMCPProfile(t, func(_ context.Context, inv *invocation, args resolve.Args) (resolve.Resolved, *session, error) {
				gotArgs = args
				s, err := inv.open()
				return resolve.Resolved{Profile: resolve.Profile{Name: "acme", Kind: resolve.KindLogin},
					Rule: resolve.RuleDefaultProfile, WorkDir: "/srv/agents", View: v}, s, err
			})
			cs, stop := runMCPClient(t, h, version, "--services", "github, atlassian")
			ins := cs.InitializeResult().Instructions
			if !strings.HasPrefix(ins, "kelso mcp: no folder entry matched the server's directory /srv/agents; "+
				"using default_profile acme (--folder in this MCP entry sets one).") || !strings.HasSuffix(ins, "gateway instructions.") {
				t.Fatalf("instructions %q", ins)
			}
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "kelso_session_info"})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			sc := res.StructuredContent.(map[string]any)
			local, _ := sc["local"].(map[string]any)
			if sc["profile"] != "acme" || local["rule"] != "default_profile" || local["folder_matched"] != false ||
				local["dir"] != "/srv/agents" {
				t.Fatalf("session info %v", sc)
			}
			if tc := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(tc, "no folder entry matched") {
				t.Fatalf("text %q", tc)
			}
			if code := stop(); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if strings.Join(gotArgs.Services, ",") != "github,atlassian" {
				t.Fatalf("services %v", gotArgs.Services)
			}
			want, _ := v.Encode()
			n := 0
			for _, r := range h.g.Requests() {
				if r.Path != "/mcp" {
					continue
				}
				n++
				if got := r.Header.Values(view.Header); len(got) != 1 || got[0] != want {
					t.Fatalf("Kelso-View %q, want %q", got, want)
				}
			}
			if n < 2 {
				t.Fatalf("%d requests reached /mcp", n)
			}
		})
	}
}

func TestMCPNamesTheMatchedFolder(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.g.MCP = sessionServer()
	withMCPProfile(t, func(_ context.Context, inv *invocation, _ resolve.Args) (resolve.Resolved, *session, error) {
		s, err := inv.open()
		return resolve.Resolved{Profile: resolve.Profile{Name: "acme"}, Rule: resolve.RuleFolderDefault,
			Folder: &resolve.Folder{Path: "~/work/acme/"}, WorkDir: "/home/u/work/acme", View: view.View{Profile: "acme"}}, s, err
	})
	cs, stop := runMCPClient(t, h, "2026-07-28")
	if ins := cs.InitializeResult().Instructions; !strings.HasPrefix(ins,
		"kelso mcp: profile acme (the folder entry's default, folder ~/work/acme/).") {
		t.Fatalf("instructions %q", ins)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// TestMCPAmbiguousProfileServesALocalExplanation: when several profiles could apply and nothing chose one, `kelso
// mcp` answers itself with kelso_session_info only, explaining the fix, and never calls a gateway.
func TestMCPAmbiguousProfileServesALocalExplanation(t *testing.T) {
	for _, version := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			h := newHarness(t)
			withMCPProfile(t, func(context.Context, *invocation, resolve.Args) (resolve.Resolved, *session, error) {
				return resolve.Resolved{WorkDir: "/home/u/work/acme"}, nil, &resolve.Error{Code: problem.ProfileAmbiguous,
					Message: "the folder entry ~/work/acme/ allows acme and acme-ro and names no default",
					Choices: []kelso.Choice{{Ref: "acme"}, {Ref: "acme-ro"}},
					Next:    [][]string{{"kelso", "mcp", "--profile", "acme"}, {"kelso", "mcp", "--profile", "acme-ro"}}}
			})
			cs, stop := runMCPClient(t, h, version)
			ins := cs.InitializeResult().Instructions
			if !strings.Contains(ins, "/home/u/work/acme") || !strings.Contains(ins, "kelso mcp --profile acme") ||
				!strings.Contains(ins, "acme, acme-ro") {
				t.Fatalf("instructions %q", ins)
			}
			tools, err := cs.ListTools(t.Context(), nil)
			if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "kelso_session_info" {
				t.Fatalf("tools %v %+v", err, tools)
			}
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "kelso_session_info"})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			sc := res.StructuredContent.(map[string]any)
			if sc["status"] != "profile_ambiguous" || len(sc["choices"].([]any)) != 2 || len(sc["next"].([]any)) != 2 {
				t.Fatalf("structured %v", sc)
			}
			if code := stop(); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if n := len(h.g.Requests()); n != 0 {
				t.Fatalf("%d requests reached the gateway", n)
			}
		})
	}
}

// TestMCPOtherResolutionErrorsFail: a resolution error other than an ambiguity fails the command.
func TestMCPOtherResolutionErrorsFail(t *testing.T) {
	h := newHarness(t)
	withMCPProfile(t, func(context.Context, *invocation, resolve.Args) (resolve.Resolved, *session, error) {
		return resolve.Resolved{}, nil, &resolve.Error{Code: problem.ProfileNotAllowed, Message: "not allowed here"}
	})
	if r := h.runIn("", "mcp"); r.code == 0 || r.out != "" {
		t.Fatalf("exit %d out %q err %s", r.code, r.out, r.err)
	}
}

// runMCPProfiles runs `kelso mcp args…` as p's user (the real profile resolver) and connects the reference client.
func runMCPProfiles(t *testing.T, p *profiles, args ...string) (*mcp.ClientSession, func() int) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderr lockedWriter
	env := map[string]string{"PWD": p.cwd}
	for k, v := range p.env {
		env[k] = v
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	exit := make(chan int, 1)
	go func() {
		exit <- Run(ctx, Env{Args: append([]string{"mcp"}, args...), Stdin: inR, Stdout: outW, Stderr: &stderr,
			Getenv: func(k string) string { return env[k] },
			Environ: func() []string {
				var l []string
				for k, v := range env {
					l = append(l, k+"="+v)
				}
				return l
			},
			Getwd: func() (string, error) { return p.cwd, nil }, HTTPClient: p.g.Client()})
		_ = outW.Close()
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil)
	cs, err := client.Connect(ctx, &mcp.IOTransport{Reader: outR, Writer: inW}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		cancel()
		t.Fatalf("connect: %v (stderr: %s)", err, stderr.String())
	}
	return cs, func() int {
		_ = cs.Close()
		_ = inW.Close()
		defer cancel()
		return <-exit
	}
}

// TestMCPResolvesLikeTheCLI: with the real resolver, `kelso mcp` serves the folder entry's profile, sends its view
// narrowed by --services on every request, and names the folder; outside every folder with two profiles and no
// default it serves the local explanation without calling the gateway.
func TestMCPResolvesLikeTheCLI(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "acme", "--gateway", p.g.URL()))
	acme := p.mkdir("work/acme")
	p.ok(p.run("folder", "add", acme, "--profile", "acme", "--note", "ACME client work."))
	p.g.MCP = sessionServer()

	p.cwd = acme
	cs, stop := runMCPProfiles(t, p, "--services", "github")
	if ins := cs.InitializeResult().Instructions; !strings.HasPrefix(ins,
		"kelso mcp: profile acme (the folder entry's only profile, folder ~/work/acme).") {
		t.Fatalf("instructions %q", ins)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	n := 0
	for _, r := range p.g.Requests() {
		if r.Path != "/mcp" {
			continue
		}
		n++
		v, err := view.FromHeader(r.Header.Values(view.Header))
		if err != nil || v.Profile != "acme" || strings.Join(v.Services, ",") != "github" || v.Note != "ACME client work." {
			t.Fatalf("view %+v %v", v, err)
		}
	}
	if n == 0 {
		t.Fatal("no request reached /mcp")
	}

	p.cwd = p.home
	p.dropDefault(t)
	before := len(p.g.Requests())
	cs, stop = runMCPProfiles(t, p)
	if ins := cs.InitializeResult().Instructions; !strings.Contains(ins, "--profile") || !strings.Contains(ins, "acme") {
		t.Fatalf("ambiguous instructions %q", ins)
	}
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "kelso_session_info" {
		t.Fatalf("tools %v %+v", err, tools)
	}
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if after := len(p.g.Requests()); after != before {
		t.Fatalf("%d requests reached the gateway", after-before)
	}
}
