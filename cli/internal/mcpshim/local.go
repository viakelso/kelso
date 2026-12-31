package mcpshim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This file is what `kelso mcp` adds to the gateway's MCP server (24 Profiles in MCP and Which folder an MCP server
// is in): the profile it resolved, the rule that chose it and whether a folder entry matched its directory,
// said in the server instructions and in kelso_session_info; and, when it can't tell which profile to serve, a
// local server whose only tool explains the fix, without calling any gateway.

// ToolSessionInfo is the gateway's kelso_session_info, which the shim extends with Local.
const ToolSessionInfo = "kelso_session_info"

// Local is what the shim knows that the gateway doesn't.
type Local struct {
	Profile string // the profile served
	Rule    string // the rule of 24 Choosing the profile that chose it (resolve.Rule)
	Folder  string // the folder entry that applies, as written; "" when none matched
	Dir     string // the server's directory: --folder, else its working directory
	Home    string // the home directory, for showing directories as ~/…; "" reads it from the system
}

// ruleText says how a rule chose the profile.
var ruleText = map[string]string{
	"config_dir":         "KELSO_CONFIG_DIR",
	"config_dir_profile": "KELSO_CONFIG_DIR",
	"flag":               "--profile",
	"env":                "KELSO_PROFILE",
	"folder_only":        "the folder entry's only profile",
	"folder_default":     "the folder entry's default",
	"default_profile":    "default_profile",
	"only_profile":       "the only profile",
	"folder_profiles":    "one of the folder entry's profiles, served together",
	"folder_child":       "the folder entry's child profile, served in place of its parent",
}

// MaxInstructions bounds the instructions an agent reads, the notice included (gateway/internal/mcpserver: about 400
// tokens at bytes/3); the gateway keeps its own within MaxInstructions-MaxNotice.
const (
	MaxInstructions = 1200
	MaxNotice       = 200
	maxDirShown     = 72 // bytes of a directory as the notice shows it
)

// Notice is the line the instructions and kelso_session_info start with: the profile and how it was chosen, and
// when no folder entry matched the server's directory, that it didn't, so a default isn't passed off as a folder
// decision. It is at most MaxNotice bytes: directories are shown relative to the home directory (~/…) and cut from
// the left when still long; kelso_session_info's local block has them in full.
func (l *Local) Notice() string {
	how := ruleText[l.Rule]
	if how == "" {
		how = l.Rule
	}
	name := l.Profile
	if name == "" {
		name = "(KELSO_CONFIG_DIR)"
	}
	var n string
	switch {
	case l.Folder != "":
		n = "kelso mcp: profile " + name + " (" + how + ", folder " + l.shortDir(l.Folder) + ")."
	case l.Rule == "config_dir":
		n = "kelso mcp: the profile of KELSO_CONFIG_DIR."
	default:
		n = "kelso mcp: no folder entry matched the server's directory " + l.shortDir(l.Dir) + "; using " + how +
			" " + name + " (--folder in this MCP entry sets one)."
	}
	return cutBytes(n, MaxNotice)
}

// shortDir is a directory as the notice shows it: ~/… under the home directory, at most maxDirShown bytes (cut
// from the left, the end being the part that tells directories apart).
func (l *Local) shortDir(d string) string {
	home := l.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home = strings.TrimSuffix(home, "/"); home != "" {
		if d == home {
			d = "~"
		} else if rest, ok := strings.CutPrefix(d, home+"/"); ok {
			d = "~/" + rest
		}
	}
	if len(d) <= maxDirShown {
		return d
	}
	i := len(d) - (maxDirShown - len("…"))
	for i < len(d) && !utf8.RuneStart(d[i]) {
		i++
	}
	return "…" + d[i:]
}

// cutBytes cuts s to at most n bytes on a rune boundary, an ellipsis marking the cut.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	n -= len("…")
	if n <= 0 {
		return ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func (l *Local) json() map[string]any {
	m := map[string]any{"profile": l.Profile, "rule": l.Rule, "dir": l.Dir, "folder_matched": l.Folder != "",
		"notice": l.Notice()}
	if l.Folder != "" {
		m["folder"] = l.Folder
	}
	return m
}

// localize adds Local to a response of the gateway: the notice before the instructions of an initialize or
// server/discover result, and Local in a kelso_session_info result. Anything else, or a message it can't read, is
// left as it is.
func (s *Shim) localize(env envelope, line []byte) []byte {
	if s.Local == nil {
		return line
	}
	var msg map[string]json.RawMessage
	if json.Unmarshal(line, &msg) != nil || msg["result"] == nil {
		return line
	}
	var res map[string]json.RawMessage
	if json.Unmarshal(msg["result"], &res) != nil {
		return line
	}
	switch env.Method {
	case "initialize", "server/discover":
		var ins string
		_ = json.Unmarshal(res["instructions"], &ins)
		// The whole text stays within MaxInstructions: the notice gives way, never the gateway's own text (what
		// results, markers and held calls mean).
		notice := cutBytes(s.Local.Notice(), MaxInstructions-len(ins)-1)
		res["instructions"] = mustJSON(strings.TrimSpace(notice + " " + ins))
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(env.Params, &p) != nil || p.Name != ToolSessionInfo {
			return line
		}
		var isErr bool
		_ = json.Unmarshal(res["isError"], &isErr)
		var sc map[string]json.RawMessage
		if isErr || json.Unmarshal(res["structuredContent"], &sc) != nil || sc == nil {
			return line
		}
		sc["local"] = mustJSON(s.Local.json())
		res["structuredContent"] = mustJSON(sc)
		var content []json.RawMessage
		_ = json.Unmarshal(res["content"], &content)
		notice := mustJSON(map[string]string{"type": "text", "text": s.Local.Notice()})
		res["content"] = mustJSON(append([]json.RawMessage{notice}, content...))
	default:
		return line
	}
	msg["result"] = mustJSON(res)
	out, err := marshal(msg)
	if err != nil {
		return line
	}
	return out
}

func mustJSON(v any) json.RawMessage {
	b, _ := marshal(v)
	return b
}

// marshal is json.Marshal without HTML escaping: the shim re-encodes messages it changes, and must not turn the
// <, > and & of text it passes on into \u003c, \u003e and \u0026.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Ambiguity is why `kelso mcp` serves no profile: it can't tell which (profile_ambiguous, folder_ambiguous), or the folder
// entry waits for a person (profile_not_allowed).
type Ambiguity struct {
	Code    string
	Message string
	Choices []string   // the profiles that could apply
	Next    [][]string // commands that would resolve it
	Fix     string     // what the user has to do, where the MCP entry isn't what is wrong
	Dir     string     // the server's directory
	Version string     // the CLI version, in serverInfo
}

// text is what the local server says: the problem, and how to fix the MCP entry.
func (a Ambiguity) text() string {
	var b strings.Builder
	if a.Fix != "" {
		return "kelso mcp serves no profile in " + a.Dir + ": " + a.Message + ". " + a.Fix +
			" Until then this server has no other tool and calls no gateway; tell the user."
	}
	b.WriteString("kelso mcp can't tell which kelso profile to serve in " + a.Dir + ": " + a.Message + ".")
	if len(a.Choices) > 0 {
		b.WriteString(" Profiles: " + strings.Join(a.Choices, ", ") + ".")
		b.WriteString(" Fix this MCP entry by adding --profile, e.g. `kelso mcp --profile " + a.Choices[0] + "`; " +
			"to use several, configure one entry per profile.")
	} else {
		b.WriteString(" Fix this MCP entry by adding --profile <name>, or --folder <project directory>.")
	}
	b.WriteString(" Until then this server has no other tool and calls no gateway; tell the user.")
	return b.String()
}

// ServeAmbiguous runs a local MCP server on in and out whose only tool, kelso_session_info, explains a, and whose
// instructions say the same. It never calls a gateway. It returns when in ends or ctx is cancelled.
func ServeAmbiguous(ctx context.Context, in io.Reader, out io.Writer, a Ambiguity) error {
	text := a.text()
	srv := mcp.NewServer(&mcp.Implementation{Name: "kelso", Title: "kelso (no profile)", Version: a.Version},
		&mcp.ServerOptions{Instructions: text})
	sc := map[string]any{"status": a.Code, "message": a.Message, "dir": a.Dir, "choices": nonNil(a.Choices),
		"next": a.Next, "session": nil}
	srv.AddTool(&mcp.Tool{Name: ToolSessionInfo, Title: "Why kelso has no tools here",
		Description: "Explains why this kelso MCP server serves no profile, and how to fix it.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: sc, Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil
		})
	err := srv.Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopCloser{out}})
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
