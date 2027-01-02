package app

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/cli/internal/profile"
)

// `kelso init` (34 kelso init): the folder entry written from each gateway's accounts, by flags without a terminal
// and by plain prompts on one.

func catalogOp(id string, kind gen.CatalogOpKind, conns ...string) gen.CatalogOp {
	op := gen.CatalogOp{Id: id, Title: id, Kind: kind, Version: 1, Hash: "h", Effects: []string{string(kind)},
		InputSchema: gen.JSONObject{"type": "object"}, OutputSchema: gen.JSONObject{"type": "object"}}
	for _, c := range conns {
		op.Connections = append(op.Connections, struct {
			BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
			Connection          string                          `json:"connection"`
			Label               *string                         `json:"label,omitempty"`
			Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
			ProviderRule        *string                         `json:"provider_rule,omitempty"`
		}{Connection: c, Outcome: gen.CatalogOpConnectionsOutcomeAllow})
	}
	return op
}

// initWorld is two signed-in profiles on one gateway with three accounts, and a project folder.
func initWorld(t *testing.T) (*profiles, string) {
	t.Helper()
	p := newProfiles(t)
	p.g.Connections = []gen.Connection{connection("con_w", "github-work", "github"), connection("con_o", "github-oss", "github"),
		connection("con_j", "jira-acme", "jira")}
	p.g.Catalog = gen.Catalog{Ops: []gen.CatalogOp{
		catalogOp("github.issue.get", gen.CatalogOpKindRead, "con_w", "con_o"),
		catalogOp("github.issue.list", gen.CatalogOpKindRead, "con_w", "con_o"),
		catalogOp("github.issue.create", gen.CatalogOpKindWrite, "con_w", "con_o"),
		catalogOp("github.repo.get", gen.CatalogOpKindRead, "con_w", "con_o"),
		catalogOp("jira.issue.get", gen.CatalogOpKindRead, "con_j"),
		catalogOp("jira.board.read", gen.CatalogOpKindRead, "con_j"),
		catalogOp("jira.issue.read", gen.CatalogOpKindWrite, "con_j"), // a write named like a read
	}}
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "home", "--gateway", p.g.URL()))
	dir := p.mkdir("work/acme")
	p.cwd = dir
	return p, dir
}

func (p *profiles) configFile(t *testing.T) (*profile.File, []byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := profile.Parse("config.toml", b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return f, b
}

func TestInitWithFlagsWritesTheFolderEntry(t *testing.T) {
	p, _ := initWorld(t)
	out := p.ok(p.run("init", "--profile", "default,home", "--accounts", "default=github@github-work,github-oss,jira-acme",
		"--default-account", "default=github@github-work", "--alias", "default:github@con_o=oss", "--default", "default",
		"--note", "ACME client work.")).json(t)
	f, src := p.configFile(t)
	if len(f.Folder) != 1 {
		t.Fatalf("folders %+v\n%s", f.Folder, src)
	}
	fe := f.Folder[0]
	want := &profile.Folder{Path: "~/work/acme", Profiles: []string{"default", "home"}, Default: "default", Note: "ACME client work.",
		PerProfile: map[string]*profile.FolderProfile{"default": {Accounts: map[string]string{"github": "con_w"}}}}
	if !reflect.DeepEqual(fe, want) {
		t.Fatalf("entry %+v %+v\n%s", fe, fe.PerProfile["default"], src)
	}
	if got := f.Profile["default"].Accounts["github"]["oss"]; got != "con_o" {
		t.Fatalf("alias %q\n%s", got, src)
	}
	if out["written"] != true || out["folder"] != "~/work/acme" || out["new"] != true {
		t.Fatalf("out %v", out)
	}
	tests, _ := out["test"].([]any)
	if len(tests) != 2 {
		t.Fatalf("test read %v", out["test"])
	}
	for _, x := range tests {
		row := x.(map[string]any)
		if row["ok"] != true || row["accounts"] != float64(3) || row["ops"] != float64(7) {
			t.Fatalf("test row %v", row)
		}
	}
	// The folder now resolves as written.
	st := p.ok(p.run("status")).json(t)
	if st["profile"] != "default" || st["rule"] != "folder_default" {
		t.Fatalf("status %v", st)
	}
	if d, _ := st["defaults"].(map[string]any); d["github"] != "con_w" {
		t.Fatalf("defaults %v", st["defaults"])
	}

	// A re-run edits the entry: what it isn't told stays, what it is told changes.
	p.ok(p.run("init", "--accounts", "default=github-work"))
	f, src = p.configFile(t)
	if len(f.Folder) != 1 {
		t.Fatalf("re-run added an entry:\n%s", src)
	}
	fe = f.Folder[0]
	fp := fe.PerProfile["default"]
	if !slices.Equal(fe.Profiles, []string{"default", "home"}) || fe.Note != "ACME client work." || fe.Default != "default" ||
		fp == nil || fp.Focus == nil || !slices.Equal(fp.Focus.Accounts, []string{"con_w"}) || len(fp.Accounts) != 0 {
		t.Fatalf("re-run entry %+v %+v\n%s", fe, fp, src)
	}
}

func TestInitDryRunWritesNothing(t *testing.T) {
	p, _ := initWorld(t)
	_, before := p.configFile(t)
	out := p.ok(p.run("init", "--profile", "home", "--dry-run")).json(t)
	if _, after := p.configFile(t); string(after) != string(before) {
		t.Fatalf("dry run changed config.toml:\n%s", after)
	}
	entry, _ := out["entry"].(map[string]any)
	if out["written"] != false || entry["path"] != "~/work/acme" || !strings.Contains(out["toml"].(string), `profiles = ["home"]`) {
		t.Fatalf("out %v", out)
	}
}

func TestInitChildWithReadOps(t *testing.T) {
	p, _ := initWorld(t)
	r := p.ok(p.run("init", "--profile", "default", "--accounts", "default=github-work,jira-acme", "--child", "acme-ro"))
	f, src := p.configFile(t)
	c := f.Profile["acme-ro"]
	if c == nil || !c.IsChild() || c.Parent != "default" || !slices.Equal(c.Connections, []string{"con_j", "con_w"}) || c.TTL != "" {
		t.Fatalf("child %+v\n%s", c, src)
	}
	// Reads of the child's accounts: a verb glob where every op of the service with that verb is a read, ids where
	// one isn't (jira.issue.read is a write).
	if want := []string{"github.*.get", "github.*.list", "jira.*.get", "jira.board.read"}; !slices.Equal(c.Ops, want) {
		t.Fatalf("ops %v, want %v", c.Ops, want)
	}
	fe := f.Folder[0]
	if !slices.Equal(fe.Profiles, []string{"acme-ro", "default"}) || fe.Default != "acme-ro" {
		t.Fatalf("entry %+v", fe)
	}
	// Without a terminal the child isn't minted; the output says how.
	out := r.json(t)
	child, _ := out["child"].(map[string]any)
	if child["minted"] != false || !strings.Contains(r.err, "kelso profile init acme-ro") {
		t.Fatalf("child %v\n%s", child, r.err)
	}
	// The test read names the command that fixes a profile, and the hint the MCP entry to add.
	var fix string
	for _, row := range out["test"].([]any) {
		if row := row.(map[string]any); row["profile"] == "acme-ro" {
			fix, _ = row["fix"].(string)
		}
	}
	if fix != "kelso profile init acme-ro" || !strings.Contains(r.err, "fix: kelso profile init acme-ro") ||
		!strings.Contains(r.err, "claude mcp add kelso -- kelso mcp --folder ~/work/acme") {
		t.Fatalf("fix %q\n%s", fix, r.err)
	}
	// Everything, or globs.
	p.ok(p.run("init", "--child", "acme-ro", "--child-ops", "*.get,*.search", "--child-ttl", "2h"))
	f, _ = p.configFile(t)
	if c := f.Profile["acme-ro"]; !slices.Equal(c.Ops, []string{"*.get", "*.search"}) || c.TTL != "2h" || len(f.Folder) != 1 {
		t.Fatalf("child %+v", c)
	}
}

func TestInitRefusals(t *testing.T) {
	p, _ := initWorld(t)
	p.fails(p.run("init", "--profile", "nope"), "usage", 2)
	p.fails(p.run("init", "--profile", "default", "--accounts", "default=github-nope"), "account_unknown", 3)
	p.fails(p.run("init", "--profile", "default", "--default", "home"), "usage", 2)
	p.fails(p.run("init", "--profile", "default", "--note", strings.Repeat("n", 501)), "usage", 2)
	p.fails(p.run("init", "--profile", "default", "--alias", "default:github@con_o=default"), "usage", 2)
	p.fails(p.run("init", "--profile", "default", "--accounts", "home=all"), "usage", 2)
	if r := p.fails(p.run("init", "--profile", "default,home", "--child", "x-ro"), "usage", 2); !strings.Contains(r.err, "give --child-parent: one of default, home") {
		t.Fatal(r.err)
	}
	p.fails(p.run("init", "--profile", "default", "--accounts", "github-work"), "usage", 2)
	// Two profiles, no default_profile and no folder entry: nothing to preselect without a terminal.
	p.dropDefault(t)
	p.fails(p.run("init"), "usage", 2)
}

func TestInitPlainPrompts(t *testing.T) {
	p, _ := initWorld(t)
	answers := strings.Join([]string{
		"1",     // profiles: default (of default, home)
		"",      // default's accounts: keep all three
		"2",     // the github default: github@github-work (options sorted by reference)
		"",      // alias for github-oss: none
		"work",  // alias for github-work
		"n",     // no child profile
		"ACME.", // note
		"y",     // write
	}, "\n") + "\n"
	r := p.ok(p.term(answers, "init", "--no-test"))
	for _, want := range []string{"Profiles this folder may use", "default: accounts this project sees",
		"default: the github account used here when a call names none", "Write this to "} {
		if !strings.Contains(r.err, want) {
			t.Fatalf("prompt %q missing:\n%s", want, r.err)
		}
	}
	f, src := p.configFile(t)
	fe := f.Folder[0]
	if !slices.Equal(fe.Profiles, []string{"default"}) || fe.Note != "ACME." || fe.PerProfile["default"] == nil ||
		fe.PerProfile["default"].Accounts["github"] != "work" || f.Profile["default"].Accounts["github"]["work"] != "con_w" {
		t.Fatalf("entry %+v\n%s", fe, src)
	}
	// The end of input before the last answer cancels, and nothing is written.
	_, before := p.configFile(t)
	p.fails(p.term("1\n\n", "init"), "cancelled", 4)
	if _, after := p.configFile(t); string(after) != string(before) {
		t.Fatal("a cancelled init wrote")
	}
}

func TestOpGlobMatch(t *testing.T) {
	for _, c := range []struct {
		glob, id string
		want     bool
	}{
		{"github.*.get", "github.issue.get", true},
		{"github.*.get", "github.repo.issue.get", true},
		{"github.*.get", "github.issue.getter", false},
		{"*.get", "jira.issue.get", true},
		{"jira.board.read", "jira.board.read", true},
		{"jira.board.read", "jira.board.reads", false},
		{"*", "anything", true},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxbyy", false},
	} {
		if got := opGlobMatch(c.glob, c.id); got != c.want {
			t.Errorf("opGlobMatch(%q, %q) = %v", c.glob, c.id, got)
		}
	}
}

// A child that has a work session already: init widens its limits only for a person at a terminal, and a narrowing
// takes effect at once (the previous tokens revoked, the child minted again), the output saying which.
func TestInitChangesAMintedChild(t *testing.T) {
	p, _ := initWorld(t)
	p.ok(p.run("init", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro", "--child-ops", "*.get", "--child-ttl", "8h"))
	p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
	minted := len(p.g.Exchanges)
	if minted == 0 || p.g.FamilyRevoked() {
		t.Fatalf("exchanges %v", p.g.Exchanges)
	}

	// Wider without a terminal: refused, nothing changed.
	for _, args := range [][]string{
		{"--child-ops", "*"},
		{"--child-ops", "*.get,*.list"},
		{"--child-ttl", "24h"},
		{"--accounts", "default=github-work,github-oss"},
	} {
		r := p.fails(p.run(append([]string{"init", "--child", "acme-ro"}, args...)...), "terminal_required", 4)
		if !strings.Contains(r.err, "widen") {
			t.Fatalf("%v: %s", args, r.err)
		}
	}
	f, _ := p.configFile(t)
	if c := f.Profile["acme-ro"]; !slices.Equal(c.Ops, []string{"*.get"}) || c.TTL != "8h" || !slices.Equal(c.Connections, []string{"con_w"}) {
		t.Fatalf("child changed: %+v", c)
	}
	if len(p.g.Exchanges) != minted {
		t.Fatalf("minted again: %v", p.g.Exchanges[minted:])
	}

	// Narrower without a terminal: written, the previous tokens revoked, minted again with the new limits.
	r := p.ok(p.run("init", "--child", "acme-ro", "--child-ops", "github.*.get", "--child-ttl", "1h"))
	child, _ := r.json(t)["child"].(map[string]any)
	if child["change"] != "narrowed" || child["minted"] != true || child["previous_revoked"] != true || strings.Contains(r.err, "not minted") {
		t.Fatalf("child %v\n%s", child, r.err)
	}
	if !p.g.FamilyRevoked() || len(p.g.Exchanges) == minted {
		t.Fatalf("revoked %v exchanges %v", p.g.FamilyRevoked(), p.g.Exchanges)
	}
	for _, x := range p.g.Exchanges[minted:] {
		if x.Constraints != `{"connections":["con_w"],"ops":["github.*.get"],"ttl":"1h"}` {
			t.Fatalf("exchange %+v", x)
		}
	}

	// Wider from a terminal (here with --yes, typed by the person): written and minted at once.
	n := len(p.g.Exchanges)
	r = p.ok(p.term("", "init", "--yes", "--child", "acme-ro", "--child-ops", "*.get"))
	child, _ = r.json(t)["child"].(map[string]any)
	if child["change"] != "widened" || child["minted"] != true || len(p.g.Exchanges) == n {
		t.Fatalf("child %v\n%s", child, r.err)
	}

	// The same limits again: nothing minted, and the output says the child is minted.
	n = len(p.g.Exchanges)
	r = p.ok(p.run("init", "--child", "acme-ro", "--child-ops", "*.get"))
	child, _ = r.json(t)["child"].(map[string]any)
	if child["change"] != "unchanged" || child["minted"] != true || len(p.g.Exchanges) != n {
		t.Fatalf("child %v\n%s", child, r.err)
	}
	// Unchanged, its tokens gone: it renews at its next use, and the output doesn't call it minted.
	p.dropChildTokens()
	r = p.ok(p.run("init", "--child", "acme-ro", "--child-ops", "*.get", "--no-test"))
	child, _ = r.json(t)["child"].(map[string]any)
	if child["minted"] != false || !strings.Contains(r.err, "renews from default at its next use") {
		t.Fatalf("child %v\n%s", child, r.err)
	}
}

// A child config.toml gives no ops or connections is unconstrained there: a new limit narrows it.
func TestWiderLimits(t *testing.T) {
	c := &initChild{Connections: []string{"con_w"}, Ops: []string{"github.*.get"}, TTL: "8h"}
	if w := widerLimits(nil, nil, "8h", c); len(w) != 0 {
		t.Fatalf("unconstrained: %v", w)
	}
	if w := widerLimits([]string{"con_o"}, []string{"*.list"}, "1h", c); len(w) != 3 {
		t.Fatalf("wider: %v", w)
	}
	if w := widerLimits([]string{"con_w", "con_o"}, []string{"*.get"}, "8h", c); len(w) != 0 {
		t.Fatalf("narrower: %v", w)
	}
}

// A kelso mcp running as the child when init narrows it: its next call is refused with the revoked token and goes
// through with the one init minted, without a restart.
func TestInitNarrowsAChildARunningServerUses(t *testing.T) {
	p, _ := initWorld(t)
	p.ok(p.run("init", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro", "--child-ops", "*.get", "--child-ttl", "8h"))
	p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
	p.g.MCP = perProfileServer()
	cs, stop := runMCPProfiles(t, p, "--profile", "acme-ro")
	call := func() {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "kelso_session_info"})
		if err != nil || res.IsError {
			t.Fatalf("%v %+v", err, res)
		}
	}
	call()
	p.ok(p.run("init", "--child", "acme-ro", "--child-ops", "github.*.get", "--no-test"))
	if !p.g.FamilyRevoked() {
		t.Fatal("the previous tokens were not revoked")
	}
	// The gateway refuses the server's cached token (its family is revoked); the SDK reads the store again on
	// invalid_token and finds the token init minted.
	call()
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
}
