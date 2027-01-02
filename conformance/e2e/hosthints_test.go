package e2e

import (
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The host commands an operator is told to run (the programs' hints and errors, the web admin's pages, the
// installer's output and the operator docs) must each be run, verbatim and as root, by make e2e-install
// (web/apps/admin/e2e-install). This test finds them in the sources, so a new hint without an e2e step fails here,
// in make check, long before a real server shows the command doesn't work.

// hostGrammar is each host binary's commands: a top-level command maps to nil, a group to its subcommands. It must
// match the binaries' dispatchers (TestHostGrammarMatchesDispatchers), so a new command is seen in hints too.
var hostGrammar = map[string]map[string][]string{
	"kelso-gateway": {
		"init": nil, "serve": nil, "version": nil,
		"tls":          {"bind"},
		"identity":     {"rotate"},
		"admin":        {"restored", "enrol-code", "join-token", "approve-broker", "apps", "managing-apps", "managed-workspaces", "broker-pools", "browser-gone", "audit-pin", "audit-outbox", "unreachable-accounts", "audit-export", "upstream", "confirmations", "access-limits"},
		"keys":         {"export", "restore", "rotate-root", "prune-root", "rotate-signing", "rotate-mac", "rotate-workspace", "rewrap", "seal", "unseal"},
		"recovery-key": {"show", "new"},
	},
	"kelso-broker": {
		"join": nil, "run": nil, "status": nil, "resolve": nil, "sources": nil, "version": nil,
		"connection": {"add", "set", "enable", "disable", "delete", "upgrade", "list"},
		"ceiling":    {"show", "apply"},
		"settings":   {"show", "apply"},
		"approvers":  {"show", "pin", "clear"},
		"host-list":  {"show", "apply"},
		"manage":     {"show", "set", "reset"},
		"lock":       {"set", "clear"},
		"limit":      {"reset"},
		"credential": {"set", "delete"},
		"consent":    {"list", "withdraw"},
		"oauth":      {"start"},
		"state":      {"log"},
		"receipts":   {"export"},
		"trust":      {"repin", "revoke-key"},
		"keys":       {"seal", "unseal"},
	},
}

// installSpec is the Playwright suite make e2e-install runs against the installed host.
var installSpec = filepath.Join(repoRoot, "web", "apps", "admin", "e2e-install", "install.spec.ts")

var hostCommandRE = regexp.MustCompile(`\b(kelso-gateway|kelso-broker)\s+([a-z][a-z-]*)(?:\s+([a-z][a-z-]*))?`)

// hostCommandsIn returns the host commands text names ("kelso-broker credential set"). A word after the binary that
// is not one of its commands is prose ("kelso-broker running"); a group without a known subcommand is an error.
func hostCommandsIn(t *testing.T, where, text string, into map[string][]string) {
	t.Helper()
	for _, m := range hostCommandRE.FindAllStringSubmatch(text, -1) {
		bin, w1, w2 := m[1], m[2], m[3]
		subs, ok := hostGrammar[bin][w1]
		if !ok {
			continue
		}
		cmd := bin + " " + w1
		if subs != nil {
			if !slices.Contains(subs, w2) {
				// "kelso-broker connection" alone, in prose about connections, names no command.
				if w2 == "" || !regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`).MatchString(w2) || isProseWord(w2) {
					continue
				}
				t.Errorf("%s names %s %s, which %s doesn't have (update hostGrammar if it is new)", where, cmd, w2, bin)
				continue
			}
			cmd += " " + w2
		}
		if !slices.Contains(into[cmd], where) {
			into[cmd] = append(into[cmd], where)
		}
	}
}

// isProseWord: words that follow a group name in sentences, not subcommands ("kelso-broker connection is …").
func isProseWord(w string) bool {
	switch w {
	case "is", "are", "and", "or", "the", "a", "an", "to", "on", "in", "of", "for", "with", "that", "it", "its":
		return true
	}
	return false
}

// goStrings returns the string literals of a Go file, unquoted.
func goStrings(t *testing.T, path string) []string {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s scanner.Scanner
	fset := token.NewFileSet()
	s.Init(fset.AddFile(path, -1, len(src)), src, nil, 0)
	var out []string
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		if tok == token.STRING {
			if u, err := strconv.Unquote(lit); err == nil {
				out = append(out, u)
			}
		}
	}
}

// hintedHostCommands finds every host command the operator-facing sources name, with where each is named.
func hintedHostCommands(t *testing.T) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	rel := func(p string) string { r, _ := filepath.Rel(repoRoot, p); return r }
	// What the programs print (errors, hints, the admin API's local_*_command fields): Go string literals outside tests.
	for _, mod := range []string{"gateway", "broker", "cli", "pkg"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, mod), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "gen" || d.Name() == "testdata" || d.Name() == "static") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			for _, s := range goStrings(t, p) {
				hostCommandsIn(t, rel(p), s, found)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The web admin's pages, outside tests (JSX text and strings; comments are rare and name the same commands).
	src := filepath.Join("web", "apps", "admin", "src")
	srcFS := os.DirFS(filepath.Join(repoRoot, src))
	err := fs.WalkDir(srcFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".ts") && !strings.HasSuffix(p, ".tsx") || strings.Contains(p, ".test.") {
			return nil
		}
		b, err := fs.ReadFile(srcFS, p)
		if err != nil {
			return err
		}
		hostCommandsIn(t, filepath.Join(src, filepath.FromSlash(p)), string(b), found)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The installer's output: its say/warn/die lines, with the host command prefix it computes spelled out.
	b, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	out := regexp.MustCompile(`^\s*(say|warn|die)\s`)
	for _, line := range strings.Split(string(b), "\n") {
		if out.MatchString(line) {
			hostCommandsIn(t, "deploy/install.sh", strings.ReplaceAll(line, "$(gw_host_command)", "kelso-gateway"), found)
		}
	}
	// The operator docs.
	for _, doc := range []string{"deploy/README.md", "deploy/identity-providers.md", "deploy/upgrades.md", "deploy/development.md", "gateway/cmd/kelso-gateway/README.md"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, doc))
		if err != nil {
			t.Fatal(err)
		}
		hostCommandsIn(t, doc, string(b), found)
	}
	return found
}

// specHostCommands is the install e2e suite's HOST_COMMANDS array: the commands it must run (the suite itself fails
// when one of them was never run).
func specHostCommands(t *testing.T) map[string]bool {
	t.Helper()
	spec, err := os.ReadFile(installSpec)
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)\nconst HOST_COMMANDS = \[\n(.*?)\n\] as const;`).FindSubmatch(spec)
	if block == nil {
		t.Fatal("install.spec.ts has no `const HOST_COMMANDS = [ … ] as const;` block")
	}
	entry := regexp.MustCompile(`^\s*"([^"]+)",(?:\s*//.*)?$`)
	out := map[string]bool{}
	for _, line := range strings.Split(string(block[1]), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		m := entry.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("HOST_COMMANDS: a line that isn't one quoted command: %q", line)
		}
		// Each entry is exactly one command of the grammar ("kelso-broker connection set"), nothing more.
		got := map[string][]string{}
		hostCommandsIn(t, "HOST_COMMANDS", m[1], got)
		if _, ok := got[m[1]]; !ok || len(got) != 1 {
			t.Errorf("HOST_COMMANDS: %q is not a host command", m[1])
		}
		out[m[1]] = true
	}
	return out
}

// TestEveryHostCommandHintRunsInInstallE2E: each host command found in a hint is in the install e2e suite's
// HOST_COMMANDS, which the suite checks it ran (verbatim, as root), and HOST_COMMANDS names no command that isn't
// hinted anywhere (a stale entry; logged).
//
// What the scan doesn't see: a hint assembled at run time (bin + " credential set", a Sprintf of the command name),
// hints outside the scanned sources (connectors/, docs/design, the CLI's own docs), and a hint's flags: coverage is
// by command name, so a hinted command whose printed flags are wrong still passes here. The suite runs several
// commands exactly as the admin page or the installer prints them, which covers their flags too.
func TestEveryHostCommandHintRunsInInstallE2E(t *testing.T) {
	hinted := hintedHostCommands(t)
	if len(hinted) < 10 {
		t.Fatalf("found only %d hinted host commands; is the scan broken? %v", len(hinted), hinted)
	}
	covered := specHostCommands(t)
	for cmd, where := range hinted {
		if !covered[cmd] {
			t.Errorf("%q is named in %s but web/apps/admin/e2e-install/install.spec.ts doesn't run it; add it to the suite's HOST_COMMANDS and run it",
				cmd, strings.Join(where, ", "))
		}
	}
	for cmd := range covered {
		if _, ok := hinted[cmd]; !ok && cmd != "kelso-broker resolve" {
			t.Logf("install.spec.ts runs %q, which no hint names", cmd)
		}
	}
}

// TestHostGrammarMatchesDispatchers: hostGrammar lists exactly the commands the binaries dispatch, so a new command
// is recognised in hints (and must then be covered).
func TestHostGrammarMatchesDispatchers(t *testing.T) {
	// `case "a", "b":` labels, and the `args[1] == "x"` / `rest[0] == "x"` tests the dispatchers use for subcommands.
	caseRE := regexp.MustCompile(`case ((?:"[a-z][a-z -]*",?\s*)+):|(?:args\[1\]|rest\[0\]) == ("[a-z][a-z-]*")`)
	quoted := regexp.MustCompile(`"([a-z][a-z -]*)"`)
	cases := func(files ...string) []string {
		var out []string
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(repoRoot, f))
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range caseRE.FindAllStringSubmatch(string(b), -1) {
				for _, q := range quoted.FindAllStringSubmatch(m[1]+m[2], -1) {
					out = append(out, q[1])
				}
			}
		}
		return out
	}
	flat := func(bin string) []string {
		var out []string
		for c, subs := range hostGrammar[bin] {
			if subs == nil {
				out = append(out, c)
			}
			for _, s := range subs {
				out = append(out, c+" "+s)
			}
		}
		slices.Sort(out)
		return out
	}

	// kelso-broker dispatches on "cmd" or "group sub" in one switch.
	var broker []string
	for _, c := range cases("broker/cmd/kelso-broker/main.go") {
		// true and false are a flag's values (connection set --allow-shared-account), not commands.
		if c != "help" && c != "true" && c != "false" {
			broker = append(broker, c)
		}
	}
	broker = dedupe(broker)
	if got, want := flat("kelso-broker"), broker; !slices.Equal(got, want) {
		t.Errorf("hostGrammar[kelso-broker] = %v, the dispatcher has %v", got, want)
	}

	// kelso-gateway: the top level in main.go, each group's subcommands in its own switch.
	top := map[string]bool{}
	var gwTop []string
	b, err := os.ReadFile(filepath.Join(repoRoot, "gateway", "cmd", "kelso-gateway", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	// The top level is run's `switch args[0]`, up to its closing brace.
	body := string(b)
	if i := strings.Index(body, "switch args[0] {"); i >= 0 {
		body = body[i:]
		if j := strings.Index(body, "\n\t}\n"); j >= 0 {
			body = body[:j]
		}
	}
	for _, m := range caseRE.FindAllStringSubmatch(body, -1) {
		if m[1] == "" {
			continue
		}
		for _, q := range quoted.FindAllStringSubmatch(m[1], -1) {
			gwTop = append(gwTop, q[1])
		}
	}
	for _, c := range gwTop {
		if _, ok := hostGrammar["kelso-gateway"][c]; !ok && c != "help" {
			t.Errorf("kelso-gateway dispatches %q, which hostGrammar doesn't list", c)
		}
		top[c] = true
	}
	for c := range hostGrammar["kelso-gateway"] {
		if !top[c] {
			t.Errorf("hostGrammar lists kelso-gateway %s, which main.go doesn't dispatch", c)
		}
	}
	all := cases(gatewayCmdFiles(t)...)
	for c, subs := range hostGrammar["kelso-gateway"] {
		for _, s := range subs {
			if !slices.Contains(all, s) {
				t.Errorf("hostGrammar lists kelso-gateway %s %s, which no switch in gateway/cmd/kelso-gateway dispatches", c, s)
			}
		}
	}
}

func gatewayCmdFiles(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(repoRoot, "gateway", "cmd", "kelso-gateway", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range m {
		if !strings.HasSuffix(p, "_test.go") {
			r, _ := filepath.Rel(repoRoot, p)
			out = append(out, r)
		}
	}
	return out
}

func dedupe(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
