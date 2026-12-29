package app

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/skill"
	"viakelso.com/kelso/sdk/go/view"
)

// skillPending are commands the skill names before the CLI registers them; the test fails on a name that is neither
// registered nor listed here.
var skillPending = map[string]bool{}

// Every built-in command and exit code the skill names exists in the CLI.
func TestSkillNamesOnlyRealCommandsAndExitCodes(t *testing.T) {
	text := skill.Text()
	registered := map[string]bool{}
	for _, c := range commands {
		registered[c.name] = true
	}
	services := map[string]bool{"github": true, "atlassian": true, "slack": true, "gitlab": true, "linear": true, "notion": true, "google": true}
	seen := 0
	// Commands in code: `kelso …` spans and indented code lines.
	for _, m := range regexp.MustCompile("(?m)(?:`kelso( [^`]*)`|^    kelso( .*)$)").FindAllStringSubmatch(text, -1) {
		if m[1] == "" {
			m[1] = m[2]
		}
		var words []string
		for _, w := range strings.Fields(m[1]) {
			if (strings.HasPrefix(w, "-") || strings.ContainsAny(w, "<[=@:.'\"")) && !strings.HasPrefix(w, "<service>") {
				break
			}
			words = append(words, w)
		}
		if len(words) == 0 || strings.HasPrefix(words[0], "<") {
			continue // the generated op command's syntax line
		}
		if services[words[0]] || strings.Contains(m[1], words[0]+"@") {
			continue // a generated op command: from the catalog
		}
		found := false
		for n := len(words); n > 0 && !found; n-- {
			name := strings.Join(words[:n], " ")
			found = registered[name] || skillPending[name]
		}
		if !found {
			t.Errorf("the skill names `kelso%s`, which is not a command", m[1])
		}
		seen++
	}
	if seen < 6 {
		t.Fatalf("only %d commands found; is the pattern right?", seen)
	}
	for name := range skillPending {
		if registered[name] {
			t.Errorf("%s is registered now; remove it from skillPending", name)
		}
	}
	exits := map[int]bool{clierr.ExitOK: true, clierr.ExitOther: true, clierr.ExitUsage: true, clierr.ExitNotFound: true,
		clierr.ExitDenied: true, clierr.ExitApprovalPending: true, clierr.ExitUnknownOutcome: true, clierr.ExitRetry: true}
	rows := regexp.MustCompile(`(?m)^\| (\d+) \|`).FindAllStringSubmatch(text, -1)
	if len(rows) != len(exits) {
		t.Fatalf("the skill's exit table has %d rows, the CLI %d codes", len(rows), len(exits))
	}
	for _, r := range rows {
		n, _ := strconv.Atoi(r[1])
		if !exits[n] {
			t.Errorf("exit %d is not a CLI exit code", n)
		}
	}
}

func TestSkillInstall(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	if r := h.run("skill", "install"); r.code != 2 {
		t.Fatalf("no directory: %d %s", r.code, r.err)
	}
	r := h.runAgent(agentRun{env: map[string]string{"KELSO_SKILLS_DIR": dir}}, "skill", "install")
	path := filepath.Join(dir, "kelso", "SKILL.md")
	if b, err := os.ReadFile(path); r.code != 0 || strings.TrimSpace(r.out) != path || err != nil || string(b) != skill.Versioned(Version) {
		t.Fatalf("install: %d %s %s %v", r.code, r.out, r.err, err)
	}
	// Inside a git work tree only when --dir names it.
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	skills := filepath.Join(repo, ".claude", "skills")
	if r := h.runAgent(agentRun{env: map[string]string{"KELSO_SKILLS_DIR": skills}}, "skill", "install"); r.code != 2 {
		t.Fatalf("work tree by env: %d", r.code)
	}
	if r := h.run("skill", "install", "--dir", skills); r.code != 0 {
		t.Fatalf("work tree by --dir: %d %s", r.code, r.err)
	}
	if r := h.run("skill", "show"); r.code != 0 || r.out != skill.Versioned(Version) {
		t.Fatalf("show: %d", r.code)
	}
}

// --with-catalog writes references/catalog.md holding exactly what `kelso catalog` prints.
func TestSkillInstallWithCatalog(t *testing.T) {
	h := newHarness(t)
	h.login()
	twoGitHubs(h.g)
	res := homeResolver(t.TempDir(), view.View{})
	res.R.Client.Dir = h.dir
	dir := t.TempDir()
	r := h.runAgent(agentRun{resolver: res}, "skill", "install", "--dir", dir, "--with-catalog")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	cat := h.runAgent(agentRun{resolver: res}, "catalog")
	b, err := os.ReadFile(filepath.Join(dir, "kelso", "references", "catalog.md"))
	if err != nil || !strings.Contains(string(b), "```\n"+cat.out+"```\n") || !strings.Contains(cat.out, "github issue get  ") {
		t.Fatalf("reference:\n%s\ncatalog:\n%s", b, cat.out)
	}
}
