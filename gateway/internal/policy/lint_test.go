package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

const (
	appTriage = core.AppID("app_tttttttttttttttttttttttttt")
	appOther  = core.AppID("app_oooooooooooooooooooooooooo")
	appGone   = core.AppID("app_gggggggggggggggggggggggggg")
)

var testApps = []LintApp{{ID: appTriage, Name: "triage-bot"}, {ID: appOther, Name: "Other"}}

func lintOf(t *testing.T, src string, apps []LintApp) []LintFinding {
	t.Helper()
	doc, err := documentNamed([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	fs, omitted := Lint(doc, apps)
	if omitted != 0 {
		t.Fatalf("%d findings omitted", omitted)
	}
	for i := range fs {
		fs[i].Path, fs[i].Rule = byLabel(fs[i].Path), byLabel(fs[i].Rule)
	}
	return fs
}

func TestLintFindings(t *testing.T) {
	cases := []struct {
		name  string
		match string
		want  []string // codes, in order
		fix   *LintFix
	}{
		{"of workspace with an app", "{ principal: { of: workspace, app: [" + string(appTriage) + "] } }", []string{LintNeverMatches}, nil},
		{"of either with an app", "{ principal: { of: [workspace, person], app: [" + string(appTriage) + "] } }", nil, nil},
		{"kind app with an app", "{ principal: { kind: [app], app: [" + string(appTriage) + "] } }", []string{LintNeverMatches}, nil},
		{"kind app alone", "{ principal: { kind: [app] } }", []string{LintNeverMatches}, nil},
		{"kind app among others", "{ principal: { kind: [app, agent] } }", []string{LintKindApp}, nil},
		{"app with a kind that never carries one", "{ principal: { kind: [device, service], app: [" + string(appTriage) + "] } }", []string{LintNeverMatches}, nil},
		{"app with user", "{ principal: { kind: [user], app: [" + string(appTriage) + "] } }", nil, nil},
		{"app id alone", "{ principal: { app: [" + string(appTriage) + "] } }", nil, nil},
		{"app name", "{ principal: { app: [triage-bot] } }", []string{LintAppName}, &LintFix{Value: "triage-bot", Replacement: string(appTriage)}},
		{"app name in another case", "{ principal: { app: [other] } }", []string{LintAppName}, &LintFix{Value: "other", Replacement: string(appOther)}},
		{"no app has the name", "{ principal: { app: [nobody] } }", []string{LintAppName}, nil},
		{"unknown app id", "{ principal: { app: [" + string(appGone) + "] } }", []string{LintAppUnknown}, nil},
		{"both problems", "{ principal: { kind: [app], app: [triage-bot] } }", []string{LintNeverMatches, LintAppName}, &LintFix{Value: "triage-bot", Replacement: string(appTriage)}},
		{"no principal matcher", "{ op: { kind: [write] } }", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "version: 1\nrules:\n  - id: r\n    match: " + c.match + "\n    outcome: deny\n"
			got := lintOf(t, src, testApps)
			var codes []string
			var fix *LintFix
			for _, f := range got {
				codes = append(codes, f.Code)
				if f.Rule != "r" || !strings.HasPrefix(f.Path, "rules[0].match.principal.") || f.Message == "" {
					t.Errorf("finding %+v: want rule r, a principal path and a message", f)
				}
				if f.Fix != nil {
					fix = f.Fix
				}
			}
			if !slices.Equal(codes, c.want) {
				t.Fatalf("codes = %v, want %v", codes, c.want)
			}
			if (fix == nil) != (c.fix == nil) || (fix != nil && *fix != *c.fix) {
				t.Fatalf("fix = %+v, want %+v", fix, c.fix)
			}
		})
	}
}

// Several apps with one name: no automatic fix, the admin picks the id.
func TestLintAmbiguousName(t *testing.T) {
	apps := append(slices.Clone(testApps), LintApp{ID: appGone, Name: "triage-bot"})
	got := lintOf(t, "version: 1\nrules:\n  - { id: r, match: { principal: { app: [triage-bot] } }, outcome: deny }\n", apps)
	if len(got) != 1 || got[0].Code != LintAppName || got[0].Fix != nil || !strings.Contains(got[0].Message, "several apps") {
		t.Fatalf("findings = %+v", got)
	}
}

// Without the workspace's apps the lint still flags a value that isn't an app id, and trusts well-formed ids.
func TestLintWithoutApps(t *testing.T) {
	got := lintOf(t, "version: 1\nrules:\n  - { id: r, match: { principal: { app: [triage-bot, "+string(appGone)+"] } }, outcome: deny }\n", nil)
	if len(got) != 1 || got[0].Code != LintAppName || got[0].Fix != nil {
		t.Fatalf("findings = %+v", got)
	}
}

// A rule about roles that refuses holds for an agent of the workspace, and one that allows never does.
func TestLintAllowByRoleForAnAgentOfTheWorkspace(t *testing.T) {
	for _, c := range []struct {
		outcome, of string
		want        int
	}{{"allow", "workspace", 1}, {"deny", "workspace", 0}, {"ask", "workspace", 0}, {"allow", "[workspace, person]", 0}} {
		got := lintOf(t, "version: 1\nrules:\n  - { id: r, match: { principal: { of: "+c.of+", roles: [member] } }, outcome: "+c.outcome+" }\n", testApps)
		if len(got) != c.want || (c.want == 1 && got[0].Code != LintNeverMatches) {
			t.Errorf("%s of %s: %+v", c.outcome, c.of, got)
		}
	}
}

// Connection rules are linted with their deciding id and path, after the workspace-wide ones, connections by id.
func TestLintConnectionRules(t *testing.T) {
	src := `version: 1
connections:
  slack:
    rules:
      - { id: s, match: { principal: { kind: [app] } }, outcome: deny }
  github.org:
    rules:
      - { id: ok, match: { op: { kind: [read] } }, outcome: allow }
      - { id: g, match: { principal: { app: [triage-bot] } }, outcome: allow }
rules:
  - { id: t, match: { principal: { kind: [app, user] } }, outcome: deny }
`
	got := lintOf(t, src, testApps)
	want := []LintFinding{
		{Code: LintKindApp, Path: "rules[0].match.principal.kind", Rule: "t"},
		{Code: LintAppName, Path: "connections.github.org.rules[1].match.principal.app", Rule: "connections.github.org.g"},
		{Code: LintNeverMatches, Path: "connections.slack.rules[0].match.principal.kind", Rule: "connections.slack.s"},
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %+v", got)
	}
	for i := range want {
		if got[i].Code != want[i].Code || got[i].Path != want[i].Path || got[i].Rule != want[i].Rule {
			t.Errorf("finding %d = %+v, want %+v", i, got[i], want[i])
		}
		if line := SourceLine([]byte(src), got[i].Path); line == 0 {
			t.Errorf("finding %d: no source line for %s", i, got[i].Path)
		}
	}
}

// What the lint says holds in the engine: a consented app's calls (a user leaf with principal.app, or an agent the
// app minted) match a principal.app rule and never a principal.kind [app] one, nor one that names the app.
func TestLintAgreesWithTheEngine(t *testing.T) {
	src := `version: 1
rules:
  - { id: by-kind, match: { principal: { kind: [app], app: [` + string(appTriage) + `] } }, outcome: deny }
  - { id: by-name, match: { principal: { app: [triage-bot] } }, outcome: deny }
  - { id: by-id, match: { principal: { app: [` + string(appTriage) + `] } }, outcome: ask }
  - { id: reads, match: { op: { kind: [read] } }, outcome: allow }
`
	p := mustPolicy(t, src)
	for _, kind := range []string{"user", "agent"} {
		d := desc(func(d *core.Descriptor) {
			d.Principal.Kind, d.Principal.App = core.PrincipalKind(kind), string(appTriage)
			if kind == "user" {
				d.Principal.ID, d.Principal.Chain = owner, core.Chain{IDs: []core.PrincipalID{owner}}
			}
		})
		ex := Evaluate(p, d, core.DecisionContext{})
		var matched []string
		for _, m := range ex.Matched {
			matched = append(matched, m.ID)
		}
		if !slices.Contains(matched, "by-id") || slices.Contains(matched, "by-kind") || slices.Contains(matched, "by-name") {
			t.Errorf("%s through the app: matched %v, want by-id and neither by-kind nor by-name", kind, matched)
		}
	}
}

func TestSourceLine(t *testing.T) {
	src := `version: 1
connections:
  github.org:
    shortcut: read-only
    rules:
      - id: a
        match:
          principal: { app: [x] }
        outcome: deny
rules:
  - id: t
    match: { op: { kind: [read] } }
    outcome: allow
`
	for path, want := range map[string]int{
		"":                                1,
		"version":                         1,
		"connections.github.org.shortcut": 4,
		"connections.github.org.rules[0]": 6,
		"connections.github.org.rules[0].match.principal.app": 8,
		"rules[0].match.op.kind":                              12,
		"rules[0].when":                                       11, // absent: its rule
		"rules[5]":                                            10, // no such rule: the list
		"connections.github":                                  2,  // no such label
	} {
		if got := SourceLine([]byte(src), path); got != want {
			t.Errorf("SourceLine(%q) = %d, want %d", path, got, want)
		}
	}
	if got := SourceLine([]byte("version: [1\n"), "version"); got != 0 {
		t.Errorf("invalid YAML: %d, want 0", got)
	}
}

// A valid document with a finding on every value lints in bounded time: the source is decoded once, apps are looked
// up by index, and past MaxLintFindings findings are counted, not listed. The bound is relative: lintWith costs at most
// a few decodes of the same source (one decode per finding would be a hundred), timed in the same run so a loaded
// machine or the race detector slows both alike; without -race it also takes under 5 s.
func TestLintPathologicalDraft(t *testing.T) {
	var b strings.Builder
	b.WriteString("version: 1\nrules:\n")
	names := make([]string, 20)
	for i := range names {
		names[i] = fmt.Sprintf("n%02d", i)
	}
	apps := make([]LintApp, 0, 5000)
	for i := range 5000 {
		apps = append(apps, LintApp{ID: core.AppID(fmt.Sprintf("app_%026d", i)), Name: fmt.Sprintf("app %d", i)})
	}
	const rules = 4900
	for i := range rules {
		fmt.Fprintf(&b, "  - { id: r%d, match: { principal: { app: [%s] } }, outcome: deny }\n", i, strings.Join(names, ", "))
	}
	src := b.String()
	doc, err := documentNamed([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	timed := func(f func()) time.Duration {
		start := time.Now()
		f()
		return time.Since(start)
	}
	var out []core.PolicyLint
	var omitted int
	decode, lint := time.Duration(1<<63-1), time.Duration(1<<63-1)
	for range 2 { // interleaved, the faster of two each: a burst of load slows one run, not the comparison
		decode = min(decode, timed(func() { NewSourceIndex([]byte(src)) }))
		lint = min(lint, timed(func() { out, omitted = lintWith(doc, src, apps) }))
	}
	t.Logf("lint %s, %.1f decodes of the source (%s each)", lint, float64(lint)/float64(decode), decode)
	if lint > 10*decode+100*time.Millisecond {
		t.Fatalf("lint took %s, %.1f decodes of the source (%s each)", lint, float64(lint)/float64(decode), decode)
	}
	if !raceEnabled && lint > 5*time.Second {
		t.Fatalf("lint took %s", lint)
	}
	if len(out) != MaxLintFindings || omitted != rules*len(names)-MaxLintFindings {
		t.Fatalf("%d listed, %d omitted", len(out), omitted)
	}
	if out[0].Line != 3 || out[0].Column == 0 {
		t.Errorf("first finding at %d:%d", out[0].Line, out[0].Column)
	}
}

// A finding about one list value points at that value's token, in flow and block lists alike, never at a rule id
// or another matcher that holds the same text.
func TestLintPositions(t *testing.T) {
	src := "version: 1\nrules:\n" +
		"  - { id: triage-bot-deny, match: { principal: { kind: [user], app: [Other, triage-bot] } }, outcome: deny }\n" +
		"  - id: block\n    match:\n      principal:\n        app:\n          - app_aaaaaaaaaaaaaaaaaaaaaaaaaa\n          - triage-bot\n    outcome: deny\n"
	doc, err := documentNamed([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := lintWith(doc, src, testApps)
	lines := strings.Split(src, "\n")
	var fixes int
	for _, f := range out {
		if f.Fix == nil {
			continue
		}
		fixes++
		l := lines[f.Line-1]
		if f.Column < 1 || !strings.HasPrefix(l[f.Column-1:], f.Fix.Value) {
			t.Errorf("%s at %d:%d is not on its value: %q", f.Path, f.Line, f.Column, l)
		}
	}
	if fixes != 3 {
		t.Errorf("%d fixes: %+v", fixes, out)
	}
	if out[len(out)-1].Line != 9 {
		t.Errorf("the block item's finding is on line %d", out[len(out)-1].Line)
	}
}

// A version written before the lint, with an app's name next to its id, still loads and decides by the id (a
// caller's principal.app is always an id, so the name matches no caller), and the lint only reports it.
func TestMixedNameAndIDStillDecideByID(t *testing.T) {
	src := "version: 1\nrules:\n  - { id: bot, match: { principal: { app: [triage-bot, " + string(appTriage) + "] } }, outcome: allow }\n" +
		"connections:\n  github-org: { shortcut: read-only }\n"
	p := mustPolicyExact(t, src)
	call := func(app string) core.Outcome {
		d := desc(func(d *core.Descriptor) {
			d.Op = &core.OpRef{ID: "github.repo.dispatch", Version: 1, Kind: "write", Risk: 2, Effects: []string{}, Wire: "single"}
			d.Principal.App = app
		})
		return Evaluate(p, d, core.DecisionContext{}).Decision.Outcome
	}
	if o := call(string(appTriage)); o != core.OutcomeDeny {
		// read-only denies writes; the allow and the deny both match, and deny wins.
		t.Errorf("the app's call: %s", o)
	}
	d := desc(func(d *core.Descriptor) { d.Principal.App = string(appTriage) })
	if x := Evaluate(p, d, core.DecisionContext{}); !slices.ContainsFunc(x.Matched, func(m core.RuleExplanation) bool { return m.ID == "bot" }) {
		t.Errorf("the id doesn't match: %+v", x.Matched)
	}
	d = desc(func(d *core.Descriptor) { d.Principal.App = string(appOther) })
	if x := Evaluate(p, d, core.DecisionContext{}); slices.ContainsFunc(x.Matched, func(m core.RuleExplanation) bool { return m.ID == "bot" }) {
		t.Error("another app matches")
	}
	if fs := lintOf(t, src, testApps); len(fs) != 1 || fs[0].Code != LintAppName {
		t.Errorf("lint %+v", fs)
	}
}

// 10 Source trust: a GitHub repository association counts only on a repository whose owner the trust section lists
// in orgs, so collaborators without orgs trusts nobody by association. The document is valid; the lint says so.
func TestLintCollaboratorsWithoutOrgs(t *testing.T) {
	src := `version: 1
rules: []
trust:
  connectors:
    github: { collaborators: true }
    gitlab: { collaborators: true, orgs: [acme] }
  connections:
    work-github: { collaborators: true, authors: [alice] }
`
	got := lintOf(t, src, testApps)
	var paths []string
	for _, f := range got {
		if f.Code != LintCollaboratorsWithoutOrgs || f.Message == "" || !strings.Contains(f.Message, "orgs") {
			t.Errorf("finding %+v", f)
		}
		paths = append(paths, f.Path)
	}
	want := []string{"trust.connectors.github.collaborators", "trust.connections.work-github.collaborators"}
	if !slices.Equal(paths, want) {
		t.Fatalf("paths %v, want %v", paths, want)
	}
}
