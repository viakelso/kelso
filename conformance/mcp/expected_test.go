package mcp

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// suiteDir is the pinned install, from this package.
var suiteDir = filepath.Join("..", "..", "tools", "mcp-conformance")

// needSuite skips a test that needs the pinned suite when it isn't installed, except under make mcp-conformance
// (KELSO_MCP_CONFORMANCE=1), which installs it first and runs these tests: there a missing suite is a failure.
func needSuite(t *testing.T, err error) {
	t.Helper()
	if os.Getenv("KELSO_MCP_CONFORMANCE") == "1" {
		t.Fatalf("the pinned suite isn't installed: %v", err)
	}
	t.Skipf("the pinned suite isn't installed (make mcp-conformance installs it and runs this test): %v", err)
}

// requirementSet reads the server scenarios a revision requires, and those it runs without scoring, from the pinned
// suite's frozen requirement file (a small YAML read by lines: "server:" lists names, "not_scored:" lists
// "- scenario: name" with "leg: server").
func requirementSet(t *testing.T, rev string) (required, unscored []string) {
	t.Helper()
	f, err := os.Open(filepath.Join(suiteDir, "node_modules", "@modelcontextprotocol", "conformance", "requirements", rev+".yaml"))
	if err != nil {
		needSuite(t, err)
	}
	defer f.Close()
	section, pending := "", ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			section = strings.TrimSuffix(line, ":")
			continue
		}
		trim := strings.TrimSpace(line)
		switch {
		case section == "server" && strings.HasPrefix(trim, "- "):
			required = append(required, strings.TrimPrefix(trim, "- "))
		case section == "not_scored" && strings.HasPrefix(trim, "- scenario: "):
			pending = strings.TrimPrefix(trim, "- scenario: ")
		case section == "not_scored" && trim == "leg: server" && pending != "":
			unscored = append(unscored, pending)
			pending = ""
		}
	}
	if err := sc.Err(); err != nil || len(required) == 0 {
		t.Fatalf("requirement set %s: %v, %d scenarios", rev, err, len(required))
	}
	return required, unscored
}

// TestCheckedInExpectations: the file is valid, and every entry names a scenario the revision requires (an entry
// for a scenario that isn't scored, or no longer exists, would excuse nothing); no core scenario is listed whole on
// the HTTP leg.
func TestCheckedInExpectations(t *testing.T) {
	exps, err := ExpectedFailures()
	if err != nil {
		t.Fatal(err)
	}
	if len(exps) == 0 {
		t.Fatal("no expected failures: the suite's fixture scenarios can't pass against kelso, so the file can't be empty")
	}
	requiredSomewhere := map[string]bool{}
	for _, rev := range Revisions {
		required, unscored := requirementSet(t, rev)
		for _, r := range required {
			requiredSomewhere[r] = true
		}
		for _, e := range exps {
			if !slices.Contains(e.Revisions, rev) {
				continue
			}
			scenario, _, _ := strings.Cut(e.Scenario, ":")
			if !slices.Contains(required, scenario) {
				t.Errorf("%s at %s: not a scenario the revision requires (unscored: %v)", e.Scenario, rev,
					slices.Contains(unscored, scenario))
			}
		}
	}
	for _, c := range Core {
		if !requiredSomewhere[c] {
			t.Errorf("core scenario %s isn't required at any revision kelso serves", c)
		}
	}
	for _, e := range exps {
		scenario, check, _ := strings.Cut(e.Scenario, ":")
		if slices.Contains(Core, scenario) && check == "" && slices.Contains(e.Legs, LegHTTP) {
			t.Errorf("%s: a core scenario listed whole on the HTTP leg", e.Scenario)
		}
	}
}

func TestParseExpectationsRefuses(t *testing.T) {
	ok := `{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"not-offered","reason":"r"}`
	if _, err := ParseExpectations([]byte("[" + ok + "]")); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"not an array":         `{}`,
		"trailing":             `[] []`,
		"unknown field":        `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r","x":1}]`,
		"no reason":            `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"  "}]`,
		"no legs":              `[{"scenario":"prompts-list","legs":[],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"no revisions":         `[{"scenario":"prompts-list","legs":["http"],"kind":"fixture","reason":"r"}]`,
		"unknown leg":          `[{"scenario":"prompts-list","legs":["sse"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"unknown revision":     `[{"scenario":"prompts-list","legs":["http"],"revisions":["2024-11-05"],"kind":"fixture","reason":"r"}]`,
		"unknown kind":         `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"flaky","reason":"r"}]`,
		"no kind":              `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"reason":"r"}]`,
		"bad scenario":         `[{"scenario":"Prompts List","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"yaml injection":       `[{"scenario":"a\n- b","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"transport on http":    `[{"scenario":"dns-rebinding-protection","legs":["http","stdio"],"revisions":["2026-07-28"],"kind":"transport","reason":"r"}]`,
		"design, whole":        `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"design","reason":"r"}]`,
		"core, whole":          `[{"scenario":"server-stateless","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"core, whole on stdio": `[{"scenario":"tools-list","legs":["stdio"],"revisions":["2026-07-28"],"kind":"not-offered","reason":"r"}]`,
		"twice":                "[" + ok + "," + ok + "]",
		"whole and by check": `[{"scenario":"caching","legs":["stdio"],"revisions":["2026-07-28"],"kind":"transport","reason":"r"},` +
			`{"scenario":"caching:x","legs":["stdio"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		"by check and whole": `[{"scenario":"caching:x","legs":["stdio"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"},` +
			`{"scenario":"caching","legs":["stdio"],"revisions":["2026-07-28"],"kind":"transport","reason":"r"}]`,
		"long reason": `[{"scenario":"prompts-list","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"` +
			strings.Repeat("r", 1001) + `"}]`,
	} {
		if _, err := ParseExpectations([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One check of a core scenario, and a core scenario whole as transport on the stdio leg, are allowed.
	for _, doc := range []string{
		`[{"scenario":"server-stateless:sep-1","legs":["http"],"revisions":["2026-07-28"],"kind":"fixture","reason":"r"}]`,
		`[{"scenario":"dns-rebinding-protection","legs":["stdio"],"revisions":["2025-11-25"],"kind":"transport","reason":"r"}]`,
		`[{"scenario":"x:y","legs":["http"],"revisions":["2025-11-25"],"kind":"design","reason":"r"},` +
			`{"scenario":"x:z","legs":["http"],"revisions":["2025-11-25"],"kind":"design","reason":"r"}]`,
	} {
		if _, err := ParseExpectations([]byte(doc)); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestBaselineYAML(t *testing.T) {
	exps := []Expectation{
		{Scenario: "prompts-list", Legs: []Leg{LegHTTP, LegStdio}, Revisions: Revisions},
		{Scenario: "server-stateless:sep-1", Legs: []Leg{LegStdio}, Revisions: []string{"2026-07-28"}},
	}
	want := "# Generated by conformance/mcp from expected-failures.json for leg stdio, revision 2026-07-28.\n" +
		"server:\n  - \"prompts-list\"\n  - \"server-stateless:sep-1\"\n"
	if got := string(BaselineYAML(exps, LegStdio, "2026-07-28")); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := string(BaselineYAML(exps, LegHTTP, "2025-11-25")); !strings.HasSuffix(got, "server:\n  - \"prompts-list\"\n") {
		t.Errorf("got\n%s", got)
	}
	if got := string(BaselineYAML(nil, LegHTTP, "2025-11-25")); !strings.HasSuffix(got, "server: []\n") {
		t.Errorf("empty: %s", got)
	}
}

// FuzzParseExpectations: no input panics; whatever is accepted is valid again after a round trip and renders a
// baseline whose entries are one quoted line each.
func FuzzParseExpectations(f *testing.F) {
	f.Add(expectedFailuresJSON)
	f.Add([]byte(`[{"scenario":"a:b","legs":["stdio"],"revisions":["2026-07-28"],"kind":"design","reason":"r"}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`[{"scenario":" ","legs":["http"]}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		exps, err := ParseExpectations(b)
		if err != nil {
			return
		}
		again, err := json.Marshal(exps)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseExpectations(again); err != nil {
			t.Fatalf("round trip: %v", err)
		}
		for _, l := range Legs {
			for _, r := range Revisions {
				for _, line := range strings.Split(strings.TrimSuffix(string(BaselineYAML(exps, l, r)), "\n"), "\n")[1:] {
					if line != "server:" && line != "server: []" && !strings.HasPrefix(line, "  - \"") {
						t.Fatalf("baseline line %q", line)
					}
				}
			}
		}
	})
}

func TestScenarioOfDir(t *testing.T) {
	for in, want := range map[string]string{
		"server-server-stateless-2026-12-07T00-13-00-128Z": "server-stateless",
		"server-tools-list-2026-12-07T00-13-00-128Z":       "tools-list",
		"server-auth/basic-2026-01-01T00-00-00-000Z":       "auth/basic",
		"tools-list": "tools-list",
		"server-sep-2164-resource-not-found-2027-01-01T01-02-03-004Z": "sep-2164-resource-not-found",
		"server-dns-rebinding-protection-2026-12-07T01-29-20-266Z":    "dns-rebinding-protection",
		"server-caching-2026-12-07T20-20-20-200Z":                     "caching",
		"server-x-2026-12-07T01-29-20Z":                               "x",
		"server-tools-list-2026":                                      "tools-list-2026",
	} {
		if got := scenarioOfDir(in); got != want {
			t.Errorf("scenarioOfDir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadChecksAndFailed(t *testing.T) {
	dir := t.TempDir()
	write := func(sub, body string) {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, "checks.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("server-tools-list-2026-12-07T00-00-00-000Z", `[{"id":"tools-list","status":"SUCCESS"}]`)
	write("server-caching-2026-12-07T00-00-00-000Z", `[{"id":"hints","status":"FAILURE","errorMessage":"no\nhints"}]`)
	cs, err := readChecks(dir)
	if err != nil || len(cs) != 2 || cs[0].Scenario != "caching" || cs[1].Scenario != "tools-list" {
		t.Fatalf("%+v %v", cs, err)
	}
	if got := (Result{Checks: cs}).Failed(); len(got) != 1 || got[0] != "caching:hints: no hints" {
		t.Fatalf("%q", got)
	}
	out := "\x1b[33mExpected failures (in baseline):\x1b[0m\n  ~ caching:hints\n  ~ tools-list\n\n" +
		"\x1b[31mStale baseline entries (now passing - remove from baseline):\x1b[0m\n  ✓ ping\n\n" +
		"\x1b[31mUnexpected failures (not in baseline):\x1b[0m\n  ✗ caching:hints\n  ✗ server-stateless\n\n" +
		"Unexpected failures detected: these are not in your expected-failures baseline.\n"
	got := Result{Checks: cs, Output: out}.Unexpected()
	if want := []string{"stale ping", "unexpected caching:hints: no hints", "unexpected server-stateless"}; !slices.Equal(got, want) {
		t.Fatalf("Unexpected %q, want %q", got, want)
	}
	if got := (Result{Checks: cs, Output: "Baseline check passed: all failures are expected.\n"}).Unexpected(); got != nil {
		t.Fatalf("a passing run: %q", got)
	}
	write("server-broken-2026-12-07T00-00-00-000Z", `not json`)
	if _, err := readChecks(dir); err == nil {
		t.Fatal("a malformed checks.json was read without an error")
	}
}

func TestExecuteRefusesBadRuns(t *testing.T) {
	r := Runner{Dir: t.TempDir(), Out: t.TempDir()}
	if _, err := r.Execute(t.Context(), Run{Leg: LegHTTP, Revision: Revisions[0], URL: "http://localhost:1/mcp"}, nil); err == nil {
		t.Fatal("ran without the suite installed")
	}
	if !Installed(suiteDir) {
		needSuite(t, os.ErrNotExist)
	}
	r.Dir = suiteDir
	for _, run := range []Run{
		{Leg: "sse", Revision: Revisions[0]}, {Leg: LegHTTP, Revision: "2024-11-05"},
		{Leg: LegHTTP, Revision: Revisions[0], Label: "../x"}, {Leg: LegHTTP, Revision: Revisions[0], Label: "A"},
	} {
		if _, err := r.Execute(t.Context(), run, nil); err == nil {
			t.Errorf("%+v ran", run)
		}
	}
}

func TestRequiredScenariosMatchTheTestsReading(t *testing.T) {
	for _, rev := range Revisions {
		want, _ := requirementSet(t, rev)
		got, err := RequiredScenarios(suiteDir, rev)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: %v %v, want %v", rev, got, err, want)
		}
	}
	if _, err := RequiredScenarios(suiteDir, "2024-11-05"); err == nil {
		t.Fatal("an unknown revision was read")
	}
}

func TestCoreRan(t *testing.T) {
	required := []string{"server-stateless", "tools-list", "prompts-list", "server-sse-multiple-streams"}
	exps := []Expectation{{Scenario: "server-sse-multiple-streams:session", Legs: []Leg{LegHTTP},
		Revisions: []string{"2025-11-25"}, Kind: KindDesign, Reason: "r"}}
	run := Run{Leg: LegHTTP, Revision: "2025-11-25"}
	ok := Result{Run: run, Checks: []Check{{Scenario: "server-stateless", Status: "FAILURE"},
		{Scenario: "server-stateless", Status: "SUCCESS"}, {Scenario: "tools-list", Status: "SUCCESS"},
		{Scenario: "server-sse-multiple-streams", ID: "session", Status: "WARNING"}}}
	if err := ok.CoreRan(required, exps); err != nil {
		t.Fatal(err)
	}
	if err := (Result{Run: run}).CoreRan(required, exps); err == nil {
		t.Fatal("a run with no checks passed")
	}
	for name, r := range map[string]Result{
		"a warning only": {Run: run, Checks: []Check{{Scenario: "server-stateless", Status: "SUCCESS"},
			{Scenario: "tools-list", Status: "WARNING"}, {Scenario: "server-sse-multiple-streams", ID: "session", Status: "WARNING"}}},
		"design at another revision": {Run: Run{Leg: LegHTTP, Revision: "2026-07-28"}, Checks: ok.Checks},
		"a check not excused": {Run: run, Checks: append(slices.Clone(ok.Checks),
			Check{Scenario: "server-sse-multiple-streams", ID: "other", Status: "FAILURE"})},
		"no record of a core scenario": {Run: run, Checks: ok.Checks[:3]},
	} {
		if err := r.CoreRan(required, exps); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
