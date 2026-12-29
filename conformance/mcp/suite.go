package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// SuitePackage is the npm package of the official suite, pinned with its lockfile in tools/mcp-conformance.
const SuitePackage = "@modelcontextprotocol/conformance"

// SuiteEntry is the suite's command-line entry point, relative to the pinned install's directory.
var SuiteEntry = filepath.Join("node_modules", "@modelcontextprotocol", "conformance", "dist", "index.js")

// Runner runs the installed suite in server mode, offline: node loads OfflineHook first, so the suite can reach
// loopback only.
type Runner struct {
	// Dir is the pinned install, tools/mcp-conformance, after `pnpm install --frozen-lockfile`.
	Dir string
	// Node is the node binary; "node" on PATH when empty.
	Node string
	// Out is where each run's results go, one subdirectory per run.
	Out string
	// Timeout bounds one scenario (the suite's --timeout); 30 s when zero.
	Timeout time.Duration
	// Env is the suite process's environment; os.Environ() when nil.
	Env []string
}

// Run is one suite run: every scenario a revision requires, against one leg's URL, with the baseline for it.
type Run struct {
	Leg      Leg
	Revision string
	URL      string
	// Label names the run's results directory under Runner.Out; "<leg>-<revision>" when empty.
	Label string
}

// runLabel is a results directory name: no separators, no dot-dot.
var runLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Result is the outcome of one suite run.
type Result struct {
	Run
	// Passed is true when the suite exited 0 (every scored scenario passed or failed exactly as the baseline says,
	// and no baseline entry is stale) and stayed offline.
	Passed bool
	// Offline is false when the suite tried to reach anything but loopback (OfflineHook refused it).
	Offline bool
	// Output is the suite's console output.
	Output string
	// Checks are the individual checks the run recorded, scenario by scenario.
	Checks []Check
	// Dir holds the run's results and the baseline it was given.
	Dir string
}

// Check is one check of a scenario, as the suite recorded it in checks.json.
type Check struct {
	Scenario     string `json:"-"`
	ID           string `json:"id"`
	Status       string `json:"status"` // SUCCESS, FAILURE, WARNING, SKIPPED, INFO
	ErrorMessage string `json:"errorMessage,omitempty"`
}

// Failed returns the checks that failed, as "scenario:check-id: message".
func (r Result) Failed() []string {
	var out []string
	for _, c := range r.Checks {
		if c.Status == "FAILURE" {
			msg := c.Scenario + ":" + c.ID
			if c.ErrorMessage != "" {
				msg += ": " + oneLine(c.ErrorMessage, 300)
			}
			out = append(out, msg)
		}
	}
	return out
}

// Unexpected returns what made the suite's baseline check fail, as it printed it: each failure not in the expected
// failures ("unexpected scenario:check-id: message") and each baselined entry that now passes ("stale
// scenario:check-id"). Failed lists every failed check, the expected ones too; this is the part that needs a fix.
func (r Result) Unexpected() []string {
	msgs := map[string]string{}
	for _, c := range r.Checks {
		if c.ErrorMessage != "" {
			msgs[c.Scenario+":"+c.ID] = oneLine(c.ErrorMessage, 300)
		}
	}
	var out []string
	section := ""
	for _, line := range strings.Split(ansiEscape.ReplaceAllString(r.Output, ""), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Unexpected failures (not in baseline)"):
			section = "unexpected"
		case strings.HasPrefix(line, "Stale baseline entries"):
			section = "stale"
		case section == "unexpected" && strings.HasPrefix(line, "✗ "):
			name := strings.TrimSpace(strings.TrimPrefix(line, "✗ "))
			if m := msgs[name]; m != "" {
				name += ": " + m
			}
			out = append(out, "unexpected "+name)
		case section == "stale" && strings.HasPrefix(line, "✓ "):
			out = append(out, "stale "+strings.TrimSpace(strings.TrimPrefix(line, "✓ ")))
		default:
			section = ""
		}
	}
	return out
}

// ansiEscape matches the colour codes the suite prints when it thinks it has a terminal.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

// OfflineHook is the preload, relative to the pinned install's directory, that keeps the suite on loopback: it
// refuses any other connection or DNS lookup and prints OfflineMarker for each.
const OfflineHook = "offline.mjs"

// OfflineMarker starts every line OfflineHook prints for a refused connection or lookup.
const OfflineMarker = "kelso-offline: refused"

// Installed reports whether the pinned suite is installed in dir.
func Installed(dir string) bool {
	for _, f := range []string{SuiteEntry, OfflineHook} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// Execute runs the suite for run with the baseline exps gives for its leg and revision.
func (r Runner) Execute(ctx context.Context, run Run, exps []Expectation) (Result, error) {
	res := Result{Run: run}
	if !Installed(r.Dir) {
		return res, fmt.Errorf("mcp conformance: the suite isn't installed in %s (pnpm install --frozen-lockfile there)", r.Dir)
	}
	if !KnownLeg(run.Leg) || !KnownRevision(run.Revision) {
		return res, fmt.Errorf("mcp conformance: unknown leg %q or revision %q", run.Leg, run.Revision)
	}
	label := run.Label
	if label == "" {
		label = string(run.Leg) + "-" + run.Revision
	}
	if !runLabel.MatchString(label) {
		return res, fmt.Errorf("mcp conformance: run label %q", label)
	}
	dir := filepath.Join(r.Out, label)
	if err := os.RemoveAll(dir); err != nil {
		return res, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return res, err
	}
	res.Dir = dir
	baseline := filepath.Join(dir, "expected-failures.yaml")
	if err := os.WriteFile(baseline, BaselineYAML(exps, run.Leg, run.Revision), 0o600); err != nil {
		return res, err
	}
	node := r.Node
	if node == "" {
		node = "node"
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	results := filepath.Join(dir, "results")
	hook, err := filepath.Abs(filepath.Join(r.Dir, OfflineHook))
	if err != nil {
		return res, err
	}
	cmd := exec.CommandContext(ctx, node, filepath.Join(r.Dir, SuiteEntry), "server", //nolint:gosec // G204: the pinned suite, fixed arguments
		"--url", run.URL,
		"--requirements", run.Revision,
		"--expected-failures", baseline,
		"--timeout", fmt.Sprint(timeout.Milliseconds()),
		"-o", results)
	cmd.Dir = dir
	env := r.Env
	if env == nil {
		env = os.Environ()
	}
	// The hook goes in NODE_OPTIONS, not argv, so child processes and workers the suite might start load it too. A
	// file URL escapes spaces, so it is one option word.
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "NODE_OPTIONS=") })
	cmd.Env = append(env, "NODE_OPTIONS=--import="+(&url.URL{Scheme: "file", Path: hook}).String())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	res.Output = out.String()
	checks, cerr := readChecks(results)
	res.Checks = checks
	res.Offline = !strings.Contains(res.Output, OfflineMarker)
	var exit *exec.ExitError
	switch {
	case err == nil:
		res.Passed = res.Offline
	case errors.As(err, &exit):
		// The suite failed the run; the output and checks say why.
	default:
		return res, fmt.Errorf("mcp conformance: running the suite: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "output.txt"), out.Bytes(), 0o600); err != nil {
		return res, err
	}
	if cerr != nil {
		return res, cerr
	}
	return res, nil
}

// readChecks reads every checks.json under dir. The suite names each scenario's directory after the scenario
// (server-<scenario>-<timestamp> or <scenario>-<timestamp>), and the checks themselves don't carry it, so the
// scenario is taken from the directory name.
func readChecks(dir string) ([]Check, error) {
	var out []Check
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "checks.json" {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: the suite's own output under our results directory
		if err != nil {
			return err
		}
		var cs []Check
		if err := json.Unmarshal(b, &cs); err != nil {
			return fmt.Errorf("mcp conformance: %s: %w", p, err)
		}
		sc := scenarioOfDir(filepath.Base(filepath.Dir(p)))
		for i := range cs {
			cs[i].Scenario = sc
		}
		out = append(out, cs...)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Scenario < out[j].Scenario })
	return out, err
}

// scenarioOfDir strips the suite's "server-" prefix and "-<timestamp>" suffix from a results directory name. The
// timestamp is an ISO time with ':' and '.' replaced by '-' (2026-12-07T10-11-12-123Z).
func scenarioOfDir(name string) string {
	name = strings.TrimPrefix(name, "server-")
	if loc := resultStamp.FindStringIndex(name); loc != nil && loc[0] > 0 {
		return name[:loc[0]]
	}
	return name
}

var resultStamp = regexp.MustCompile(`-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}(-\d+)?Z?$`)

// CoreRan reports why a run proves too little, or nil: it must have recorded checks, and every Core scenario in
// required (the scenarios its revision requires) must have at least one check that passed. A pin that silently runs
// nothing, or a renamed core scenario, then fails instead of staying green. The one exception is a core scenario
// whose every recorded check is excused by a KindDesign entry for this run's leg and revision: the revision permits
// what it checks for, so there is nothing to pass (server-sse-multiple-streams at 2025-11-25, without sessions).
func (r Result) CoreRan(required []string, exps []Expectation) error {
	if len(r.Checks) == 0 {
		return errors.New("the run recorded no checks")
	}
	design := map[string]bool{}
	for _, e := range exps {
		if e.Kind == KindDesign && slices.Contains(e.Legs, r.Leg) && slices.Contains(e.Revisions, r.Revision) {
			design[e.Scenario] = true
		}
	}
	passed, recorded, excused := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range r.Checks {
		if c.Status == "SUCCESS" {
			passed[c.Scenario] = true
		}
		if _, seen := excused[c.Scenario]; !seen {
			excused[c.Scenario] = true
		}
		recorded[c.Scenario] = true
		if !design[c.Scenario+":"+c.ID] {
			excused[c.Scenario] = false
		}
	}
	var missing []string
	for _, c := range Core {
		designOnly := recorded[c] && excused[c]
		if slices.Contains(required, c) && !passed[c] && !designOnly {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("core scenarios without a passing check: %s", strings.Join(missing, ", "))
	}
	return nil
}

// RequiredScenarios reads the server scenarios a revision requires from the pinned suite's frozen requirement file
// in dir (requirements/<revision>.yaml: the "server:" list). The file is small, flat YAML, read by lines.
func RequiredScenarios(dir, rev string) ([]string, error) {
	if !KnownRevision(rev) {
		return nil, fmt.Errorf("mcp conformance: unknown revision %q", rev)
	}
	b, err := os.ReadFile(filepath.Join(dir, "node_modules", "@modelcontextprotocol", "conformance", "requirements", rev+".yaml")) //nolint:gosec // G304: the pinned suite's file for a known revision
	if err != nil {
		return nil, err
	}
	var out []string
	section := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			section = strings.TrimSuffix(line, ":")
			continue
		}
		if trim := strings.TrimSpace(line); section == "server" && strings.HasPrefix(trim, "- ") {
			out = append(out, strings.TrimPrefix(trim, "- "))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mcp conformance: no server scenarios in the %s requirement set", rev)
	}
	return out, nil
}
