package app

// Tests of the agent interface: the item grammar table through the CLI, the file-read rule, accounts
// and `next`, the agent catalog golden, the help and catalog goldens of the github and slack catalogs, output modes
// and the stderr lines.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/view"
)

// agentRun is how runAgent runs the CLI: a working directory, a resolver, stdin, terminals.
type agentRun struct {
	wd       string
	resolver resolve.Resolver
	stdin    string
	tty      bool // stdout and stdin are terminals
	env      map[string]string
}

func (h *harness) runAgent(o agentRun, args ...string) result {
	h.t.Helper()
	var out, errb bytes.Buffer
	env := h.env()
	for k, v := range o.env {
		env[k] = v
	}
	e := Env{
		Args: args, Stdin: strings.NewReader(o.stdin), Stdout: &out, Stderr: &errb,
		StdoutTTY: o.tty, StdinTTY: o.tty,
		Getenv:     func(k string) string { return env[k] },
		HTTPClient: h.httpClient(),
		Sleep:      func(context.Context, time.Duration) error { return nil },
		Resolver:   o.resolver,
	}
	// A static resolution without a directory runs as the harness's config directory.
	if st, ok := o.resolver.(resolve.Static); ok && st.R.Client.Dir == "" {
		st.R.Client.Dir = h.dir
		e.Resolver = st
	}
	if o.wd != "" {
		e.Getwd = func() (string, error) { return o.wd, nil }
	}
	code := Run(context.Background(), e)
	return result{code: code, out: out.String(), err: errb.String()}
}

type catConn = struct {
	BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
	Connection          string                          `json:"connection"`
	Label               *string                         `json:"label,omitempty"`
	Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
	ProviderRule        *string                         `json:"provider_rule,omitempty"`
}

const (
	workID = "con_7h2kaaaaaaaaaaaaaaaaaaaaaa"
	ossID  = "con_3m9qaaaaaaaaaaaaaaaaaaaaaa"
)

// twoGitHubs gives the fake one op on two GitHub accounts, as 24's "Two GitHubs in one project".
func twoGitHubs(g *fakegw.Gateway) {
	withCatalog(g)
	op := &g.Catalog.Ops[0]
	op.Connections = []catConn{
		{Connection: workID, Label: label("github-work"), Outcome: "allow"},
		{Connection: ossID, Label: label("github-oss"), Outcome: "allow"},
	}
	g.Connections = []gen.Connection{
		{Id: workID, Connector: "github", Label: "github-work", AccountLabel: label("octo-work"), Scope: "shared", Status: "active"},
		{Id: ossID, Connector: "github", Label: "github-oss", AccountLabel: label("octo"), Scope: "personal", Status: "active"},
	}
}

// homeResolver is the profile "home" of 24's example, in the folder dir, with the given view.
func homeResolver(dir string, v view.View) resolve.Static {
	return resolve.Static{R: resolve.Resolved{
		Profile: resolve.Profile{Name: "home", Kind: resolve.KindLogin},
		Rule:    resolve.RuleFolderOnly,
		Folder:  &resolve.Folder{Path: "~/src/api/", Dir: dir, Profiles: []string{"home"}},
		WorkDir: dir,
		View:    v,
		Accounts: resolve.Accounts{Aliases: map[string]map[string]string{
			"github": {"work": workID, "oss": ossID},
		}},
	}}
}

func cliError(t *testing.T, r result) map[string]any {
	t.Helper()
	return r.errJSON(t)
}

func nextOf(t *testing.T, e map[string]any) [][]string {
	t.Helper()
	b, _ := json.Marshal(e["next"])
	var n [][]string
	if err := json.Unmarshal(b, &n); err != nil {
		t.Fatalf("next %v: %v", e["next"], err)
	}
	return n
}

func TestItemTableThroughTheCLI(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/cli-items.json")
	if err != nil {
		t.Fatal(err)
	}
	var tab struct {
		Schemas map[string]map[string]any `json:"schemas"`
		Cases   []struct {
			Name    string            `json:"name"`
			Schema  string            `json:"schema"`
			Argv    []string          `json:"argv"`
			Input   json.RawMessage   `json:"input"`
			Error   string            `json:"error"`
			Files   map[string]string `json:"files"`
			Stdin   *string           `json:"stdin"`
			Closest string            `json:"closest"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &tab); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	var got map[string]any
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		got = *req.Body
		return okResult(nil)
	}
	for _, c := range tab.Cases {
		t.Run(c.Name, func(t *testing.T) {
			op := &h.g.Catalog.Ops[0]
			op.Id, op.InputSchema = "github.issue.create", gen.JSONObject(tab.Schemas[c.Schema])
			wd, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for name, body := range c.Files {
				if err := os.WriteFile(filepath.Join(wd, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"github", "issue", "create"}
			for _, a := range c.Argv {
				args = append(args, strings.ReplaceAll(a, "${KELSO_CONFIG_DIR}", h.dir))
			}
			o := agentRun{wd: wd}
			if c.Stdin != nil {
				o.stdin = *c.Stdin
			}
			got = nil
			before := len(h.callRequests())
			r := h.runAgent(o, args...)
			if c.Error != "" {
				e := cliError(t, r)
				want := c.Error
				if want == "usage" && e["code"] == "invalid_input" {
					want = "invalid_input" // the schema refused it after parsing: also exit 2
				}
				if r.code != 2 || e["code"] != want {
					t.Fatalf("exit %d, %v; want %s", r.code, e, c.Error)
				}
				if c.Closest != "" && !strings.Contains(e["message"].(string), "did you mean "+c.Closest+"?") {
					t.Fatalf("no closest key: %v", e["message"])
				}
				if len(h.callRequests()) != before {
					t.Fatal("a refused command sent a call")
				}
				return
			}
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			want := map[string]any{}
			d := json.NewDecoder(bytes.NewReader(c.Input))
			d.UseNumber()
			if err := d.Decode(&want); err != nil {
				t.Fatal(err)
			}
			// The fake decodes without UseNumber: compare the bodies as sent, by their JSON.
			req := h.callRequests()[len(h.callRequests())-1]
			var sent struct {
				Input map[string]any `json:"input"`
			}
			d = json.NewDecoder(bytes.NewReader(req.Body))
			d.UseNumber()
			if err := d.Decode(&sent); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(sent.Input, want) {
				t.Fatalf("sent %v, want %v", sent.Input, want)
			}
			if got == nil {
				t.Fatal("no call")
			}
		})
	}
}

func TestFileItemsFollowTheFileReadRule(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(nil) }
	h.g.Catalog.Ops[0].InputSchema["properties"].(map[string]any)["repo"] = map[string]any{"type": "string"}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(home, "src", "api")
	other := filepath.Join(home, "notes")
	for _, d := range []string{work, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, s := range map[string]string{filepath.Join(work, "r.txt"): "acme/api", filepath.Join(other, "r.txt"): "acme/api"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"HOME": home, "TMPDIR": filepath.Join(home, "tmp")}
	run := func(wd string, tty bool, args ...string) result {
		return h.runAgent(agentRun{wd: wd, tty: tty, env: env}, append([]string{"github", "issue", "get", "number=1"}, args...)...)
	}
	if r := run(work, false, "repo@=r.txt"); r.code != 0 {
		t.Fatalf("in the working directory: %d %s", r.code, r.err)
	}
	if r := run(work, false, "repo@="+filepath.Join(other, "r.txt")); r.code != 2 || cliError(t, r)["code"] != "file_refused" {
		t.Fatalf("outside the roots: %d %s", r.code, r.err)
	}
	// An agent started in $HOME gets only the temporary directory and read_roots.
	if r := run(home, false, "repo@=src/api/r.txt"); r.code != 2 || cliError(t, r)["code"] != "file_refused" {
		t.Fatalf("from $HOME: %d %s", r.code, r.err)
	}
	// A person at a terminal may read anywhere but kelso's own files.
	if r := run(work, true, "repo@="+filepath.Join(other, "r.txt"), "--json"); r.code != 0 {
		t.Fatalf("interactive: %d %s", r.code, r.err)
	}
	for _, f := range []string{"tokens.json", "config.json"} {
		for _, form := range []string{"repo@=", "repo:@="} {
			if r := run(work, true, form+filepath.Join(h.dir, f), "--json"); r.code != 2 || cliError(t, r)["code"] != "file_refused" {
				t.Fatalf("%s%s: %d %s", form, f, r.code, r.err)
			}
		}
	}
	// read_roots from the folder entry.
	res := homeResolver(work, view.View{})
	res.R.Folder.ReadRoots = []string{other}
	res.R.Client.Dir = h.dir
	if r := h.runAgent(agentRun{wd: work, env: env, resolver: res}, "github", "issue", "get", "number=1", "repo@="+filepath.Join(other, "r.txt")); r.code != 0 {
		t.Fatalf("read_roots: %d %s", r.code, r.err)
	}
	// A missing file is a usage error, never the literal text.
	if r := run(work, false, "repo@=missing.txt"); r.code != 2 || cliError(t, r)["code"] != "usage" {
		t.Fatalf("missing: %d %s", r.code, r.err)
	}
	// A user install's gateway and broker state (deploy/install.sh: ~/.local/share/kelso) is kelso's too.
	if runtime.GOOS == "linux" {
		state := filepath.Join(home, ".local", "share", "kelso", "gateway")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, "identity.key"), []byte("KEY"), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := run(work, true, "repo@="+filepath.Join(state, "identity.key"), "--json"); r.code != 2 || cliError(t, r)["code"] != "file_refused" {
			t.Fatalf("install state: %d %s", r.code, r.err)
		}
	}
	// --input @path follows the same rule, for built-in commands too.
	if r := run(work, true, "--input", "@"+filepath.Join(h.dir, "tokens.json"), "--json"); r.code != 2 || cliError(t, r)["code"] != "file_refused" {
		t.Fatalf("--input @: %d %s", r.code, r.err)
	}
}

func TestTwoAccountsNeedAChoiceAndNextNamesEach(t *testing.T) {
	h := newHarness(t)
	h.login()
	twoGitHubs(h.g)
	var got gen.CallOpRequestObject
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		got = req
		return okResult(map[string]any{"number": 412})
	}
	dir := t.TempDir()
	res := homeResolver(dir, view.View{Profile: "home"})
	res.R.Client.Dir = h.dir
	run := func(args ...string) result { return h.runAgent(agentRun{wd: dir, resolver: res}, args...) }

	r := run("github", "issue", "get", "repo=acme/api", "number=412")
	e := cliError(t, r)
	if r.code != 2 || e["code"] != "account_ambiguous" {
		t.Fatalf("no account: %d %s", r.code, r.err)
	}
	b, _ := json.Marshal(e["choices"])
	var choices []kelso.Choice
	_ = json.Unmarshal(b, &choices)
	if len(choices) != 2 || choices[0].Ref != "github@oss" || choices[1].Ref != "github@work" || choices[1].Identity != "octo-work" {
		t.Fatalf("choices %+v", choices)
	}
	next := nextOf(t, e)
	want := [][]string{
		{"kelso", "github@oss", "issue", "get", "repo=acme/api", "number=412"},
		{"kelso", "github@work", "issue", "get", "repo=acme/api", "number=412"},
		{"kelso", "account", "default", "github", "oss", "--folder", dir},
	}
	if !reflect.DeepEqual(next, want) {
		t.Fatalf("next %v", next)
	}
	// On a terminal: the error line, the choices and the next commands quoted for sh.
	tr := h.runAgent(agentRun{wd: dir, resolver: res, tty: true}, "github", "issue", "get", "repo=acme/api", "number=412", "--labels", "a b")
	for _, line := range []string{"error account_ambiguous: github.issue.get can run on 2 accounts; name one",
		"  github@oss   octo       (github-oss, " + ossID + ")",
		"next: kelso github@oss issue get repo=acme/api number=412 --labels 'a b'"} {
		if !strings.Contains(tr.err, line) {
			t.Fatalf("terminal output lacks %q:\n%s", line, tr.err)
		}
	}

	// Each way of naming the account sends its id, and the result names it on stderr.
	for _, args := range [][]string{
		{"github@work", "issue", "get", "repo=acme/api", "number=412"},
		{"github", "issue", "get", "repo=acme/api", "number=412", "--account", "work"},
		{"github", "issue", "get", "repo=acme/api", "number=412", "-c", "github@github-work"},
		{"call", "github.issue.get", "repo=acme/api", "number=412", "--connection", workID},
	} {
		r := run(args...)
		if r.code != 0 || got.Connection != workID || !strings.Contains(r.err, "via github@work (octo-work)") {
			t.Fatalf("%v: %d %s %s", args, r.code, got.Connection, r.err)
		}
		if strings.TrimSpace(r.out) != `{
  "number": 412
}` {
			t.Fatalf("%v: stdout is the data: %s", args, r.out)
		}
	}
	if r := run("github@work", "issue", "get", "repo=a/b", "number=1", "--account", "oss"); r.code != 2 {
		t.Fatalf("two accounts: %d", r.code)
	}
	// An unknown reference is refused locally, with the choices; nothing is sent.
	before := len(h.callRequests())
	r = run("github@nope", "issue", "get", "repo=acme/api", "number=412")
	e = cliError(t, r)
	if r.code != 3 || e["code"] != "account_unknown" || len(h.callRequests()) != before {
		t.Fatalf("unknown: %d %v", r.code, e)
	}
	if n := nextOf(t, e); len(n) != 2 || n[0][1] != "github@oss" {
		t.Fatalf("unknown next %v", n)
	}
	// `kelso call` names the account with --account in next.
	r = run("call", "github.issue.get", "repo=acme/api", "number=412")
	if n := nextOf(t, cliError(t, r)); !reflect.DeepEqual(n[0], []string{"kelso", "call", "github.issue.get", "--account", "github@oss", "repo=acme/api", "number=412"}) {
		t.Fatalf("call next %v", n)
	}
	for _, n := range next {
		if slices.Contains(n, "--profile") {
			t.Fatalf("next names a profile: %v", n)
		}
	}
}

func TestTheViewChoosesTheDefaultAndNeverFallsBack(t *testing.T) {
	h := newHarness(t)
	h.login()
	twoGitHubs(h.g)
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(nil) }
	dir := t.TempDir()
	v := view.View{Profile: "home", Defaults: map[string]string{"github": ossID}, DefaultsFrom: map[string]view.Source{"github": view.SourceFolder}}
	res := homeResolver(dir, v)
	res.R.Client.Dir = h.dir
	r := h.runAgent(agentRun{wd: dir, resolver: res}, "github", "issue", "get", "repo=acme/api", "number=412", "--envelope")
	if r.code != 0 || !strings.Contains(r.err, "via github@oss (octo)") {
		t.Fatalf("default: %d %s", r.code, r.err)
	}
	acct := r.json(t)["account"].(map[string]any)
	if acct["chosen_by"] != "folder" || acct["id"] != ossID {
		t.Fatalf("account %v", acct)
	}
	req := h.callRequests()[len(h.callRequests())-1]
	sent, err := req.View()
	if err != nil || sent.Defaults["github"] != ossID || sent.Profile != "home" {
		t.Fatalf("view sent %+v %v", sent, err)
	}
	// The catalog was read with the view too.
	for _, q := range h.g.Requests() {
		if q.Path == "/v1/catalog" {
			if _, err := q.View(); err != nil {
				t.Fatalf("catalog read without the view: %v", err)
			}
		}
	}
	// An explicit account outside the view is refused, never moved to another.
	v.Accounts = []string{ossID}
	res = homeResolver(dir, v)
	res.R.Client.Dir = h.dir
	r = h.runAgent(agentRun{wd: dir, resolver: res}, "github@work", "issue", "get", "repo=acme/api", "number=412")
	e := cliError(t, r)
	if r.code != 2 || e["code"] != "outside_focus" {
		t.Fatalf("outside: %d %s", r.code, r.err)
	}
}

func TestCLISideRefusalsKeepTheirCodesAndExits(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	for _, code := range []problem.Code{problem.ProfileAmbiguous, problem.ProfileNotAllowed, problem.FolderAmbiguous,
		problem.AccountAmbiguous, problem.AccountUnknown, problem.OutsideFocus, problem.ReauthRequired,
		problem.SessionRequired, problem.SessionEnded} {
		info, _ := problem.Lookup(code)
		res := resolve.Static{Err: &resolve.Error{Code: code, Message: "refused",
			Choices: []kelso.Choice{{Ref: "acme-ro"}, {Ref: "acme"}}}}
		r := h.runAgent(agentRun{resolver: res}, "github", "issue", "get", "repo=a/b", "number=1")
		e := cliError(t, r)
		if r.code != info.ExitCode || e["code"] != string(code) || e["choices"] == nil {
			t.Errorf("%s: exit %d (want %d) %v", code, r.code, info.ExitCode, e)
		}
		if code == problem.ProfileAmbiguous {
			n := nextOf(t, e)
			if len(n) != 2 || !reflect.DeepEqual(n[0][:3], []string{"kelso", "--profile", "acme-ro"}) {
				t.Errorf("profile next %v", n)
			}
		}
		if code == problem.ReauthRequired {
			if n := nextOf(t, e); len(n) != 1 || n[0][1] != "login" {
				t.Errorf("reauth next %v", n)
			}
		}
	}
	// A policy denial has no next: retrying won't help.
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		return gen.CallOpdefaultApplicationProblemPlusJSONResponse{Body: fakegw.Prob("policy_denied", 403, "rule-1"), StatusCode: 403}
	}
	r := h.run("github", "issue", "get", "repo=a/b", "number=1")
	if e := cliError(t, r); r.code != 4 || e["next"] != nil {
		t.Fatalf("policy_denied: %d %v", r.code, e)
	}
	// The two-positional form `kelso call <connection> <op>` is not accepted.
	before := len(h.callRequests())
	if r := h.run("call", "github-org", "github.issue.get", "--input", `{"repo":"a/b","number":1}`); r.code == 0 || len(h.callRequests()) != before {
		t.Fatalf("two-positional call form: %d", r.code)
	}
}

func TestHeldWithheldDryRunAndOutputModes(t *testing.T) {
	h := newHarness(t)
	h.login()
	twoGitHubs(h.g)
	dir := t.TempDir()
	res := homeResolver(dir, view.View{})
	res.R.Client.Dir = h.dir
	run := func(args ...string) result { return h.runAgent(agentRun{wd: dir, resolver: res}, args...) }
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		var ar gen.CallOp202JSONResponse
		ar.Status = "approval_required"
		ar.Approval.Id, ar.Approval.Summary = apr, "Merge PR acme/api#412"
		page := "https://kelso.example/approve/" + apr
		ar.Approval.PageUrl = &page
		return ar
	}
	r := run("github@work", "issue", "get", "repo=a/b", "number=1")
	if r.code != 5 || !strings.Contains(r.err, `held for approval `+apr+` "Merge PR acme/api#412" on github@work (octo-work). A person allowed to approve this request decides at https://kelso.example/approve/`+apr+`. Wait: kelso approvals wait `+apr) {
		t.Fatalf("held: %d %s", r.code, r.err)
	}
	if m := r.json(t); m["status"] != "approval_required" || m["account"] == nil {
		t.Fatalf("held stdout %v", m)
	}
	// With one account of the service, results don't name it on stderr.
	one := newHarness(t)
	one.login()
	withCatalog(one.g)
	one.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(nil) }
	if r := one.run("github", "issue", "get", "repo=a/b", "number=1"); r.code != 0 || strings.Contains(r.err, "via ") {
		t.Fatalf("one account: %d %q", r.code, r.err)
	}
	release := "w_9f2k"
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		res := okResult([]any{map[string]any{"n": 1, "t": "a\tb"}, map[string]any{"n": 2, "t": "[kelso:withheld injection w_9f2k]"}}).(gen.CallOp200JSONResponse)
		res.Screening = &gen.Screening{Pipeline: "p", Fields: []gen.ScreeningField{{Path: "/1/t", Release: &release}}}
		return res
	}
	r = run("github@work", "issue", "get", "repo=a/b", "number=1", "--plain")
	if r.code != 0 || r.out != "1\ta b\n2\t[kelso:withheld injection w_9f2k]\n" {
		t.Fatalf("plain: %q", r.out)
	}
	if !strings.Contains(r.err, "1 value withheld by kelso (w_9f2k): don't guess them. To ask your user: kelso content release w_9f2k") {
		t.Fatalf("withheld line: %s", r.err)
	}
	r = run("github@work", "issue", "get", "repo=a/b", "number=1", "--envelope")
	if m := r.json(t); m["screening"] == nil || m["decision"] == nil || m["account"] == nil || m["data"] == nil {
		t.Fatalf("envelope %v", m)
	}
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		if req.Params.KelsoDryRun == nil || !*req.Params.KelsoDryRun {
			t.Error("no dry run")
		}
		res := okResult(nil).(gen.CallOp200JSONResponse)
		res.Status = gen.CallResultStatusDryRun
		return res
	}
	r = run("github@oss", "issue", "get", "repo=a/b", "number=1", "--dry-run")
	if m := r.json(t); r.code != 0 || m["status"] != "dry_run" || m["decision"] == nil || m["account"].(map[string]any)["ref"] != "github@github-oss" {
		t.Fatalf("dry run %d %v", r.code, m)
	}
}

// The agent catalog golden (api/testvectors/agent-catalog.golden), byte for byte, through `kelso catalog`.
func TestAgentCatalogGolden(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/agent-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var fix struct {
		Profile     string                       `json:"profile"`
		Folder      string                       `json:"folder"`
		Aliases     map[string]map[string]string `json:"aliases"`
		Defaults    map[string]string            `json:"defaults"`
		Connections []struct {
			ID       string `json:"id"`
			Service  string `json:"service"`
			Label    string `json:"label"`
			Identity string `json:"identity"`
		} `json:"connections"`
		Catalog gen.Catalog `json:"catalog"`
	}
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.login()
	h.g.Catalog = fix.Catalog
	for _, c := range fix.Connections {
		gc := gen.Connection{Id: c.ID, Connector: c.Service, Label: c.Label}
		if c.Identity != "" {
			gc.AccountLabel = label(c.Identity)
		}
		h.g.Connections = append(h.g.Connections, gc)
	}
	res := resolve.Static{R: resolve.Resolved{
		Profile:  resolve.Profile{Name: fix.Profile, Kind: resolve.KindLogin},
		Folder:   &resolve.Folder{Path: fix.Folder},
		View:     view.View{Defaults: fix.Defaults},
		Accounts: resolve.Accounts{Aliases: fix.Aliases},
		Client:   resolve.Client{Dir: h.dir},
	}}
	r := h.runAgent(agentRun{resolver: res}, "catalog")
	want, err := os.ReadFile("../../../api/testvectors/agent-catalog.golden")
	if err != nil {
		t.Fatal(err)
	}
	if r.code != 0 || r.out != string(want) {
		t.Fatalf("exit %d %s\n--- want\n%s--- got\n%s", r.code, r.err, want, r.out)
	}
	// search finds by words over ids, summaries and field names, in the same lines.
	r = h.runAgent(agentRun{resolver: res}, "search", "merge", "pull")
	if lines := strings.Split(strings.TrimSpace(r.out), "\n"); r.code != 0 || !strings.HasPrefix(lines[0], "github pull merge  ") {
		t.Fatalf("search: %s", r.out)
	}
	r = h.runAgent(agentRun{resolver: res}, "search", "jql")
	if lines := strings.Split(strings.TrimSpace(r.out), "\n"); r.code != 0 || len(lines) != 1 || !strings.HasPrefix(lines[0], "atlassian jira issue search  ") {
		t.Fatalf("search by field: %s", r.out)
	}
}

// loadOps reads the CLI fixture of a connector's ops (testdata/<name>.ops.json: the connector's op snapshot, id,
// version, kind, risk, effects, summary and schemas) as a catalog on one connection.
func loadOps(t *testing.T, name, conn string) gen.Catalog {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".ops.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snaps []struct {
		ID      string         `json:"id"`
		Version int            `json:"version"`
		Kind    string         `json:"kind"`
		Risk    int            `json:"risk"`
		Effects []string       `json:"effects"`
		Summary string         `json:"summary"`
		Input   map[string]any `json:"input"`
		Output  map[string]any `json:"output"`
	}
	if err := json.Unmarshal(raw, &snaps); err != nil {
		t.Fatal(err)
	}
	var cat gen.Catalog
	for _, s := range snaps {
		op := gen.CatalogOp{Id: s.ID, Version: s.Version, Kind: gen.CatalogOpKind(s.Kind), Risk: s.Risk, Effects: s.Effects,
			Title: s.ID, InputSchema: s.Input, OutputSchema: s.Output, Hash: "h"}
		if s.Summary != "" {
			op.Summary = label(s.Summary)
		}
		if op.Effects == nil {
			op.Effects = []string{}
		}
		outcome := gen.CatalogOpConnectionsOutcomeAllow
		if s.Kind == "write" {
			outcome = "ask"
		}
		op.Connections = []catConn{{Connection: conn, Label: label(name + "-main"), Outcome: outcome}}
		cat.Ops = append(cat.Ops, op)
	}
	return cat
}

// Golden help and catalog output for the github and slack catalogs.
func TestHelpAndCatalogGoldens(t *testing.T) {
	h := newHarness(t)
	h.login()
	gh := loadOps(t, "github", workID)
	sl := loadOps(t, "slack", "con_slackaaaaaaaaaaaaaaaaaaaaa")
	h.g.Catalog = gen.Catalog{Ops: append(gh.Ops, sl.Ops...)}
	h.g.Connections = []gen.Connection{
		{Id: workID, Connector: "github", Label: "github-main", AccountLabel: label("octo")},
		{Id: "con_slackaaaaaaaaaaaaaaaaaaaaa", Connector: "slack", Label: "slack-main"},
	}
	res := resolve.Static{R: resolve.Resolved{Profile: resolve.Profile{Name: "home", Kind: resolve.KindLogin}, Client: resolve.Client{Dir: h.dir}}}
	for name, args := range map[string][]string{
		"github.catalog":                 {"catalog", "github"},
		"slack.catalog":                  {"catalog", "slack"},
		"github.help":                    {"github", "--help"},
		"slack.help":                     {"slack", "--help"},
		"github.issue.create.help":       {"github", "issue", "create", "--help"},
		"github.issue.comment.list.help": {"describe", "github.issue.comment.list"},
		"slack.message.post.help":        {"slack", "message", "post", "--help"},
	} {
		r := h.runAgent(agentRun{resolver: res}, args...)
		if r.code != 0 {
			t.Fatalf("%s: exit %d %s", name, r.code, r.err)
		}
		golden(t, name, []byte(r.out))
	}
}

// golden compares got with testdata/<name>.golden, or writes it when KELSO_UPDATE_GOLDEN=1 (testkit's convention;
// testkit itself would bring its database driver into the CLI module).
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if os.Getenv("KELSO_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (KELSO_UPDATE_GOLDEN=1 creates it)", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden %s differs (KELSO_UPDATE_GOLDEN=1 updates it)\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}

// The account's own home directory gives the defaults whatever XDG_* says, so an agent can't move kelso's
// directories out of the rule for one command.
func TestKelsoDirsOfTheAccountHomeIgnoreXDG(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the XDG layout")
	}
	getenv := func(k string) string {
		if strings.HasPrefix(k, "XDG_") {
			return "/elsewhere"
		}
		return ""
	}
	got := kelsoDirs(getenv, "/home/u", false)
	for _, want := range []string{"/home/u/.config/kelso", "/home/u/.local/state/kelso", "/home/u/.local/share/kelso", "/home/u/.config/kelso-host"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if withEnv := kelsoDirs(getenv, "/home/u", true); !slices.Contains(withEnv, "/elsewhere/kelso") {
		t.Errorf("$HOME's directories take XDG_*: %v", withEnv)
	}
}

// A choice whose ref has no service@ part (a profile) prints without a panic.
func TestChoicesWithoutAnAccountRefPrint(t *testing.T) {
	var buf bytes.Buffer
	inv := &invocation{env: Env{Stderr: &buf}}
	inv.printChoices(&clierr.Error{Code: "profile_ambiguous", Message: "two profiles",
		Choices: []kelso.Choice{{Ref: "acme", Label: "Acme Inc"}, {Ref: "oss", Label: "oss"}}})
	if got := buf.String(); !strings.Contains(got, "(Acme Inc)") || strings.Contains(got, "(oss)") {
		t.Fatalf("choices: %q", got)
	}
}

// The account's kind and context (06 Identity probe): the via line and the choices say who acts, "you" for a
// person's account, "bot" for a bot's.
func TestAccountKindIsShown(t *testing.T) {
	h := newHarness(t)
	h.login()
	twoGitHubs(h.g)
	person, bot := gen.ConnectionAccountKindPerson, gen.ConnectionAccountKindBot
	h.g.Connections[0].AccountKind, h.g.Connections[0].AccountContext = &person, label("Acme")
	h.g.Connections[1].AccountKind = &bot
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(nil) }
	dir := t.TempDir()
	res := homeResolver(dir, view.View{Profile: "home"})
	res.R.Client.Dir = h.dir
	r := h.runAgent(agentRun{wd: dir, resolver: res}, "github@work", "issue", "get", "repo=acme/api", "number=412")
	if r.code != 0 || !strings.Contains(r.err, "via github@work (you: octo-work)") {
		t.Fatalf("person: %d %s", r.code, r.err)
	}
	r = h.runAgent(agentRun{wd: dir, resolver: res}, "github@oss", "issue", "get", "repo=acme/api", "number=412")
	if r.code != 0 || !strings.Contains(r.err, "via github@oss (bot: octo)") {
		t.Fatalf("bot: %d %s", r.code, r.err)
	}
	r = h.runAgent(agentRun{wd: dir, resolver: res, tty: true}, "github", "issue", "get", "repo=acme/api", "number=412")
	if !strings.Contains(r.err, "bot: octo") || !strings.Contains(r.err, "you: octo-work") {
		t.Fatalf("choices:\n%s", r.err)
	}
}

// `kelso agent remove` takes the agent's name as well as its id, through the shared name resolver: one
// agent with the name is removed, none or several are refused before anything is deleted.
func TestAgentRemoveByName(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.g.Policy.Agents = []gen.Agent{
		{Id: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "triage", Parent: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: time.Now()},
		{Id: "agt_bbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "twin", Parent: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: time.Now()},
		{Id: "agt_cccccccccccccccccccccccccc", Name: "twin", Parent: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: time.Now()},
	}
	if r := h.run("agent", "remove", "triage"); r.code != 0 || len(h.g.Policy.Removed) != 1 ||
		h.g.Policy.Removed[0] != "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa" || !strings.Contains(r.err, "triage (agt_aaaaaaaaaaaaaaaaaaaaaaaaaa)") {
		t.Fatalf("by name: %d %s %v", r.code, r.err, h.g.Policy.Removed)
	}
	for name, want := range map[string]string{"nobody": "no agent is named nobody", "twin": "several agents are named twin"} {
		if r := h.run("agent", "remove", name); r.code != 2 || !strings.Contains(r.err, want) {
			t.Errorf("%s: %d %s", name, r.code, r.err)
		}
	}
	if len(h.g.Policy.Removed) != 1 {
		t.Fatalf("a refused name removed an agent: %v", h.g.Policy.Removed)
	}
	if r := h.run("agent", "remove", "agt_bbbbbbbbbbbbbbbbbbbbbbbbbb"); r.code != 0 || h.g.Policy.Removed[1] != "agt_bbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("by id: %d %s", r.code, r.err)
	}
}
