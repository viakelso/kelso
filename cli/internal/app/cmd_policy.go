package app

import (
	"context"
	"io"
	"net/http"
	"os"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// maxPolicyFile bounds policy and fixture files.
const maxPolicyFile = 1 << 20

func init() {
	register(&command{
		name:    "policy test",
		summary: "Replay recent decisions against a draft policy and list every outcome that would change; run its fixtures",
		examples: []string{
			"kelso policy test policy.yaml",
			"kelso policy test policy.yaml --since 72h --fixtures fixtures.yaml --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "file", Required: true}}, Flags: []argv.Flag{
			{Name: "since", Kind: argv.String, Help: "how far back to replay (Go duration, e.g. 168h)"},
			{Name: "fixtures", Kind: argv.String, Help: "YAML test fixtures to run against the draft"},
		}},
		run: runPolicyTest,
	})
	register(&command{
		name:    "policy explain",
		summary: "Explain the decision for a call: matched rules, floor, taint and approvers",
		examples: []string{
			"kelso policy explain --connection github-org --op github.pull.merge",
			`kelso policy explain -c github-org --op github.issue.create --input '{"repo":"acme/api"}' --draft policy.yaml`,
			"kelso policy explain -c github-org --op github.search.issues --as-kind agent --as-app app_7k2m4q9x3v5b8n6c1d0f2g4h5j",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "connection", Short: "c", Kind: argv.String, Required: true, Help: "connection id or label"},
			{Name: "op", Kind: argv.String, Required: true, Help: "op id, e.g. github.pull.merge"},
			{Name: "input", Kind: argv.JSON, Help: "the op input as JSON"},
			{Name: "as", Kind: argv.String, Help: "evaluate as this principal (needs admin:policy)"},
			{Name: "as-kind", Kind: argv.String, Help: "what if the caller were of this kind: user, agent, device or service (needs admin:policy)"},
			{Name: "as-level", Kind: argv.String, Help: "what if the caller were at this level: standard, reviewer or top (needs admin:policy)"},
			{Name: "as-app", Kind: argv.String, Help: "what if the call came through this app: its id, or a name exactly one app has (needs admin:policy)"},
			{Name: "as-workspace-agent", Kind: argv.Bool, Help: "what if an agent of the workspace asked, which has no role (needs admin:policy)"},
			{Name: "draft", Kind: argv.String, Help: "a draft policy file instead of the active version"},
		}},
		run: runPolicyExplain,
	})
}

// whatIfCaller is the explain request's what-if caller from --as-kind, --as-level, --as-app and --as-workspace-agent; nil without them. An
// app's name is resolved to its id once, here, when exactly one app has it: the policy matches ids only.
func whatIfCaller(ctx context.Context, inv *invocation, s *session) (*api.ExplainPrincipal, error) {
	kind, level, app := inv.str("as_kind"), inv.str("as_level"), inv.str("as_app")
	ofWorkspace := inv.flag("as_workspace_agent")
	if kind == "" && level == "" && app == "" && !ofWorkspace {
		return nil, nil
	}
	w := &api.ExplainPrincipal{}
	if ofWorkspace {
		if kind != "" && kind != "agent" || app != "" {
			return nil, clierr.Usage("an agent of the workspace is of kind agent and comes from no app: leave out --as-kind and --as-app")
		}
		of := api.ExplainPrincipalOfWorkspace
		w.Of = &of
	}
	if kind != "" {
		k := api.ExplainPrincipalKind(kind)
		if !k.Valid() {
			return nil, clierr.Usage("--as-kind is user, agent, device or service")
		}
		w.Kind = &k
	}
	if level != "" {
		l := api.Level(level)
		if !l.Valid() {
			return nil, clierr.Usage("--as-level is standard, reviewer or top")
		}
		w.Level = &l
	}
	if app != "" {
		id, err := resolveApp(ctx, s, app)
		if err != nil {
			return nil, err
		}
		w.App = &id
	}
	return w, nil
}

func readPolicyFile(path string) (string, error) {
	var r io.Reader
	if path == "-" {
		return "", clierr.Usage("policy files are read from a path, not standard input")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return "", clierr.Usage("cannot read " + output.Clean(path))
	}
	defer f.Close()
	r = io.LimitReader(f, maxPolicyFile+1)
	b, err := io.ReadAll(r)
	if err != nil {
		return "", clierr.Usage("cannot read " + output.Clean(path))
	}
	if len(b) > maxPolicyFile {
		return "", clierr.Usage(output.Clean(path) + " is larger than 1 MiB")
	}
	return string(b), nil
}

func runPolicyTest(ctx context.Context, inv *invocation) error {
	src, err := readPolicyFile(inv.str("file"))
	if err != nil {
		return err
	}
	body := api.TestPolicyJSONRequestBody{Source: src}
	if v := inv.str("since"); v != "" {
		if _, err := time.ParseDuration(v); err != nil {
			return clierr.Usage("--since takes a duration like 168h")
		}
		body.Since = &v
	}
	if p := inv.str("fixtures"); p != "" {
		fx, err := readPolicyFile(p)
		if err != nil {
			return err
		}
		body.Fixtures = &fx
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().TestPolicyWithResponse(ctx, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	res := r.JSON200
	failed := 0
	if res.Fixtures != nil {
		for _, f := range *res.Fixtures {
			if !f.Passed {
				failed++
			}
		}
	}
	if inv.mode == output.JSON {
		if err := inv.print(res, nil); err != nil {
			return err
		}
	} else {
		inv.note("replayed %d decisions; %d would change", res.Replayed, len(res.Changed))
		inv.noteLint(inv.str("file"), res.Lint, res.LintOmitted)
		if len(res.Changed) > 0 {
			if err := inv.print(res.Changed, []output.Column{{Header: "SEQ", Path: "seq"}, {Header: "OP", Path: "op"}, {Header: "CONNECTION", Path: "connection"},
				{Header: "BEFORE", Path: "before"}, {Header: "AFTER", Path: "after"}, {Header: "RULES", Path: "rules"}}); err != nil {
				return err
			}
		}
		if res.Fixtures != nil {
			if err := inv.print(*res.Fixtures, []output.Column{{Header: "FIXTURE", Path: "name"}, {Header: "PASSED", Path: "passed"}, {Header: "MESSAGE", Path: "message"}}); err != nil {
				return err
			}
		}
	}
	if failed > 0 {
		inv.note("%d fixture(s) failed", failed)
		return exitStatus(clierr.ExitOther)
	}
	return nil
}

func runPolicyExplain(ctx context.Context, inv *invocation) error {
	body := api.ExplainRequest{Connection: inv.str("connection"), Op: inv.str("op")}
	if v, ok := inv.res.Values["input"]; ok {
		m, ok := v.(map[string]any)
		if !ok {
			return clierr.Usage("--input must be a JSON object")
		}
		in := api.JSONObject(m)
		body.Input = &in
	}
	if as := inv.str("as"); as != "" {
		body.As = &as
	}
	if p := inv.str("draft"); p != "" {
		src, err := readPolicyFile(p)
		if err != nil {
			return err
		}
		body.Source = &src
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	if body.Principal, err = whatIfCaller(ctx, inv, s); err != nil {
		return err
	}
	r, err := s.api().ExplainPolicyWithResponse(ctx, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	e := r.JSON200
	inv.note("outcome: %s (rules: %v)", e.Outcome, e.Rules)
	return inv.print(e.Matched, []output.Column{{Header: "RULE", Path: "id"}, {Header: "OUTCOME", Path: "outcome"}, {Header: "WHEN", Path: "when"}, {Header: "REASON", Path: "reason"}})
}
