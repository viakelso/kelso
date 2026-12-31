package app

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Editing a policy from the terminal (07 Lint, 22 Screens: Policy): check a draft before pushing it, and add the
// common rules the web admin's form writes. Both store nothing.

func init() {
	register(&command{
		name:    "policy check",
		summary: "Check a draft policy file without storing it: the first error with its line, or the lint findings",
		examples: []string{
			"kelso policy check policy.yaml",
			"kelso policy check policy.yaml --strict",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "file", Required: true}}, Flags: []argv.Flag{
			{Name: "strict", Kind: argv.Bool, Help: "exit non-zero on lint findings too (for CI)"},
		}},
		run: runPolicyCheck,
	})
	register(&command{
		name:    "policy add-rule",
		summary: "Print a draft with a common rule added for one connection: allow one op, refuse writes, or ask before writes",
		examples: []string{
			"kelso policy add-rule --connection github-org --kind allow_op --op github.search.code",
			"kelso policy add-rule --file policy.yaml --connection github-org --kind read_only --app triage-bot",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "connection", Short: "c", Kind: argv.String, Required: true, Help: "the connection's label"},
			{Name: "kind", Kind: argv.String, Required: true, Values: []string{"allow_op", "read_only", "ask_writes"},
				Help: "allow_op: allow one exact op; read_only: refuse writes; ask_writes: ask before writes"},
			{Name: "op", Kind: argv.String, Help: "allow_op: the exact op id"},
			{Name: "app", Kind: argv.String, Help: "only the calls made through this app: its id, or a name that one app has"},
			{Name: "file", Kind: argv.String, Help: "the draft to add to (the active version's source by default)"},
		}},
		run: runPolicyAddRule,
	})
}

// noteLint prints lint findings as file:line:column warnings, with the fix when there is one, and how many more
// there are past the ones the gateway lists.
func (inv *invocation) noteLint(file string, lint *[]api.PolicyLint, omitted *int) {
	if lint != nil {
		for _, l := range *lint {
			at := output.Clean(file)
			if l.Line != nil && *l.Line > 0 {
				at += ":" + strconv.Itoa(*l.Line)
				if l.Column != nil && *l.Column > 0 {
					at += ":" + strconv.Itoa(*l.Column)
				}
			}
			inv.note("%s: warning: %s: %s [%s]", at, l.Path, l.Message, l.Code)
			if l.Fix != nil {
				inv.note("  fix: replace %q with %q", output.Clean(l.Fix.Value), output.Clean(l.Fix.Replacement))
			}
		}
	}
	if omitted != nil && *omitted > 0 {
		inv.note("%s: %d more warnings not listed", output.Clean(file), *omitted)
	}
}

func runPolicyCheck(ctx context.Context, inv *invocation) error {
	file := inv.str("file")
	src, err := readPolicyFile(file)
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().CheckPolicyWithResponse(ctx, api.CheckPolicyJSONRequestBody{Source: src})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	c := r.JSON200
	// The diagnostics go to standard error whatever the output mode, as a compiler's do; JSON mode prints the
	// result on standard output too.
	if inv.mode == output.JSON {
		if err := inv.print(c, nil); err != nil {
			return err
		}
	}
	if e := c.Error; e != nil {
		at := output.Clean(file)
		if e.Line != nil && *e.Line > 0 {
			at += ":" + strconv.Itoa(*e.Line)
		}
		where := ""
		if e.Path != nil && *e.Path != "" {
			where = *e.Path + ": "
		}
		inv.note("%s: error: %s%s", at, where, e.Message)
	} else {
		inv.noteLint(file, &c.Lint, c.LintOmitted)
		inv.note("%s: valid; %d lint finding(s)", output.Clean(file), len(c.Lint))
	}
	switch {
	case !c.Valid:
		return exitStatus(clierr.ExitUsage)
	case len(c.Lint) > 0 && inv.flag("strict"):
		return exitStatus(clierr.ExitOther)
	}
	return nil
}

func runPolicyAddRule(ctx context.Context, inv *invocation) error {
	connection := inv.str("connection")
	body := api.DraftPolicyRuleJSONRequestBody{Connection: &connection, Kind: api.PolicyRuleDraftKind(inv.str("kind"))}
	if body.Kind == api.PolicyRuleDraftKindAllowOp && inv.str("op") == "" {
		return clierr.Usage("--kind allow_op needs --op, the exact op id")
	}
	if op := inv.str("op"); op != "" {
		if body.Kind != api.PolicyRuleDraftKindAllowOp {
			return clierr.Usage("--op goes with --kind allow_op")
		}
		body.Op = &op
	}
	file := inv.str("file")
	if file != "" {
		src, err := readPolicyFile(file)
		if err != nil {
			return err
		}
		body.Source = &src
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	if app := inv.str("app"); app != "" {
		id, err := resolveApp(ctx, s, app)
		if err != nil {
			return err
		}
		if id != app {
			inv.note("app %q is %s; the rule names the id, which a rename doesn't change", app, id)
		}
		body.App = &id
	}
	r, err := s.admin().DraftPolicyRuleWithResponse(ctx, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	d := r.JSON200
	// Like `kelso policy show`, the draft itself is the output unless JSON is asked for.
	if inv.flag("_json") || inv.env.Getenv("KELSO_OUTPUT") == "json" {
		return inv.print(d, nil)
	}
	from := "the active policy"
	if file != "" {
		from = output.Clean(file)
	}
	inv.note("added rule %s to %s at %s; check it with `kelso policy test`, then `kelso policy apply`", d.Rule, from, d.Path)
	inv.noteLint("draft", &d.Lint, d.LintOmitted)
	// The draft is the output: redirected, it is written byte for byte, ready for `kelso policy apply`.
	out := d.Source
	if inv.env.StdoutTTY {
		out = cleanLines(out)
	}
	_, err = io.WriteString(inv.env.Stdout, out)
	return err
}

// resolveApp returns the app id for --app: an id as given, or the id of the one app with that name. A policy rule
// names apps by id (07 Lint): a name can change and several apps may share one.
func resolveApp(ctx context.Context, s *session, v string) (string, error) {
	return idByName(ctx, v, named[api.App]{what: "app", prefix: "app_", list: "kelso apps list",
		page: func(ctx context.Context, cursor *string) ([]api.App, *string, bool, error) {
			r, err := s.admin().ListAppsWithResponse(ctx, &api.ListAppsParams{Cursor: cursor})
			if err := check(r, err, http.StatusOK); err != nil {
				return nil, nil, false, err
			}
			return r.JSON200.Items, r.JSON200.Next, r.JSON200.Complete, nil
		},
		ref: func(a api.App) (string, string) { return a.Id, a.Name },
	})
}

// cleanLines cleans each line of text for a terminal (output.Clean), keeping the line breaks.
func cleanLines(text string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		raw := strings.TrimSuffix(line, "\n")
		b.WriteString(output.Clean(raw))
		if len(raw) != len(line) {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
