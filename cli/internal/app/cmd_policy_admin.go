package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// The policy lifecycle from the terminal (09 Policy): show the active version, list versions, push a draft as a new
// version, activate a version, or all of test, push and activate at once. They need the top level
// (`kelso login --admin`); activating a widening version also needs a passkey step-up bound to the activation.

var policyVersionColumns = []output.Column{
	{Header: "VERSION", Path: "version"}, {Header: "ACTIVE", Path: "active"}, {Header: "WIDENS ACTIVE", Path: "widening"},
	{Header: "AUTHOR", Path: "author"}, {Header: "CREATED", Path: "created_at"}, {Header: "HASH", Path: "hash"},
}

func init() {
	register(&command{
		name:     "policy show",
		summary:  "Print the active policy's source (or one version's with --version); redirected, the exact source, not JSON",
		examples: []string{"kelso policy show", "kelso policy show --version 3 --json", "kelso policy show --names"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "version", Kind: argv.Int, Help: "a version number instead of the active one"},
			{Name: "names", Kind: argv.Bool, Help: "write connections by their present names instead of their ids, to read it or for another installation; `when` conditions keep ids"},
		}},
		run: runPolicyShow,
	})
	register(&command{
		name:     "policy versions",
		summary:  "List the policy versions, newest first",
		examples: []string{"kelso policy versions", "kelso policy versions --json"},
		run:      runPolicyVersions,
	})
	register(&command{
		name:     "policy push",
		summary:  "Store a policy file as a new, inactive version; `kelso policy activate` activates it",
		examples: []string{"kelso policy push policy.yaml", "kelso policy push policy.yaml --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "file", Required: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			src, err := readPolicyFile(inv.str("file"))
			if err != nil {
				return err
			}
			v, err := pushPolicy(ctx, inv, src)
			if err != nil {
				return err
			}
			inv.noteLint(inv.str("file"), v.Lint, v.LintOmitted)
			inv.note("Stored version %d%s; activate it with: kelso policy activate %d", v.Version, wideningNote(v), v.Version)
			return inv.print(v, policyVersionColumns)
		},
	})
	register(&command{
		name:    "policy activate",
		summary: "Activate a policy version (a widening one needs a passkey step-up)",
		examples: []string{
			"kelso policy activate 4",
			"kelso policy activate 3 --no-browser",
			"kelso policy activate 4 --trust-shared",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "version", Required: true}}, Flags: []argv.Flag{
			{Name: "trust-shared", Kind: argv.Bool, Help: "if it may not trust more for other members' personal connections: trust it on the shared connections only"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: func(ctx context.Context, inv *invocation) error {
			n, err := strconv.Atoi(inv.str("version"))
			if err != nil || n < 1 {
				return clierr.Usage("the version is a positive number; `kelso policy versions` lists them")
			}
			s, err := inv.open()
			if err != nil {
				return err
			}
			v, err := activatePolicy(ctx, inv, s, n)
			if err != nil {
				return err
			}
			inv.note("Version %d is active.", v.Version)
			return inv.print(v, policyVersionColumns)
		},
	})
	register(&command{
		name:    "policy apply",
		summary: "Test a policy file, store it as a new version and activate it (a widening one needs a passkey step-up)",
		examples: []string{
			"kelso policy apply policy.yaml",
			"kelso policy apply policy.yaml --fixtures fixtures.yaml --no-browser",
			"kelso policy apply policy.yaml --trust-shared",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "file", Required: true}}, Flags: []argv.Flag{
			{Name: "fixtures", Kind: argv.String, Help: "YAML test fixtures that must pass before anything is stored"},
			{Name: "trust-shared", Kind: argv.Bool, Help: "if it may not trust more for other members' personal connections: trust it on the shared connections only"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runPolicyApply,
	})
}

func wideningNote(v *api.PolicyVersion) string {
	if !v.Widening {
		return ""
	}
	return " (it widens the active policy" + reasonsSuffix(v) + "; activating it needs your passkey)"
}

// reasonsSuffix is ": <why it widens>" from the gateway's widening reasons, or "".
func reasonsSuffix(v *api.PolicyVersion) string {
	if v.WideningReasons == nil || len(*v.WideningReasons) == 0 {
		return ""
	}
	return ": " + strings.Join(*v.WideningReasons, "; ")
}

func runPolicyShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	var v *api.PolicyVersion
	var names *api.PolicyNamesQuery
	if on := inv.flag("names"); on {
		names = &on
	}
	if inv.res.Set["version"] {
		n, _ := inv.res.Values["version"].(int64)
		r, err := s.admin().GetPolicyVersionWithResponse(ctx, int(n), &api.GetPolicyVersionParams{Names: names})
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		v = r.JSON200
	} else {
		r, err := s.admin().GetActivePolicyWithResponse(ctx, &api.GetActivePolicyParams{Names: names})
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		v = r.JSON200
	}
	if inv.flag("_json") || inv.env.Getenv("KELSO_OUTPUT") == "json" || v.Source == nil {
		return inv.print(v, policyVersionColumns)
	}
	inv.note("# version %d (%s), by %s at %s", v.Version, map[bool]string{true: "active", false: "inactive"}[v.Active],
		v.Author, v.CreatedAt.Format("2006-01-02 15:04:05Z07:00"))
	// Rules the gateway would refuse at save now (e.g. a matchesTarget value no longer canonical after an upgrade):
	// they may not work as written, and the version can't be activated again.
	if v.Warnings != nil {
		for _, w := range *v.Warnings {
			inv.note("# warning: %s", output.Clean(w))
		}
		if len(*v.Warnings) > 0 {
			inv.note("# these rules may not work as written; push and activate a fixed version")
		}
	}
	// Lint findings (07 Lint): parts that save but may not do what their author meant, such as a trust section that
	// trusts nobody. Notes, so the source on stdout stays exact.
	inv.noteLint(fmt.Sprintf("version %d", v.Version), v.Lint, v.LintOmitted)
	// Redirected to a file or a pipe, the source is written byte for byte, so `kelso policy show > p.yaml` and
	// `kelso policy apply p.yaml` store exactly what is active. On a terminal each line is cleaned of escapes and
	// control and format characters so the policy can't drive the terminal, and a note says when that changed it.
	if !inv.env.StdoutTTY {
		_, err = io.WriteString(inv.env.Stdout, *v.Source)
		return err
	}
	var b strings.Builder
	changed := 0
	for _, line := range strings.SplitAfter(*v.Source, "\n") {
		raw := strings.TrimSuffix(line, "\n")
		shown := output.Clean(raw)
		if shown != strings.ReplaceAll(raw, "\t", " ") {
			changed++
		}
		b.WriteString(shown)
		if len(raw) != len(line) {
			b.WriteByte('\n')
		}
	}
	if _, err := io.WriteString(inv.env.Stdout, b.String()); err != nil {
		return err
	}
	if changed > 0 {
		inv.note("# %d line(s) hold control or invisible characters that are not shown; redirect to a file or use --json for the exact source", changed)
	}
	return nil
}

func runPolicyVersions(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListPolicyVersionsParams{}
	all := []api.PolicyVersion{}
	for {
		r, err := s.admin().ListPolicyVersionsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > 10000 {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	for i := range all {
		all[i].Source, all[i].Document = nil, nil // the list is for choosing; `policy show --version` prints one
	}
	for _, v := range all {
		if v.Active {
			// Widening is relative to the active version, so the active one never widens (itself).
			inv.note("WIDENS ACTIVE: whether activating the version widens the active version %d (and needs a passkey step-up)", v.Version)
		}
	}
	return inv.print(all, policyVersionColumns)
}

// pushPolicy stores src as a new version. The caller read src once, so what is tested is what is stored.
func pushPolicy(ctx context.Context, inv *invocation, src string) (*api.PolicyVersion, error) {
	s, err := inv.open()
	if err != nil {
		return nil, err
	}
	r, err := s.admin().CreatePolicyVersionWithResponse(ctx, &api.CreatePolicyVersionParams{}, api.CreatePolicyVersionJSONRequestBody{Source: src})
	if err := check(r, err, http.StatusCreated); err != nil {
		return nil, err
	}
	return r.JSON201, nil
}

// activatePolicy activates version n over the active version the CLI read (If-Match), so a concurrent activation
// isn't silently replaced. A widening version gets a passkey step-up bound to exactly this activation.
func activatePolicy(ctx context.Context, inv *invocation, s *session, n int) (*api.PolicyVersion, error) {
	ar, err := s.admin().GetActivePolicyWithResponse(ctx, nil)
	if err := check(ar, err, http.StatusOK); err != nil {
		return nil, err
	}
	if ar.JSON200.Version == n {
		inv.note("Version %d is already active.", n)
		return ar.JSON200, nil
	}
	etag := ar.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return nil, clierr.New("internal", clierr.ExitOther, "the gateway sent the active policy without an ETag", "")
	}
	vr, err := s.admin().GetPolicyVersionWithResponse(ctx, n, nil)
	if err := check(vr, err, http.StatusOK); err != nil {
		return nil, err
	}
	if no := vr.JSON200.PersonalRefusal; no != nil {
		if !no.TrustShared || !inv.flag("trust_shared") || vr.JSON200.Source == nil {
			hint := "leave these connections out of the change, or let their owner make it"
			if no.TrustShared {
				hint = "to trust it on the shared connections only: kelso policy activate " + strconv.Itoa(n) + " --trust-shared"
			}
			return nil, clierr.New("personal_connection", clierr.ExitDenied, "only the owner of a personal connection may loosen this for it: "+
				output.Clean(strings.Join(no.Reasons, "; "))+"; nothing was activated", hint)
		}
		if n, err = trustShared(ctx, inv, s, *vr.JSON200.Source); err != nil {
			return nil, err
		}
		vr, err = s.admin().GetPolicyVersionWithResponse(ctx, n, nil)
		if err := check(vr, err, http.StatusOK); err != nil {
			return nil, err
		}
	}
	keepsNote(inv, vr.JSON200.KeepsSettings)
	params := &api.ActivatePolicyVersionParams{IfMatch: &etag}
	if vr.JSON200.Widening {
		hdr, err := inv.stepUpIfMatch(ctx, s, http.MethodPost, "/v1/admin/policies/{version}/activate",
			map[string]string{"version": strconv.Itoa(n)}, nil, etag,
			fmt.Sprintf("Activate policy version %d (it widens version %d%s)", n, ar.JSON200.Version, reasonsSuffix(vr.JSON200)))
		if err != nil {
			return nil, err
		}
		params.KelsoStepUp = &hdr
	}
	r, err := s.admin().ActivatePolicyVersionWithResponse(ctx, n, params)
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return nil, err
	}
	if r.JSON202 != nil {
		// Held under the two-person rule (kelso.policy.activate@1): another owner or admin decides it.
		return nil, inv.heldChange(r.JSON202)
	}
	return r.JSON200, nil
}

// trustShared stores src with what it newly trusts moved to the shared connections, and returns the new version.
func trustShared(ctx context.Context, inv *invocation, s *session, src string) (int, error) {
	d, err := s.admin().DraftPolicyRuleWithResponse(ctx, api.DraftPolicyRuleJSONRequestBody{Kind: api.PolicyRuleDraftKindTrustShared, Source: &src})
	if err := check(d, err, http.StatusOK); err != nil {
		return 0, err
	}
	v, err := pushPolicy(ctx, inv, d.JSON200.Source)
	if err != nil {
		return 0, err
	}
	inv.note("Stored version %d, which trusts it on the shared connections only%s.", v.Version, wideningNote(v))
	return v.Version, nil
}

func runPolicyApply(ctx context.Context, inv *invocation) error {
	file := inv.str("file")
	src, err := readPolicyFile(file)
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	var fixtures *string
	if p := inv.str("fixtures"); p != "" {
		fx, err := readPolicyFile(p)
		if err != nil {
			return err
		}
		fixtures = &fx
	}
	results, err := testDraft(ctx, inv, s, file, src, fixtures)
	if err != nil {
		return err
	}
	if results != nil {
		for _, f := range *results {
			if !f.Passed {
				inv.note("fixture %s failed: %s", f.Name, deref(f.Message))
				return clierr.New("policy_test_failed", clierr.ExitOther, "a fixture failed; nothing was stored",
					"`kelso policy test "+output.Clean(file)+" --fixtures …` shows every result")
			}
		}
	}
	v, err := pushPolicy(ctx, inv, src)
	if err != nil {
		return err
	}
	inv.note("Stored version %d%s.", v.Version, wideningNote(v))
	v, err = activatePolicy(ctx, inv, s, v.Version)
	if err != nil {
		return err
	}
	inv.note("Version %d is active.", v.Version)
	return inv.print(v, policyVersionColumns)
}

// testDraft tests a draft before policy apply stores it and returns its fixtures' results: the replay of recent
// decisions with the lint and the fixtures, or, for an agent in setup mode, the check with the lint and the fixtures
// alone. The replay answers from the workspace's decision log, which no agent reads today (30 Setup mode), so in the mode
// it is skipped and a note says so.
func testDraft(ctx context.Context, inv *invocation, s *session, file, src string, fixtures *string) (*[]api.PolicyFixtureResult, error) {
	if !inv.inSetupMode(ctx, s) {
		tr, err := s.admin().TestPolicyWithResponse(ctx, api.TestPolicyJSONRequestBody{Source: src, Fixtures: fixtures})
		if err := check(tr, err, http.StatusOK); err != nil {
			return nil, err
		}
		inv.note("replayed %d decisions; %d would change", tr.JSON200.Replayed, len(tr.JSON200.Changed))
		inv.noteLint(file, tr.JSON200.Lint, tr.JSON200.LintOmitted)
		return tr.JSON200.Fixtures, nil
	}
	cr, err := s.admin().CheckPolicyWithResponse(ctx, api.CheckPolicyJSONRequestBody{Source: src, Fixtures: fixtures})
	if err := check(cr, err, http.StatusOK); err != nil {
		return nil, err
	}
	c := cr.JSON200
	if e := c.Error; e != nil {
		at := output.Clean(file)
		if e.Line != nil && *e.Line > 0 {
			at += ":" + strconv.Itoa(*e.Line)
		}
		return nil, clierr.New("invalid_input", clierr.ExitUsage, at+": "+output.Clean(e.Message)+"; nothing was stored",
			"`kelso policy check "+output.Clean(file)+"` shows the problem")
	}
	inv.note("Skipped the replay of recent decisions: it reads the workspace's decision log, which no agent reads today, " +
		"setup mode included. The draft was checked and its fixtures run; the person can run `kelso policy test` to see which decisions would change.")
	inv.noteLint(file, &c.Lint, c.LintOmitted)
	return c.Fixtures, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
