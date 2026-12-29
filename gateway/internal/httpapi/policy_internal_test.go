package httpapi

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// A version's lint_omitted reaches the response with its findings, and is absent when nothing was omitted.
func TestGenPolicyVersionLintOmitted(t *testing.T) {
	v := core.PolicyVersion{Version: 3, Author: "usr_owner",
		Lint: []core.PolicyLint{{Code: "rule_unreachable", Path: "/rules/0", Message: "never matches"}}, LintOmitted: 7}
	g, err := genPolicyVersion(v)
	if err != nil {
		t.Fatal(err)
	}
	if g.LintOmitted == nil || *g.LintOmitted != 7 || g.Lint == nil || len(*g.Lint) != 1 {
		t.Fatalf("lint %v, lint_omitted %v", g.Lint, g.LintOmitted)
	}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m["lint_omitted"] != float64(7) {
		t.Fatalf("response %s", b)
	}

	v.LintOmitted = 0
	if g, err = genPolicyVersion(v); err != nil || g.LintOmitted != nil {
		t.Fatalf("lint_omitted %v without omitted findings: %v", g.LintOmitted, err)
	}
}
