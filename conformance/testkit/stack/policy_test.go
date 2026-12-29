package stack

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestWithRulesAppendsToTheWorkspaceRules(t *testing.T) {
	rules, err := policyRules([]byte(`[{"id": "dev-search", "match": {"op": {"id": ["github.search.issues"]}}, "outcome": "allow"}]`))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"no rules":   "version: 1\ndefaults: { unmatched: deny }\nconnections:\n  github: { shortcut: trusted-writes }\n",
		"null rules": "version: 1\nrules:\n",
		"flow rules": "version: 1\n# kept\nrules: [{id: first, match: {action: [read]}, outcome: allow}]\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := withRules(src, rules)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Version     int            `yaml:"version"`
				Connections map[string]any `yaml:"connections"`
				Rules       []struct {
					ID string `yaml:"id"`
				} `yaml:"rules"`
			}
			if err := yaml.Unmarshal(out, &doc); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			var ids []string
			for _, r := range doc.Rules {
				ids = append(ids, r.ID)
			}
			if doc.Version != 1 || ids[len(ids)-1] != "dev-search" || name == "flow rules" && (len(ids) != 2 || ids[0] != "first") ||
				name != "flow rules" && len(ids) != 1 {
				t.Errorf("rules %v in\n%s", ids, out)
			}
			if name == "no rules" && doc.Connections["github"] == nil {
				t.Errorf("the connections section is gone:\n%s", out)
			}
			if name == "flow rules" && !strings.Contains(string(out), "# kept") {
				t.Errorf("a comment is gone:\n%s", out)
			}
		})
	}
	for _, src := range []string{"[1, 2]", "rules: oops", "version: 1\nrules: oops\n"} {
		if _, err := withRules(src, rules); err == nil {
			t.Errorf("source %q accepted", src)
		}
	}
}

func TestPolicyRulesRefusesWhatIsNotAList(t *testing.T) {
	for _, src := range []string{"", "{}", "[]", "[1]", "id: x", "[{id: x", strings.Repeat(" ", maxPolicyRulesBytes+1)} {
		if _, err := policyRules([]byte(src)); err == nil {
			t.Errorf("rules %q accepted", src)
		}
	}
	if r, err := policyRules([]byte("- id: a\n  match: {op: {id: [x.y]}}\n  outcome: allow\n- {id: b, outcome: deny}\n")); err != nil || len(r) != 2 {
		t.Errorf("a YAML list: %d, %v", len(r), err)
	}
}

func TestWithSteeringSetsTheProtection(t *testing.T) {
	for name, src := range map[string]string{
		"written out": "version: 1\npermissions:\n  read: allow\n  steering: \"off\"\n",
		"missing":     "version: 1\npermissions: {read: allow}\n",
	} {
		out, err := withSteering(src, "ask")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var doc struct {
			Permissions map[string]string `yaml:"permissions"`
		}
		if err := yaml.Unmarshal(out, &doc); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		if doc.Permissions["steering"] != "ask" || doc.Permissions["read"] != "allow" {
			t.Errorf("%s: %v in\n%s", name, doc.Permissions, out)
		}
	}
	if _, err := withSteering("version: 1\n", "ask"); err == nil {
		t.Error("a policy without a permissions section accepted")
	}
}
