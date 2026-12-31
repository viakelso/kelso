package policy

import (
	"os"
	"regexp"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// A new hard rule needs its row in core's table, or its refusal can't say who decided.
func TestEveryHardRuleHasALayer(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	rules := regexp.MustCompile(`"(hard\.[a-z_]+)"`).FindAllSubmatch(src, -1)
	if len(rules) < 10 {
		t.Fatalf("%d hard rules in engine.go", len(rules))
	}
	for _, m := range rules {
		by := core.Denial(core.Decision{Outcome: core.OutcomeDeny, Rules: []string{string(m[1])}}).DecidedBy()
		// A request that has to be written otherwise is nobody's limit.
		if rule := string(m[1]); (by == nil) != (rule == "hard.http_path" || rule == "hard.descriptor") {
			t.Errorf("%s: %+v", rule, by)
		}
	}
}
