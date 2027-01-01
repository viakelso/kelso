package app

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func TestAgentTokenConflictExplainsHowToInspectAnInterruptedAttempt(t *testing.T) {
	for _, kind := range []struct {
		name      string
		lent, tty bool
	}{{"own/json", false, false}, {"own/terminal", false, true}, {"lent/json", true, false}, {"lent/terminal", true, true}} {
		for _, conflict := range []bool{false, true} {
			t.Run(kind.name+"/"+map[bool]string{false: "unrelated refusal", true: "conflict"}[conflict], func(t *testing.T) {
				h := newHarness(t)
				h.login()
				h.tty = kind.tty
				existing := gen.Agent{Id: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "triage", Parent: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
				h.g.Policy.Agents = []gen.Agent{existing}
				code, status, exit := "insufficient_scope", http.StatusForbidden, 4
				if conflict {
					code, status, exit = "conflict", http.StatusConflict, 1
				}
				p := fakegw.Prob(code, status, "registration was refused")
				h.g.Policy.CreateAgentProblem = &p
				args := []string{"agent", "token", "triage", "--connections", "all", "--out", filepath.Join(t.TempDir(), "agent")}
				if kind.lent {
					args = append(args, "--lent", "--ttl", "1h")
				}
				r := h.run(args...)
				if r.code != exit || !strings.Contains(r.err, "registration was refused") {
					t.Fatalf("the gateway refusal must be preserved: exit %d, want %d", r.code, exit)
				}
				hint := r.err
				if !kind.tty {
					failure := r.errJSON(t)
					if failure["code"] != code {
						t.Error("the gateway error code must stay unchanged")
					}
					hint, _ = failure["hint"].(string)
				}
				for _, command := range []string{"kelso agent list", "kelso agent remove <id>"} {
					if strings.Contains(hint, command) != conflict {
						t.Errorf("recovery command %q must be offered only for a registration conflict", command)
					}
				}
				if conflict && (!strings.Contains(hint, "interrupted") || !strings.Contains(hint, "another name")) {
					t.Error("the hint must leave the person to identify the interrupted attempt or choose another name")
				}
				if len(h.g.Policy.Agents) != 1 || h.g.Policy.Agents[0] != existing || len(h.g.Policy.Logins) != 0 || len(h.g.Policy.Removed) != 0 {
					t.Error("a refused registration must preserve the existing agent and must not sign in or remove one")
				}
			})
		}
	}
}
